// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.IyaPep.Tests;

public class CentralTests
{
    [Fact]
    public void The_grant_is_a_dpop_bound_self_assertion_per_audience_with_one_nonce_retry()
    {
        using Stub stub = new();
        lock (stub.Script.Gate)
        {
            stub.Script.TokenNonceFirst = true;
        }
        Pep pep = Pep.Create(Support.CentralConfig(stub, "grant"));
        try
        {
            Assert.True(pep.Decide(Alice(), Read42()).IsPermit);
            List<Seen> grants = stub.Seen("/oauth2/token");
            Assert.Equal(2, grants.Count);
            Assert.Null(grants[0].Proof()!.Get("nonce"));
            Assert.Equal("n-token", grants[1].Proof()!.Get("nonce")!.Text);
            Seen grant = grants[1];
            Assert.Equal("urn:ietf:params:oauth:grant-type:jwt-bearer", grant.Form("grant_type"));
            Assert.Equal("sts-remote-pep", grant.Form("client_id"));
            Assert.Equal("authzen:evaluate", grant.Form("scope"));
            Assert.Equal(stub.Base + "/access/v1", grant.Form("resource"));
            JNode assertion = Seen.Claims(grant.Form("assertion"))!;
            Assert.Equal(Support.Name, assertion.Get("iss")!.Text);
            Assert.Equal(Support.Name, assertion.Get("sub")!.Text);
            Assert.Equal(stub.Base + "/oauth2/token", assertion.Get("aud")!.Text);
            Assert.True(assertion.Get("exp")!.Int > assertion.Get("iat")!.Int);
            Assert.Equal(pep.KeyThumbprint(), SigningKey.JwkThumbprint(grants[1].ProofHeader()!.Get("jwk")));
            Seen evaluation = stub.Seen("/access/v1/evaluation")[0];
            Assert.Equal("DPoP tok-authzen:evaluate-1", evaluation.Header("Authorization"));
            JNode proof = evaluation.Proof()!;
            Assert.Equal("POST", proof.Get("htm")!.Text);
            Assert.Equal(stub.Base + "/access/v1/evaluation", proof.Get("htu")!.Text);
            Assert.True(proof.Get("ath")!.IsText);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void The_evaluation_carries_the_bound_application_and_the_subjects_claims()
    {
        using Stub stub = new();
        PepConfig configuration = Support.CentralConfig(stub, "body");
        configuration.SupportedObligations = new List<string> { "step-up" };
        lock (stub.Script.Gate)
        {
            stub.Script.CatalogueRows.Add(JNode.Parse("{\"object\":\"subject\",\"property\":\"acr\",\"attributeId\":\"urn:example:acr\"}")!);
        }
        Pep pep = Pep.Create(configuration);
        try
        {
            pep.PullNow();
            Access access = Read42();
            access.Context.Set("application", JNode.FromString("another-app"));
            Subject subject = Alice();
            subject.Properties.Set("email", JNode.FromString("alice@example.com"));
            pep.Decide(subject, access);
            JNode body = stub.Seen("/access/v1/evaluation")[0].Json()!;
            Assert.Equal(
                "{\"type\":\"user\",\"id\":\"alice\",\"properties\":{\"acr\":\"urn:example:mfa\"}}",
                body.Get("subject")!.Dump());
            string? authorization = stub.Seen("/xacml/pep/authzen-catalogue")[0].Header("Authorization");
            Assert.NotNull(authorization);
            Assert.StartsWith("DPoP ", authorization);
            pep.PullNow();
            Assert.Equal("\"c1\"", stub.Seen("/xacml/pep/authzen-catalogue")[1].Header("If-None-Match"));
            Assert.Equal("{\"name\":\"read\"}", body.Get("action")!.Dump());
            Assert.Equal("{\"type\":\"order\",\"id\":\"42\"}", body.Get("resource")!.Dump());
            Assert.Equal(Support.App, body.Get("context")!.Get("application")!.Text);
            Assert.Equal("[\"step-up\"]", body.Get("context")!.Get("supported_obligations")!.Dump());
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void Permit_deny_obligations_and_failing_closed()
    {
        using Stub stub = new();
        lock (stub.Script.Gate)
        {
            stub.Script.Evaluations.Enqueue(new Scripted(200, JNode.Parse(
                "{\"decision\":true,\"context\":{\"obligations\":[{\"id\":\"o1\",\"type\":\"step-up\",\"properties\":{\"acr_value\":\"phr\"}}]}}")));
            stub.Script.Evaluations.Enqueue(new Scripted(200, JNode.Parse(
                "{\"decision\":false,\"context\":{\"reason_admin\":{\"en\":\"not the owner\"}}}")));
            stub.Script.Evaluations.Enqueue(new Scripted(500, JNode.Parse("{\"error\":\"server_error\"}")));
            stub.Script.Evaluations.Enqueue(new Scripted(400, JNode.Parse(
                "{\"error\":\"invalid_request\",\"error_description\":\"no resource.type\"}")));
        }
        Pep pep = Pep.Create(Support.CentralConfig(stub, "answers"));
        try
        {
            Decision permit = pep.Decide(Alice(), Read42());
            Assert.Equal(DecisionKind.Permit, permit.Kind);
            Assert.Single(permit.Obligations);
            Assert.Equal("step-up", permit.Obligations[0].Kind);
            Assert.Equal("phr", permit.Obligations[0].Properties.Get("acr_value")!.Text);
            Assert.Empty(permit.Advice);
            Assert.Equal(Decision.Deny("not the owner"), pep.Decide(Alice(), Read42()));
            Assert.Equal(DecisionKind.Unavailable, pep.Decide(Alice(), Read42()).Kind);
            Decision refused = pep.Decide(Alice(), Read42());
            Assert.Equal(DecisionKind.Deny, refused.Kind);
            Assert.Contains("no resource.type", refused.Why);
        }
        finally
        {
            pep.Close();
        }
        PepConfig gone = Support.CentralConfig(stub, "gone");
        gone.PdpUrl = "http://127.0.0.1:9/realm/r1";
        gone.TimeoutMs = 500;
        Pep missing = Pep.Create(gone);
        try
        {
            Assert.Equal(DecisionKind.Unavailable, missing.Decide(Alice(), Read42()).Kind);
            Status status = missing.Status();
            Assert.Equal(1, status.Decisions);
            Assert.Equal(1, status.Unavailable);
        }
        finally
        {
            missing.Close();
        }
    }

    [Fact]
    public void A_refused_token_is_replaced_once_and_only_once()
    {
        var invalid = new List<(string, string)> { ("WWW-Authenticate", "DPoP error=\"invalid_token\"") };
        using Stub stub = new();
        lock (stub.Script.Gate)
        {
            stub.Script.Evaluations.Enqueue(new Scripted(401, JNode.Parse("{\"error\":\"invalid_token\"}"), invalid));
        }
        Pep pep = Pep.Create(Support.CentralConfig(stub, "replace"));
        try
        {
            Assert.True(pep.Decide(Alice(), Read42()).IsPermit);
            List<Seen> calls = stub.Seen("/access/v1/evaluation");
            Assert.Equal(2, calls.Count);
            Assert.NotEqual(calls[0].Header("Authorization"), calls[1].Header("Authorization"));
            Assert.Equal(2, stub.Count("/oauth2/token"));
            lock (stub.Script.Gate)
            {
                stub.Script.Evaluations.Enqueue(new Scripted(401, JNode.Parse("{\"error\":\"invalid_token\"}"), invalid));
                stub.Script.Evaluations.Enqueue(new Scripted(401, JNode.Parse("{\"error\":\"invalid_token\"}"), invalid));
            }
            Assert.Equal(DecisionKind.Unavailable, pep.Decide(Alice(), Read42()).Kind);
            Assert.Equal(4, stub.Count("/access/v1/evaluation"));
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void A_resource_nonce_demand_is_answered_once()
    {
        using Stub stub = new();
        lock (stub.Script.Gate)
        {
            stub.Script.Evaluations.Enqueue(new Scripted(401, JNode.Parse("{\"error\":\"use_dpop_nonce\"}"), new List<(string, string)>
            {
                ("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\""),
                ("DPoP-Nonce", "n-res"),
            }));
        }
        Pep pep = Pep.Create(Support.CentralConfig(stub, "rnonce"));
        try
        {
            Assert.True(pep.Decide(Alice(), Read42()).IsPermit);
            List<Seen> calls = stub.Seen("/access/v1/evaluation");
            Assert.Equal(2, calls.Count);
            Assert.Equal("n-res", calls[1].Proof()!.Get("nonce")!.Text);
            Assert.Equal(calls[0].Header("Authorization"), calls[1].Header("Authorization"));
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void A_refused_grant_is_unavailable_and_not_asked_again_at_once()
    {
        using Stub stub = new();
        lock (stub.Script.Gate)
        {
            stub.Script.TokenRefused = true;
        }
        Pep pep = Pep.Create(Support.CentralConfig(stub, "refused"));
        try
        {
            Decision first = pep.Decide(Alice(), Read42());
            Assert.Equal(DecisionKind.Unavailable, first.Kind);
            Assert.Contains("invalid_grant", first.Why);
            Assert.Equal(DecisionKind.Unavailable, pep.Decide(Alice(), Read42()).Kind);
            Assert.Equal(1, stub.Count("/oauth2/token"));
            Assert.Equal(0, stub.Count("/access/v1/evaluation"));
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public async Task A_redirect_from_the_service_is_not_followed()
    {
        using Stub stub = new();
        lock (stub.Script.Gate)
        {
            stub.Script.EvaluationRedirect = stub.Base + "/elsewhere";
        }
        Pep pep = Pep.Create(Support.CentralConfig(stub, "redirect"));
        try
        {
            Assert.Equal(DecisionKind.Unavailable, pep.Decide(Alice(), Read42()).Kind);
            Assert.Equal(DecisionKind.Unavailable, (await pep.DecideAsync(Alice(), Read42())).Kind);
            Assert.Equal(2, stub.Count("/access/v1/evaluation"));
            Assert.Equal(0, stub.Count("/elsewhere"));
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void The_permit_cache_is_short_and_cleared_by_the_event()
    {
        using Stub stub = new();
        PepConfig configuration = Support.CentralConfig(stub, "cache");
        configuration.PermitCacheMs = 30_000;
        Pep pep = Pep.Create(configuration);
        try
        {
            Assert.True(pep.Decide(Alice(), Read42()).IsPermit);
            Assert.True(pep.Decide(Alice(), Read42()).IsPermit);
            Assert.Equal(1, stub.Count("/access/v1/evaluation"));
            Assert.Equal(1, pep.Status().PermitCacheHits);
            Assert.Equal(1, pep.Status().PermitCacheEntries);
            Assert.True(pep.Decide(Alice(), Access.Of("write", "order", "42")).IsPermit);
            Assert.Equal(2, stub.Count("/access/v1/evaluation"));
            Assert.False(pep.OnPolicyEvent(JNode.Parse("{\"pep\":\"someone-else\",\"changed\":[\"policies\"]}")));
            pep.Decide(Alice(), Read42());
            Assert.Equal(2, stub.Count("/access/v1/evaluation"));
            Assert.True(pep.OnPolicyEvent(JNode.Parse("{\"pep\":\"" + Support.Name + "\",\"changed\":[\"policies\"],\"sync_token\":\"t2\"}")));
            pep.Decide(Alice(), Read42());
            Assert.Equal(3, stub.Count("/access/v1/evaluation"));
            lock (stub.Script.Gate)
            {
                stub.Script.EvaluationStatus = 200;
                stub.Script.EvaluationBody = JNode.Parse("{\"decision\":false}")!;
            }
            pep.OnPolicyEvent(JNode.Parse("{\"pep\":\"" + Support.Name + "\"}"));
            Assert.False(pep.Decide(Alice(), Read42()).IsPermit);
            Assert.False(pep.Decide(Alice(), Read42()).IsPermit);
            Assert.Equal(5, stub.Count("/access/v1/evaluation"));
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void Start_registers_as_embedded_and_the_heartbeat_reports()
    {
        using Stub stub = new();
        Pep pep = Pep.Create(Support.CentralConfig(stub, "register"));
        try
        {
            pep.Start();
            List<Seen> register = stub.Seen("/xacml/pep/register");
            Assert.Single(register);
            JNode body = register[0].Json()!;
            Assert.Equal("embedded", body.Get("kind")!.Text);
            Assert.Equal(Support.App, body.Get("application")!.Text);
            Assert.Equal("central", body.Get("mode")!.Text);
            Assert.Equal(Pep.ProtocolVersion, (int)body.Get("protocolVersion")!.Int);
            Assert.Equal(Support.Name, body.Get("name")!.Text);
            Assert.Equal("xacml:pep", stub.Seen("/oauth2/token")[0].Form("scope"));
            Assert.True(pep.Status().Registered);
            Assert.True(stub.WaitUntil(5, seen => seen.Count("/xacml/pep/heartbeat") >= 1));
            JNode beat = stub.Seen("/xacml/pep/heartbeat")[0].Json()!;
            Assert.Equal("embedded", beat.Get("kind")!.Text);
            Assert.Equal("none", beat.Get("policyEvents")!.Text);
            Assert.True(beat.Get("decisions")!.IsIntegral);
            lock (stub.Script.Gate)
            {
                stub.Script.HeartbeatStatus = 404;
            }
            Assert.True(stub.WaitUntil(6, seen => seen.Count("/xacml/pep/register") >= 2));
        }
        finally
        {
            pep.Close();
        }
        Assert.False(pep.Status().Running);
    }

    [Fact]
    public void A_registration_the_service_refuses_is_retried_and_on_the_status()
    {
        using Stub stub = new();
        lock (stub.Script.Gate)
        {
            stub.Script.RegisterStatus = 403;
        }
        Pep pep = Pep.Create(Support.CentralConfig(stub, "regfail"));
        try
        {
            pep.Start();
            Assert.False(pep.Status().Registered);
            Assert.Contains("403", pep.Status().LastError);
            Thread.Sleep(3500);
            int tries = stub.Count("/xacml/pep/register");
            Assert.InRange(tries, 2, 3);
            lock (stub.Script.Gate)
            {
                stub.Script.RegisterStatus = 201;
            }
            Assert.True(stub.WaitUntil(6, _ => pep.Status().Registered));
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void A_changed_key_file_drops_the_tokens_and_a_bad_one_is_refused_at_start()
    {
        using Stub stub = new();
        PepConfig configuration = Support.CentralConfig(stub, "rekey");
        Pep pep = Pep.Create(configuration);
        try
        {
            string before = pep.KeyThumbprint();
            pep.Decide(Alice(), Read42());
            Thread.Sleep(20);
            File.WriteAllText(configuration.AssertionKey, Support.EcPem(3));
            File.SetLastWriteTimeUtc(configuration.AssertionKey, DateTime.UtcNow.AddSeconds(2));
            Assert.True(pep.ReloadKey());
            Assert.NotEqual(before, pep.KeyThumbprint());
            pep.Decide(Alice(), Read42());
            List<Seen> grants = stub.Seen("/oauth2/token");
            Assert.Equal(2, grants.Count);
            Assert.Equal(pep.KeyThumbprint(), SigningKey.JwkThumbprint(grants[1].ProofHeader()!.Get("jwk")));
            Assert.False(pep.ReloadKey());
        }
        finally
        {
            pep.Close();
        }
        string bad = Support.KeyFile("bad-unused", "not a key");
        PepConfig refused = Support.CentralConfig(stub, "bad-unused-config");
        refused.AssertionKey = bad;
        PepException caught = Assert.Throws<PepException>(() => Pep.Create(refused));
        Assert.Equal("config", caught.Code);
    }

    [Fact]
    public void A_configuration_from_json_runs()
    {
        using Stub stub = new();
        string key = Support.KeyFile("json");
        JNode section = JNode.Parse("{\"name\":\"" + Support.Name + "\",\"assertionKey\":\"" + key + "\",\"mode\":\"central\",\"permitCacheMs\":1000}")!;
        Pep pep = Pep.Create(PepConfig.FromJson(section, stub.Base, Support.App));
        try
        {
            Assert.True(pep.Decide(Alice(), Read42()).IsPermit);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void Advice_in_the_answers_context_is_handed_as_local_hands_it()
    {
        using Stub stub = new();
        lock (stub.Script.Gate)
        {
            stub.Script.Evaluations.Enqueue(new Scripted(200, JNode.Parse(
                "{\"decision\":true,\"context\":{\"xacml_decision\":\"Permit\",\"advice\":[{\"id\":\"urn:example:advice:banner\",\"attributes\":["
                + "{\"id\":\"urn:example:text\",\"value\":\"be careful\"},"
                + "{\"id\":\"urn:example:tag\",\"value\":\"a\"},"
                + "{\"id\":\"urn:example:tag\",\"value\":\"b\"},"
                + "{\"id\":\"urn:example:count\",\"value\":3}]}]}}")));
        }
        Pep pep = Pep.Create(Support.CentralConfig(stub, "advice"));
        try
        {
            Decision permit = pep.Decide(Alice(), Read42());
            Assert.Equal(DecisionKind.Permit, permit.Kind);
            Assert.Empty(permit.Obligations);
            Assert.Single(permit.Advice);
            Obligation advice = permit.Advice[0];
            Assert.Equal("urn:example:advice:banner", advice.Id);
            Assert.Equal("urn:example:advice:banner", advice.Kind);
            Assert.Equal("be careful", advice.Properties.Get("urn:example:text")!.Text);
            Assert.Equal("[\"a\",\"b\"]", advice.Properties.Get("urn:example:tag")!.Dump());
            Assert.Equal("3", advice.Properties.Get("urn:example:count")!.Text);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void Local_is_the_default_mode()
    {
        using Stub stub = new();
        string key = Support.KeyFile("json-default");
        JNode section = JNode.Parse("{\"name\":\"" + Support.Name + "\",\"assertionKey\":\"" + key + "\"}")!;
        PepConfig read = PepConfig.FromJson(section, stub.Base, Support.App);
        Assert.Equal(Mode.Local, read.Mode);
        Pep.Create(read).Close();
    }

    [Fact]
    public void A_failing_service_drops_the_cached_permits()
    {
        using Stub stub = new();
        PepConfig configuration = Support.CentralConfig(stub, "cache-outage");
        configuration.PermitCacheMs = 30_000;
        Pep pep = Pep.Create(configuration);
        try
        {
            Assert.True(pep.Decide(Alice(), Read42()).IsPermit);
            Assert.True(pep.Decide(Alice(), Read42()).IsPermit);
            Assert.Equal(1, stub.Count("/access/v1/evaluation"));
            lock (stub.Script.Gate)
            {
                stub.Script.EvaluationStatus = 503;
                stub.Script.EvaluationBody = JNode.Object();
            }
            Decision down = pep.Decide(Alice(), Access.Of("write", "order", "42"));
            Assert.Equal(DecisionKind.Unavailable, down.Kind);
            Assert.Equal(403, down.HttpStatus);
            Assert.Equal(0, pep.Status().PermitCacheEntries);
            Decision again = pep.Decide(Alice(), Read42());
            Assert.Equal(DecisionKind.Unavailable, again.Kind);
            Assert.Equal(3, stub.Count("/access/v1/evaluation"));
            lock (stub.Script.Gate)
            {
                stub.Script.EvaluationStatus = 200;
                stub.Script.EvaluationBody = JNode.Parse("{\"decision\":true}")!;
            }
            Assert.True(pep.Decide(Alice(), Read42()).IsPermit);
            Assert.True(pep.Decide(Alice(), Read42()).IsPermit);
            Assert.Equal(4, stub.Count("/access/v1/evaluation"));
            lock (stub.Script.Gate)
            {
                stub.Script.HeartbeatStatus = 503;
            }
            pep.Start();
            long before = pep.Status().HeartbeatFailures;
            Assert.True(stub.WaitUntil(10, _ => pep.Status().HeartbeatFailures > before));
            Assert.Equal(0, pep.Status().PermitCacheEntries);
            Assert.True(pep.Decide(Alice(), Read42()).IsPermit);
            Assert.Equal(5, stub.Count("/access/v1/evaluation"));
        }
        finally
        {
            pep.Close();
        }
    }

    static Subject Alice()
    {
        var subject = Subject.User("alice");
        subject.Properties.Set("acr", JNode.FromString("urn:example:mfa"));
        return subject;
    }

    static Access Read42() => Access.Of("read", "order", "42");
}

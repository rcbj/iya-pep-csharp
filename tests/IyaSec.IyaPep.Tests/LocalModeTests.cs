// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.IyaPep.Tests;

public class LocalModeTests
{
    [Fact]
    public void Nothing_is_permitted_before_the_first_pull()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "l-before"));
        try
        {
            Decision decision = pep.Decide(Support.Alice(null), Support.On("read"));
            Assert.Equal(DecisionKind.Unavailable, decision.Kind);
            Assert.Contains("no policy", decision.Why);
            Assert.Equal(0, stub.Count("/access/v1/evaluation"));
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void A_permit_and_a_deny_are_decided_in_process_and_recorded()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "l-decide"));
        try
        {
            pep.Start();
            Seen pull = stub.Seen("/xacml/pep/policies")[0];
            Assert.Contains("scope=bound-application", pull.Query);
            Assert.Contains("pep=" + Support.Name, pull.Query);
            Assert.Equal(1, stub.Seen("/oauth2/token").Count(grant => grant.Form("scope") == "xacml:pep"));
            Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
            Assert.Equal(DecisionKind.Deny, pep.Decide(Support.Alice(null), Support.On("write")).Kind);
            Assert.Equal(0, stub.Count("/access/v1/evaluation"));
            Status status = pep.Status();
            Assert.True(status.HoldsPolicy);
            Assert.Equal(1, status.PolicyCount);
            Assert.Equal("p1", status.SyncToken);
        }
        finally
        {
            pep.Close();
        }
        List<Seen> pushes = stub.Seen("/admin-api/pep-audit");
        Assert.Single(pushes);
        JNode events = pushes[0].Json()!.Get("events")!;
        Assert.Equal(2, events.Items.Count);
        Assert.Equal(1, (int)events.Items[0].Get("seq")!.Int);
        Assert.Equal("authzen", events.Items[0].Get("kind")!.Text);
        Assert.True(events.Items[0].Get("allowed")!.Bool);
        Assert.False(events.Items[1].Get("allowed")!.Bool);
        Assert.Equal(Support.App, events.Items[0].Get("application")!.Text);
        Assert.Null(pushes[0].Form("scope"));
        Assert.Contains(stub.Seen("/oauth2/token"), grant => grant.Form("scope") == "xacml:pep-audit");
        Assert.Equal(0, pep.Status().RecordsQueued);
    }

    [Fact]
    public void A_claim_reaches_the_policy_through_the_catalogue()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "l-claim"));
        try
        {
            pep.PullNow();
            Assert.True(pep.Decide(Support.Alice("urn:example:mfa"), Support.On("update")).IsPermit);
            Assert.False(pep.Decide(Support.Alice("urn:example:pwd"), Support.On("update")).IsPermit);
            Assert.False(pep.Decide(Support.Alice(null), Support.On("update")).IsPermit);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void The_pip_is_asked_once_for_what_the_request_does_not_carry()
    {
        using Stub stub = Support.LocalStub();
        lock (stub.Script.Gate)
        {
            stub.Script.PipAnswer =
                "<PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\"><Attributes xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" Category=\""
                + "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
                + "\"><Attribute AttributeId=\"urn:example:dept\" IncludeInResult=\"false\"><AttributeValue DataType=\""
                + "http://www.w3.org/2001/XMLSchema#string\">eng</AttributeValue></Attribute></Attributes></PIPResponse>";
        }
        Pep pep = Pep.Create(Support.LocalConfig(stub, "l-pip"));
        try
        {
            pep.PullNow();
            Assert.True(pep.Decide(Support.Alice("urn:example:mfa"), Support.On("delete")).IsPermit);
            List<Seen> queries = stub.Seen("/xacml/pip");
            Assert.Single(queries);
            Assert.Contains(">alice<", queries[0].Body);
            Assert.Contains("urn:example:dept", queries[0].Body);
            Assert.DoesNotContain("AttributeId=\"urn:example:acr\" DataType", queries[0].Body);
            lock (stub.Script.Gate)
            {
                stub.Script.PipAnswer = "";
            }
            Assert.False(pep.Decide(Support.Alice(null), Support.On("delete")).IsPermit);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void A_second_pull_sends_the_tokens_and_keeps_the_set_on_304()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "l-304"));
        try
        {
            pep.PullNow();
            pep.PullNow();
            List<Seen> pulls = stub.Seen("/xacml/pep/policies");
            Assert.Equal(2, pulls.Count);
            Assert.Null(pulls[0].Header("If-None-Match"));
            Assert.Equal("\"p1\"", pulls[1].Header("If-None-Match"));
            Assert.Equal("\"c1\"", stub.Seen("/xacml/pep/authzen-catalogue")[1].Header("If-None-Match"));
            Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void The_event_makes_the_pep_pull_with_its_own_token()
    {
        using Stub stub = Support.LocalStub();
        PepConfig configuration = Support.LocalConfig(stub, "l-event");
        configuration.Signals = true;
        Pep pep = Pep.Create(configuration);
        try
        {
            pep.SetEventStream(EventStream.Requested);
            pep.Start();
            Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
            lock (stub.Script.Gate)
            {
                stub.Script.Policies.Clear();
                stub.Script.Policies.Add(Support.OrdersPolicy(false));
                stub.Script.PolicyToken = "p2";
            }
            int before = stub.Count("/xacml/pep/policies");
            Assert.False(pep.OnPolicyEvent(JNode.Parse("{\"pep\":\"another-pep\",\"changed\":[\"policies\"],\"sync_token\":\"p2\"}")));
            Thread.Sleep(1500);
            Assert.Equal(before, stub.Count("/xacml/pep/policies"));
            Assert.True(pep.OnPolicyEvent(JNode.Parse("{\"pep\":\"" + Support.Name + "\",\"changed\":[\"policies\"],\"sync_token\":\"forged-token\"}")));
            Assert.True(stub.WaitUntil(5, _ => !pep.Decide(Support.Alice(null), Support.On("read")).IsPermit));
            Assert.Equal("p2", pep.Status().SyncToken);
            Seen pull = stub.Seen("/xacml/pep/policies")[^1];
            Assert.StartsWith("DPoP tok-xacml:pep-", pull.Header("Authorization"));
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void Without_a_signal_stream_the_pep_polls()
    {
        using Stub stub = Support.LocalStub();
        PepConfig configuration = Support.LocalConfig(stub, "l-poll");
        configuration.PollIntervalMs = 1000;
        Pep pep = Pep.Create(configuration);
        try
        {
            pep.Start();
            Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
            lock (stub.Script.Gate)
            {
                stub.Script.Policies.Clear();
                stub.Script.Policies.Add(Support.OrdersPolicy(false));
                stub.Script.PolicyToken = "p2";
            }
            Assert.True(stub.WaitUntil(5, _ => !pep.Decide(Support.Alice(null), Support.On("read")).IsPermit));
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void With_a_stream_it_waits_for_the_event_or_a_heartbeat_saying_it_is_stale()
    {
        using Stub stub = Support.LocalStub();
        PepConfig configuration = Support.LocalConfig(stub, "l-stale");
        configuration.Signals = true;
        configuration.PollIntervalMs = 1000;
        Pep pep = Pep.Create(configuration);
        try
        {
            pep.SetEventStream(EventStream.Requested);
            pep.Start();
            lock (stub.Script.Gate)
            {
                stub.Script.Policies.Clear();
                stub.Script.Policies.Add(Support.OrdersPolicy(false));
                stub.Script.PolicyToken = "p2";
            }
            Thread.Sleep(2500);
            Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
            lock (stub.Script.Gate)
            {
                stub.Script.HeartbeatCurrent = false;
            }
            Assert.True(stub.WaitUntil(5, _ => !pep.Decide(Support.Alice(null), Support.On("read")).IsPermit));
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void A_set_that_does_not_compile_keeps_the_one_held()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "l-broken"));
        try
        {
            pep.PullNow();
            lock (stub.Script.Gate)
            {
                JNode broken = Support.OrdersPolicy(false);
                broken.Set("document", JNode.FromString("<Policy this is not xml"));
                stub.Script.Policies.Clear();
                stub.Script.Policies.Add(broken);
                stub.Script.PolicyToken = "p3";
            }
            PepException caught = Assert.Throws<PepException>(() => pep.PullNow());
            Assert.Equal("policy", caught.Code);
            Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
            Assert.Equal("p1", pep.Status().SyncToken);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void The_heartbeat_reports_what_is_held_and_the_stream()
    {
        using Stub stub = Support.LocalStub();
        PepConfig configuration = Support.LocalConfig(stub, "l-beat");
        configuration.Signals = true;
        Pep pep = Pep.Create(configuration);
        try
        {
            pep.SetEventStream(EventStream.Requested);
            pep.Start();
            Assert.True(stub.WaitUntil(5, seen => seen.Count("/xacml/pep/heartbeat") >= 1));
            JNode beat = stub.Seen("/xacml/pep/heartbeat")[0].Json()!;
            Assert.Equal("local", beat.Get("mode")!.Text);
            Assert.Equal("p1", beat.Get("syncToken")!.Text);
            Assert.Equal(1, (int)beat.Get("policyCount")!.Int);
            Assert.Equal("requested", beat.Get("policyEvents")!.Text);
            pep.SetEventStream(EventStream.Excluded);
            Assert.True(stub.WaitUntil(5, seen => seen.Seen("/xacml/pep/heartbeat")[^1].Json()!.Get("policyEvents")!.Text == "excluded"));
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void The_status_reports_times_counters_and_what_is_held()
    {
        using Stub stub = Support.LocalStub();
        PepConfig configuration = Support.LocalConfig(stub, "l-status");
        configuration.Signals = true;
        configuration.FallbackPollMs = 60_000;
        Pep pep = Pep.Create(configuration);
        try
        {
            pep.SetEventStream(EventStream.Requested);
            Status before = pep.Status();
            Assert.Null(before.Uptime);
            Assert.Null(before.SinceLastPull);
            Assert.Null(before.UntilNextPull);
            pep.Start();
            Assert.True(stub.WaitUntil(5, _ => pep.Status().UntilNextPull is not null && pep.Status().SinceLastHeartbeat is not null));
            pep.Decide(Support.Alice(null), Support.On("read"));
            pep.Decide(Support.Alice(null), Support.On("write"));
            pep.OnPolicyEvent(JNode.Parse("{\"pep\":\"another-pep\"}"));
            pep.OnPolicyEvent(JNode.Parse("{\"pep\":\"" + Support.Name + "\"}"));
            Assert.True(stub.WaitUntil(5, _ => pep.Status().Pulls >= 2));
            Status status = pep.Status();
            Assert.NotNull(status.Uptime);
            Assert.Equal(1, status.PolicyCount);
            Assert.Equal(2, status.Decisions);
            Assert.Equal(1, status.Allowed);
            Assert.Equal(1, status.Refused);
            Assert.Equal(1, status.PullsChanged);
            Assert.Equal(0, status.PullFailures);
            Assert.NotNull(status.SincePolicyUpdate);
            Assert.NotNull(status.SinceLastPull);
            Assert.True(status.SinceLastPull <= status.SincePolicyUpdate);
            Assert.InRange(status.UntilNextPull!.Value, 50_001, 60_000);
            Assert.True(status.UntilNextHeartbeat <= 1000);
            Assert.True(status.Heartbeats >= 1);
            Assert.Equal(1, status.Registrations);
            Assert.Equal(1, status.EventsReceived);
            Assert.Equal(1, status.EventsIgnored);
            Assert.NotNull(status.SinceLastEvent);
            Assert.Equal("c1", status.CatalogueToken);
            Assert.Equal(1, status.CatalogueSubjectProperties);
            Assert.Equal(EventStream.Requested, status.EventStream);
            Assert.True(status.MaxDecisionMicros >= status.MeanDecisionMicros);
            Assert.True(status.MeanDecisionMicros > 0);
            Assert.Equal(stub.Base, status.PdpUrl);
        }
        finally
        {
            pep.Close();
        }
        Assert.Null(pep.Status().UntilNextPull);
    }

    [Fact]
    public void The_caller_fact_is_the_dn_the_registration_named()
    {
        using Stub stub = Support.LocalStub();
        lock (stub.Script.Gate)
        {
            stub.Script.Policies.Clear();
            stub.Script.Policies.Add(Support.CallerPolicy(Support.Identity));
        }
        Pep unregistered = Pep.Create(Support.LocalConfig(stub, "l-caller-name"));
        Pep pep = Pep.Create(Support.LocalConfig(stub, "l-caller-dn"));
        try
        {
            unregistered.PullNow();
            Assert.False(unregistered.Decide(Support.Alice(null), Support.On("who")).IsPermit);
            pep.Start();
            Assert.True(pep.Status().Registered);
            Assert.True(pep.Decide(Support.Alice(null), Support.On("who")).IsPermit);
            lock (stub.Script.Gate)
            {
                stub.Script.Policies.Clear();
                stub.Script.Policies.Add(Support.CallerPolicy(Support.Name));
                stub.Script.PolicyToken = "p-name";
            }
            unregistered.PullNow();
            Assert.True(unregistered.Decide(Support.Alice(null), Support.On("who")).IsPermit);
        }
        finally
        {
            pep.Close();
            unregistered.Close();
        }
    }

    [Fact]
    public void A_stream_that_is_down_or_not_yet_reported_means_polling()
    {
        using Stub stub = Support.LocalStub();
        PepConfig configuration = Support.LocalConfig(stub, "l-down");
        configuration.Signals = true;
        configuration.PollIntervalMs = 1000;
        Pep pep = Pep.Create(configuration);
        try
        {
            Assert.Equal(EventStream.Down, pep.Status().EventStream);
            pep.Start();
            Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
            lock (stub.Script.Gate)
            {
                stub.Script.Policies.Clear();
                stub.Script.Policies.Add(Support.OrdersPolicy(false));
                stub.Script.PolicyToken = "p2";
            }
            Assert.True(stub.WaitUntil(5, _ => !pep.Decide(Support.Alice(null), Support.On("read")).IsPermit));
            pep.SetEventStream(EventStream.Requested);
            Thread.Sleep(1500);
            Assert.True(pep.Status().UntilNextPull > 10_000);
            pep.SetEventStream(EventStream.Down);
            Thread.Sleep(1500);
            Assert.True(pep.Status().UntilNextPull <= 1000);
            Assert.Contains(stub.Seen("/xacml/pep/heartbeat"), seen => seen.Json()!.Get("policyEvents")!.Text == "down");
        }
        finally
        {
            pep.Close();
        }
    }
}

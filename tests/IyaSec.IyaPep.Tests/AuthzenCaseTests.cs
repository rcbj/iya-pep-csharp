// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using IyaSec.IyaPep.Engine;
using Attribute = IyaSec.IyaPep.Engine.Attribute;

namespace IyaSec.IyaPep.Tests;

public class AuthzenCaseTests
{
    const string Supplied = "urn:sts:xacml:authzen:supplied";

    static readonly string[] Fixed =
    {
        "urn:oasis:names:tc:xacml:1.0:subject:subject-id",
        "urn:sts:xacml:authzen:subject-type",
        "urn:oasis:names:tc:xacml:1.0:action:action-id",
        "urn:oasis:names:tc:xacml:1.0:resource:resource-id",
        "urn:sts:xacml:authzen:resource-type",
        "urn:sts:xacml:protocol",
        "urn:sts:xacml:realm",
        "urn:sts:xacml:authzen:caller",
        "urn:sts:xacml:authzen:application",
        Supplied,
    };

    [Fact]
    public void Agrees_with_the_shared_authzen_table()
    {
        JNode table = Table();
        var failures = new List<string>();
        int catalogue = RunCatalogue(table, failures);
        int requests = RunRequests(table, failures);
        int obligations = RunObligations(table, failures);
        Assert.True(failures.Count == 0, failures.Count + " mismatch(es):\n" + string.Join("\n", failures));
        Assert.Equal(table.Get("catalogue")!.Items.Count, catalogue);
        Assert.Equal(table.Get("requests")!.Items.Count, requests);
        Assert.Equal(table.Get("obligations")!.Items.Count, obligations);
    }

    [Fact]
    public void Hands_a_step_up_in_the_services_shape()
    {
        var response = new EngineResponse(
            EngineDecision.Permit,
            new List<EngineObligation>
            {
                new("urn:sts:xacml:authzen:obligation:step-up", new List<Assignment>
                {
                    new("urn:sts:xacml:authzen:acr_value", null, null, Names.String, "urn:acr:loa2"),
                    new("amr_values", null, null, Names.String, "pwd"),
                    new("amr_values", null, null, Names.String, "otp"),
                }),
            },
            new List<EngineObligation>(),
            Names.StatusOk);
        Outcome got = Authzen.DecideOutcome(response, new List<string> { "step-up" }, true);
        Assert.True(got.Decision);
        Assert.False(got.Fault);
        Assert.Equal(
            "{\"id\":\"obligation-1\",\"type\":\"step-up\",\"properties\":{\"acr_value\":\"urn:acr:loa2\",\"amr_values\":[\"pwd\",\"otp\"]}}",
            got.Handed[0].Obligation.Dump());
        Outcome refused = Authzen.DecideOutcome(response, new List<string> { "step-up" }, false);
        Assert.False(refused.Decision);
        Assert.Empty(refused.Handed);
        Assert.Equal(new[] { "urn:sts:xacml:authzen:obligation:step-up" }, refused.Undischargeable);
    }

    [Fact]
    public void Builds_the_request_the_container_builds()
    {
        Catalogue catalogue = new(Rows(Table()), false, new List<string>());
        JNode body = JNode.Parse(
            "{\"subject\":{\"type\":\"user\",\"id\":\"alice\",\"properties\":{\"clearance\":4}},"
            + "\"action\":{\"name\":\"read\"},\"resource\":{\"type\":\"document\",\"id\":\"doc-1\"},"
            + "\"context\":{\"application\":\"portal\",\"source_ip\":\"192.0.2.25\"}}")!;
        Request request = Authzen.MapEvaluation(body, catalogue, TrustedOf()).Request;
        Assert.True(request.ReturnPolicyIdList);
        Assert.False(request.CombinedDecision);
        Assert.Equal(
            new[]
            {
                Names.AccessSubject,
                Names.Action,
                Names.Resource,
                Names.Environment,
            },
            request.Categories.Select(category => category.CategoryUri).ToArray());
        Assert.Equal(
            new[]
            {
                "urn:oasis:names:tc:xacml:1.0:subject:subject-id",
                "urn:sts:xacml:authzen:subject-type",
                "urn:example:clearance",
            },
            Ids(request.Categories[0]));
        Assert.Equal(new[] { "urn:oasis:names:tc:xacml:1.0:action:action-id" }, Ids(request.Categories[1]));
        Assert.Equal(
            new[]
            {
                "urn:oasis:names:tc:xacml:1.0:resource:resource-id",
                "urn:sts:xacml:authzen:resource-type",
            },
            Ids(request.Categories[2]));
        Assert.Equal(
            new[]
            {
                "urn:sts:xacml:protocol",
                "urn:sts:xacml:realm",
                "urn:sts:xacml:authzen:caller",
                "urn:sts:xacml:authzen:application",
                Supplied,
                "urn:example:source-ip",
            },
            Ids(request.Categories[3]));
        List<Attribute> attributes = request.Categories.SelectMany(category => category.Attributes).ToList();
        Assert.All(attributes, attribute =>
        {
            Assert.True(attribute.IncludeInResult);
            Assert.Null(attribute.Issuer);
        });
        Attribute clearance = attributes.Single(attribute => attribute.AttributeId == "urn:example:clearance");
        Assert.Equal("http://www.w3.org/2001/XMLSchema#integer", clearance.Values[0].DataTypeUri);
        Assert.Equal("4", clearance.Values[0].Value);
        Request bare = Authzen.MapEvaluation(
            JNode.Parse("{\"subject\":{\"type\":\"user\",\"id\":\"a\"},\"action\":{\"name\":\"r\"},\"resource\":{\"type\":\"d\",\"id\":\"1\"}}")!,
            catalogue,
            new Trusted("", "c", "", false)).Request;
        Category environment = bare.Categories.Single(category => category.CategoryUri.EndsWith(":environment", StringComparison.Ordinal));
        Attribute realm = environment.Attributes.Single(attribute => attribute.AttributeId == "urn:sts:xacml:realm");
        Assert.Empty(realm.Values);
        Refusal caught = Assert.Throws<Refusal>(() => Authzen.MapEvaluation(
            JNode.Parse("{\"subject\":{\"type\":\"user\",\"id\":\"a\"},\"action\":{\"name\":\"r\"},\"resource\":{\"type\":\"d\",\"id\":\"1\"},\"context\":{\"application\":\"other\"}}")!,
            catalogue,
            TrustedOf()));
        Assert.Equal(403, caught.Status);
        Assert.Equal("STS-AUTHZEN-0025", caught.Code);
    }

    [Fact]
    public void Reads_a_pulled_catalogue()
    {
        JNode body = JNode.Parse(
            "{\"rows\":[{\"object\":\"resource\",\"property\":\"x\",\"attributeId\":\"u:1\"},"
            + "{\"object\":\"resource\",\"property\":\"x\",\"attributeId\":\"u:2\"},"
            + "{\"object\":\"subject\",\"property\":\"r\",\"attributeId\":\"urn:sts:xacml:role\"}],"
            + "\"settings\":{\"obligationsProfile\":true}}")!;
        Catalogue catalogue = Catalogue.FromPull(body);
        Assert.Single(catalogue.Rows);
        Assert.Equal("u:1", catalogue.Rows[0].AttributeId);
        Assert.True(catalogue.ObligationsProfile);
        Assert.False(Catalogue.FromPull(JNode.Parse("{\"rows\":[]}")!).ObligationsProfile);
        Assert.Throws<Refusal>(() => Catalogue.FromPull(JNode.Object()));
    }

    [Fact]
    public void An_fga_application_gets_the_services_two_facts()
    {
        Catalogue catalogue = Catalogue.FromPull(JNode.Parse("{\"rows\":[],\"settings\":{},\"fgaApplications\":[\"portal\"]}")!);
        Assert.Equal(new[] { "portal" }, catalogue.FgaApplications);
        JNode body = JNode.Parse("{\"subject\":{\"type\":\"user\",\"id\":\"alice\"},\"action\":{\"name\":\"read\"},\"resource\":{\"type\":\"doc\",\"id\":\"1\"}}")!;
        Request plain = Authzen.MapEvaluation(body, catalogue, TrustedOf()).Request;
        Trusted trusted = TrustedOf();
        Request fga = Authzen.MapEvaluation(body, catalogue, new Trusted(trusted.Realm, trusted.Caller, trusted.Application, true)).Request;
        Assert.Null(Find(plain, Names.Resource, "urn:sts:xacml:fga:application"));
        Assert.Equal(new[] { "portal" }, Find(fga, Names.Resource, "urn:sts:xacml:fga:application"));
        Assert.Equal(new[] { "access" }, Find(fga, Names.Environment, "urn:sts:xacml:fga:stage"));
        Category resource = fga.Categories.Single(category => category.CategoryUri == Names.Resource);
        Assert.Equal("urn:sts:xacml:fga:application", resource.Attributes[^1].AttributeId);
    }

    static int RunCatalogue(JNode table, List<string> failures)
    {
        int passed = 0;
        foreach (JNode one in table.Get("catalogue")!.Items)
        {
            string got;
            try
            {
                Row.Read(one.Get("value") ?? JNode.Null());
                got = "";
            }
            catch (Refusal refusal)
            {
                got = refusal.Code;
            }
            string want = Text(one, "code");
            if (got == want)
            {
                passed++;
            }
            else
            {
                failures.Add("catalogue " + What(one) + ": code " + got + ", want " + want);
            }
        }
        return passed;
    }

    static int RunRequests(JNode table, List<string> failures)
    {
        Catalogue catalogue = new(Rows(table), false, new List<string>());
        int passed = 0;
        foreach (JNode one in table.Get("requests")!.Items)
        {
            int before = failures.Count;
            Mapped? mapped = null;
            Refusal? refusal = null;
            try
            {
                mapped = Authzen.MapEvaluation(one.Get("body") ?? JNode.Null(), catalogue, TrustedOf());
            }
            catch (Refusal caught)
            {
                refusal = caught;
            }
            string want = Text(one, "code");
            if (mapped is not null && want.Length > 0)
            {
                failures.Add("request " + What(one) + ": accepted, want " + want);
            }
            else if (refusal is not null && refusal.Code != want)
            {
                failures.Add("request " + What(one) + ": code " + refusal.Code + ", want " + want + " (" + refusal.RefusalMessage + ")");
            }
            else if (refusal is not null && refusal.Status != 400)
            {
                failures.Add("request " + What(one) + ": status " + refusal.Status + ", want 400");
            }
            if (mapped is not null)
            {
                JNode? supplied = one.Get("supplied");
                if (supplied is not null && !supplied.IsNull)
                {
                    List<string> got = SuppliedOf(mapped.Request);
                    if (!SameText(got, supplied))
                    {
                        failures.Add("request " + What(one) + ": supplied " + string.Join(",", got) + ", want " + supplied.Dump());
                    }
                }
                JNode? attributes = one.Get("attributes");
                if (attributes is not null && !attributes.IsNull)
                {
                    if (!SameAttributes(MappedOf(mapped.Request), attributes))
                    {
                        failures.Add("request " + What(one) + ": attributes differ, want " + attributes.Dump());
                    }
                }
            }
            if (failures.Count == before)
            {
                passed++;
            }
        }
        return passed;
    }

    static int RunObligations(JNode table, List<string> failures)
    {
        int passed = 0;
        foreach (JNode one in table.Get("obligations")!.Items)
        {
            JNode said = one.Get("answer")!;
            var obligations = new List<EngineObligation>();
            JNode? listed = said.Get("obligations");
            if (listed is { IsArray: true })
            {
                foreach (JNode item in listed.Items)
                {
                    var assignments = new List<Assignment>();
                    JNode? raw = item.Get("assignments");
                    if (raw is { IsArray: true })
                    {
                        foreach (JNode assignment in raw.Items)
                        {
                            assignments.Add(new Assignment(Text(assignment, "attributeId"), null, null, Names.String, Text(assignment, "value")));
                        }
                    }
                    obligations.Add(new EngineObligation(Text(item, "id"), assignments));
                }
            }
            var response = new EngineResponse(DecisionOf(Text(said, "decision")), obligations, new List<EngineObligation>(), Names.StatusOk);
            List<string>? supported = null;
            JNode? supportedNode = one.Get("supported");
            if (supportedNode is { IsArray: true })
            {
                supported = supportedNode.Items.Where(item => item.IsText).Select(item => item.Text).ToList();
            }
            bool profile = one.Get("profile") is { IsBool: true, Bool: true };
            Outcome got = Authzen.DecideOutcome(response, supported, profile);
            JNode expect = one.Get("expect")!;
            List<string> handed = got.Handed.Select(item => item.Kind).ToList();
            var wantHanded = new List<string>();
            if (expect.Get("handed") is { IsArray: true } wantNode)
            {
                wantHanded.AddRange(wantNode.Items.Where(item => item.IsText).Select(item => item.Text));
            }
            var wrong = new List<string>();
            if (expect.Get("decision") is not { IsBool: true } decision || got.Decision != decision.Bool)
            {
                wrong.Add("decision " + got.Decision + ", want " + expect.Get("decision")?.Dump());
            }
            if (!handed.SequenceEqual(wantHanded))
            {
                wrong.Add("handed " + string.Join(",", handed) + ", want " + string.Join(",", wantHanded));
            }
            int wantProblems = expect.Get("problems") is { IsIntegral: true } problems ? (int)problems.Int : 0;
            if (got.ObligationProblems.Count != wantProblems)
            {
                wrong.Add(got.ObligationProblems.Count + " problem(s), want " + expect.Get("problems")?.Dump());
            }
            for (int index = 0; index < got.Handed.Count; index++)
            {
                Handed item = got.Handed[index];
                JNode obligation = item.Obligation;
                bool shaped = obligation.IsObject
                    && obligation.Get("id") is { IsText: true } id && id.Text == "obligation-" + (index + 1)
                    && obligation.Get("type") is { IsText: true } type && type.Text == item.Kind
                    && obligation.Get("properties") is { IsObject: true };
                if (!shaped)
                {
                    wrong.Add("handed object " + obligation.Dump() + " is not {id, type, properties}");
                }
            }
            if (wrong.Count == 0)
            {
                passed++;
            }
            else
            {
                failures.Add("obligations " + What(one) + ": " + string.Join("; ", wrong));
            }
        }
        return passed;
    }

    static List<string> SuppliedOf(Request request)
    {
        var values = new List<string>();
        foreach (Category category in request.Categories)
        {
            foreach (Attribute attribute in category.Attributes)
            {
                if (attribute.AttributeId == Supplied)
                {
                    values.AddRange(attribute.Values.Select(value => value.Value));
                }
            }
        }
        return values;
    }

    static List<(string Id, List<string> Values)> MappedOf(Request request)
    {
        var mapped = new List<(string, List<string>)>();
        foreach (Category category in request.Categories)
        {
            foreach (Attribute attribute in category.Attributes)
            {
                if (Fixed.Contains(attribute.AttributeId))
                {
                    continue;
                }
                mapped.Add((attribute.AttributeId, attribute.Values.Select(value => value.Value).ToList()));
            }
        }
        return mapped;
    }

    static bool SameText(List<string> got, JNode want)
    {
        if (!want.IsArray || got.Count != want.Items.Count)
        {
            return false;
        }
        for (int i = 0; i < got.Count; i++)
        {
            if (want.Items[i] is not { IsText: true } item || item.Text != got[i])
            {
                return false;
            }
        }
        return true;
    }

    static bool SameAttributes(List<(string Id, List<string> Values)> got, JNode want)
    {
        if (!want.IsArray || got.Count != want.Items.Count)
        {
            return false;
        }
        for (int i = 0; i < got.Count; i++)
        {
            JNode item = want.Items[i];
            if (item.Get("attributeId") is not { IsText: true } id || id.Text != got[i].Id)
            {
                return false;
            }
            if (!SameText(got[i].Values, item.Get("values") ?? JNode.Null()))
            {
                return false;
            }
        }
        return true;
    }

    static List<Row> Rows(JNode table) => table.Get("rows")!.Items.Select(Row.Read).ToList();

    static Trusted TrustedOf() => new("acme", "cn=pep-1,ou=users,dc=acme", "portal", false);

    static EngineDecision DecisionOf(string name) => name switch
    {
        "Permit" => EngineDecision.Permit,
        "Deny" => EngineDecision.Deny,
        "NotApplicable" => EngineDecision.NotApplicable,
        _ => EngineDecision.Indeterminate,
    };

    static List<string>? Find(Request request, string category, string attributeId)
    {
        foreach (Category one in request.Categories)
        {
            if (one.CategoryUri != category)
            {
                continue;
            }
            foreach (Attribute attribute in one.Attributes)
            {
                if (attribute.AttributeId == attributeId)
                {
                    return attribute.Values.Select(value => value.Value).ToList();
                }
            }
        }
        return null;
    }

    static string[] Ids(Category category) => category.Attributes.Select(attribute => attribute.AttributeId).ToArray();

    static string What(JNode one)
    {
        string text = Text(one, "what");
        return text.Length == 0 ? "?" : text;
    }

    static string Text(JNode node, string field)
    {
        JNode? value = node.Get(field);
        return value is { IsText: true } ? value.Text : "";
    }

    static JNode Table() =>
        JNode.Parse(File.ReadAllText(Path.Combine(Support.RepoRoot(), "src", "test", "resources", "authzen", "authzen_cases.json")))!;
}

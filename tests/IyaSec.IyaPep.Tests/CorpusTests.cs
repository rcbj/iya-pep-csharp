// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using IyaSec.IyaPep.Engine;
using Attribute = IyaSec.IyaPep.Engine.Attribute;

namespace IyaSec.IyaPep.Tests;

public class CorpusTests
{
    const int CorpusVersion = 1;
    const string CorpusSha256 = "d28672aefda0f4c4d6135afce21ac32030b66f4502043d5ebc6f17351d31cc91";

    [Fact]
    public void The_manifest_is_the_pinned_corpus()
    {
        JNode manifest = Manifest();
        Assert.Equal(CorpusVersion, (int)manifest.Get("version")!.Int);
        Assert.Equal(CorpusSha256, manifest.Get("sha256")!.Text);
    }

    [Fact]
    public void Every_case_file_is_present()
    {
        JNode manifest = Manifest();
        Assert.Equal((int)manifest.Get("cases")!.Get("oasis")!.Int, Cases().Count);
    }

    [Fact]
    public void Every_oasis_case_gets_the_reference_answer()
    {
        JNode manifest = Manifest();
        var now = DateTimeOffset.Parse(manifest.Get("now")!.Text);
        List<string> files = Cases();
        var mismatches = new List<string>();
        foreach (string path in files)
        {
            JNode caseNode = JNode.Parse(File.ReadAllText(path))!;
            string name = Text(caseNode, "name");
            Policies compiled;
            try
            {
                compiled = Policies.Compile(PoliciesOf(caseNode));
            }
            catch (Exception error)
            {
                mismatches.Add(name + ": does not compile: " + error.Message);
                continue;
            }
            EngineResponse response;
            try
            {
                response = compiled.Evaluate(RequestOf(caseNode), now, new NoResolver());
            }
            catch (Exception error)
            {
                mismatches.Add(name + ": evaluation failed: " + error);
                continue;
            }
            JNode expected = caseNode.Get("expected")!;
            EngineDecision want = DecisionOf(expected.Get("decision") is { IsText: true } decision ? decision.Text : "");
            if (response.Decision != want)
            {
                mismatches.Add(name + ": decision " + want.AsString() + ", got " + response.Decision.AsString());
            }
            foreach (string key in new[] { "obligations", "advice" })
            {
                List<EngineObligation> wantItems = Obligations(expected.Get(key));
                List<EngineObligation> got = key == "obligations" ? response.Obligations : response.Advice;
                if (!SameMultiset(wantItems, got, SameObligation))
                {
                    mismatches.Add(name + ": " + key + " " + Show(wantItems) + ", got " + Show(got));
                }
            }
        }
        if (mismatches.Count > 0)
        {
            Assert.Fail(mismatches.Count + " of " + files.Count + " cases differ from the reference:\n" + string.Join("\n", mismatches));
        }
        Assert.NotEmpty(files);
    }

    static JNode Manifest() => JNode.Parse(File.ReadAllText(Path.Combine(Corpus(), "MANIFEST.json")))!;

    static string Corpus() => Path.Combine(Support.RepoRoot(), "src", "test", "resources", "corpus");

    static List<string> Cases() =>
        Directory.GetFiles(Path.Combine(Corpus(), "oasis"), "*.json").OrderBy(path => path, StringComparer.Ordinal).ToList();

    static string Text(JNode node, string key)
    {
        JNode? value = node.Get(key);
        if (value is not { IsText: true })
        {
            throw new InvalidOperationException("missing string " + key);
        }
        return value.Text;
    }

    static string? Optional(JNode node, string key)
    {
        JNode? value = node.Get(key);
        return value is { IsText: true } ? value.Text : null;
    }

    static bool Flag(JNode node, string key) => node.Get(key) is { IsBool: true, Bool: true };

    static List<PolicyDocument> PoliciesOf(JNode caseNode)
    {
        var rows = new List<PolicyDocument>();
        JNode? policies = caseNode.Get("policies");
        if (policies is not { IsArray: true })
        {
            return rows;
        }
        foreach (JNode policy in policies.Items)
        {
            rows.Add(new PolicyDocument(
                Text(policy, "policyId"),
                Text(policy, "kind"),
                Text(policy, "version"),
                Flag(policy, "isRoot"),
                Text(policy, "document")));
        }
        return rows;
    }

    static Request RequestOf(JNode caseNode)
    {
        JNode body = caseNode.Get("request")!;
        var categories = new List<Category>();
        JNode? listed = body.Get("categories");
        if (listed is { IsArray: true })
        {
            foreach (JNode category in listed.Items)
            {
                var attributes = new List<Attribute>();
                JNode? rawAttributes = category.Get("attributes");
                if (rawAttributes is { IsArray: true })
                {
                    foreach (JNode attribute in rawAttributes.Items)
                    {
                        var values = new List<AttributeValue>();
                        JNode? rawValues = attribute.Get("values");
                        if (rawValues is { IsArray: true })
                        {
                            foreach (JNode value in rawValues.Items)
                            {
                                values.Add(new AttributeValue(Text(value, "dataType"), Text(value, "value")));
                            }
                        }
                        attributes.Add(new Attribute(Text(attribute, "attributeId"), Optional(attribute, "issuer"), Flag(attribute, "includeInResult"), values));
                    }
                }
                categories.Add(new Category(Text(category, "category"), Flag(category, "hasContent"), attributes));
            }
        }
        return new Request(Flag(body, "returnPolicyIdList"), Flag(body, "combinedDecision"), categories);
    }

    static List<EngineObligation> Obligations(JNode? items)
    {
        var output = new List<EngineObligation>();
        if (items is not { IsArray: true })
        {
            return output;
        }
        foreach (JNode obligation in items.Items)
        {
            var assignments = new List<Assignment>();
            JNode? raw = obligation.Get("assignments");
            if (raw is { IsArray: true })
            {
                foreach (JNode item in raw.Items)
                {
                    assignments.Add(new Assignment(
                        Text(item, "attributeId"),
                        Optional(item, "category"),
                        Optional(item, "issuer"),
                        Text(item, "dataType"),
                        Text(item, "value")));
                }
            }
            output.Add(new EngineObligation(Text(obligation, "id"), assignments));
        }
        return output;
    }

    static bool SameMultiset(List<EngineObligation> expected, List<EngineObligation> got, Func<EngineObligation, EngineObligation, bool> same)
    {
        if (expected.Count != got.Count)
        {
            return false;
        }
        var used = new bool[got.Count];
        foreach (EngineObligation item in expected)
        {
            bool found = false;
            for (int i = 0; i < got.Count; i++)
            {
                if (!used[i] && same(item, got[i]))
                {
                    used[i] = true;
                    found = true;
                    break;
                }
            }
            if (!found)
            {
                return false;
            }
        }
        return true;
    }

    static bool SameObligation(EngineObligation left, EngineObligation right) =>
        left.Id == right.Id && SameAssignments(left.Assignments, right.Assignments);

    static bool SameAssignments(List<Assignment> expected, List<Assignment> got)
    {
        if (expected.Count != got.Count)
        {
            return false;
        }
        var used = new bool[got.Count];
        foreach (Assignment item in expected)
        {
            bool found = false;
            for (int i = 0; i < got.Count; i++)
            {
                if (!used[i] && item.Equals(got[i]))
                {
                    used[i] = true;
                    found = true;
                    break;
                }
            }
            if (!found)
            {
                return false;
            }
        }
        return true;
    }

    static EngineDecision DecisionOf(string text) => text switch
    {
        "Permit" => EngineDecision.Permit,
        "Deny" => EngineDecision.Deny,
        "NotApplicable" => EngineDecision.NotApplicable,
        "Indeterminate" => EngineDecision.Indeterminate,
        _ => throw new InvalidOperationException(text),
    };

    static string Show(List<EngineObligation> obligations)
    {
        var parts = new List<string>();
        foreach (EngineObligation obligation in obligations)
        {
            string body = string.Join(", ", obligation.Assignments.Select(assignment =>
                assignment.AttributeId + "@" + assignment.Category + "/" + assignment.Issuer + " " + assignment.DataTypeUri + "=" + assignment.Value));
            parts.Add(obligation.Id + "{" + body + "}");
        }
        return "[" + string.Join(", ", parts) + "]";
    }
}

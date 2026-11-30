// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using IyaSec.IyaPep.Engine;
using Attribute = IyaSec.IyaPep.Engine.Attribute;

namespace IyaSec.IyaPep.Tests;

public class EngineTests
{
    const string Ns = "xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\"";
    const string F = "urn:oasis:names:tc:xacml:1.0:function:";
    const string Integer = "http://www.w3.org/2001/XMLSchema#integer";

    [Fact]
    public void Designators_cover_referenced_policies_conditions_variables_and_obligations()
    {
        string referenced =
            "<Policy " + Ns + " PolicyId=\"p\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable\">"
            + "<VariableDefinition VariableId=\"age\"><Apply FunctionId=\"" + F + "integer-one-and-only\">"
            + Designator(Names.AccessSubject, "age", Integer, true)
            + "</Apply></VariableDefinition>"
            + "<Rule RuleId=\"r\" Effect=\"Permit\"><Condition><Apply FunctionId=\"" + F + "integer-greater-than\">"
            + "<VariableReference VariableId=\"age\"/><AttributeValue DataType=\"" + Integer + "\">17</AttributeValue></Apply></Condition>"
            + "<ObligationExpressions><ObligationExpression ObligationId=\"o\" FulfillOn=\"Permit\">"
            + "<AttributeAssignmentExpression AttributeId=\"mail\">"
            + Designator(Names.AccessSubject, "mail", Names.String, false)
            + "</AttributeAssignmentExpression></ObligationExpression></ObligationExpressions></Rule></Policy>";
        string root = SetOf("root", "3.0:policy-combining-algorithm:deny-overrides", "<PolicyIdReference>p</PolicyIdReference>" + PermitFor("inline", "alice"));
        Policies policies = Policies.Compile(new List<PolicyDocument> { Row("root", true, root), Row("p", false, referenced) });
        Assert.Equal(2, policies.Size);
        Assert.Equal(new[] { "age", "mail", "subject-id" }, policies.Designators(Names.AccessSubject).Select(found => found.AttributeId).ToArray());
        Assert.Empty(policies.Designators(Names.Resource));
        Request request = SubjectOf("bob");
        request.Categories[0].Attributes.Add(new Attribute("age", null, false, new List<AttributeValue> { new(Integer, "42") }));
        EngineResponse response = policies.Evaluate(request, DateTimeOffset.UnixEpoch, new NoResolver());
        Assert.Equal(EngineDecision.Permit, response.Decision);
        Assert.Single(response.Obligations);
        Assert.Empty(response.Obligations[0].Assignments);
        Assert.Equal(Names.StatusOk, response.StatusCode);
    }

    [Fact]
    public void A_compile_error_names_its_policy()
    {
        string bad = PermitFor("broken", "x").Replace("string-equal", "string-equal-ish");
        string root = SetOf("root", "3.0:policy-combining-algorithm:deny-overrides", "<PolicyIdReference>broken</PolicyIdReference>");
        CompileException caught = Assert.Throws<CompileException>(() =>
            Policies.Compile(new List<PolicyDocument> { Row("root", true, root), Row("broken", false, bad) }));
        Assert.Equal("broken", caught.PolicyId);
        Assert.Contains("string-equal-ish", caught.Message);
        CompileException missing = Assert.Throws<CompileException>(() =>
            Policies.Compile(new List<PolicyDocument> { Row("root", true, root) }));
        Assert.Equal("root", missing.PolicyId);
        Assert.Contains("broken", missing.Message);
        string looped = SetOf("a", "3.0:policy-combining-algorithm:deny-overrides", "<PolicySetIdReference>a</PolicySetIdReference>");
        CompileException loop = Assert.Throws<CompileException>(() =>
            Policies.Compile(new List<PolicyDocument> { Row("a", true, looped) }));
        Assert.Equal("a", loop.PolicyId);
        CompileException truncated = Assert.Throws<CompileException>(() =>
            Policies.Compile(new List<PolicyDocument> { Row("x", true, "<Policy") }));
        Assert.Equal("x", truncated.PolicyId);
        string cyclic =
            "<Policy " + Ns + " PolicyId=\"v\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides\">"
            + "<VariableDefinition VariableId=\"a\"><VariableReference VariableId=\"b\"/></VariableDefinition>"
            + "<VariableDefinition VariableId=\"b\"><Apply FunctionId=\"" + F + "not\"><VariableReference VariableId=\"a\"/></Apply></VariableDefinition></Policy>";
        CompileException cycle = Assert.Throws<CompileException>(() =>
            Policies.Compile(new List<PolicyDocument> { Row("v", true, cyclic) }));
        Assert.Contains("VariableDefinition", cycle.Message);
    }

    [Fact]
    public void A_missing_must_be_present_attribute_is_missing_attribute()
    {
        string policy =
            "<Policy " + Ns + " PolicyId=\"p\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides\">"
            + "<Rule RuleId=\"r\" Effect=\"Permit\"><Condition><Apply FunctionId=\"" + F + "string-is-in\"><AttributeValue DataType=\""
            + Names.String + "\">a</AttributeValue>" + Designator(Names.Resource, "owner", Names.String, true)
            + "</Apply></Condition></Rule></Policy>";
        Policies policies = Policies.Compile(new List<PolicyDocument> { Row("p", true, policy) });
        EngineResponse response = policies.Evaluate(SubjectOf("alice"), DateTimeOffset.UnixEpoch, new NoResolver());
        Assert.Equal(EngineDecision.Indeterminate, response.Decision);
        Assert.Equal("urn:oasis:names:tc:xacml:1.0:status:missing-attribute", response.StatusCode);
        response = policies.Evaluate(SubjectOf("alice"), DateTimeOffset.UnixEpoch, new OwnerResolver());
        Assert.Equal(EngineDecision.Permit, response.Decision);
    }

    [Fact]
    public void The_target_index_skips_only_what_cannot_match()
    {
        var children = new System.Text.StringBuilder();
        for (int i = 0; i < 20; i++)
        {
            children.Append(PermitFor("p" + i, "user" + i));
        }
        children.Append(PermitFor("catch", "user7").Replace("Effect=\"Permit\"", "Effect=\"Deny\""));
        string root = SetOf("root", "1.0:policy-combining-algorithm:first-applicable", children.ToString());
        Policies policies = Policies.Compile(new List<PolicyDocument> { Row("root", true, root) });
        Assert.NotNull(policies.Compiled.Nodes[policies.Compiled.Root].Index);
        DateTimeOffset epoch = DateTimeOffset.UnixEpoch;
        Assert.Equal(EngineDecision.Permit, policies.Evaluate(SubjectOf("user3"), epoch, new NoResolver()).Decision);
        Assert.Equal(EngineDecision.Permit, policies.Evaluate(SubjectOf("user19"), epoch, new NoResolver()).Decision);
        Assert.Equal(EngineDecision.NotApplicable, policies.Evaluate(SubjectOf("nobody"), epoch, new NoResolver()).Decision);
        string integerPolicy = PermitFor("q", "1").Replace(Names.String, Integer).Replace("string-equal", "integer-equal");
        string integerSet = SetOf(
            "root",
            "3.0:policy-combining-algorithm:deny-overrides",
            integerPolicy + integerPolicy.Replace("PolicyId=\"q\"", "PolicyId=\"r\""));
        Policies integers = Policies.Compile(new List<PolicyDocument> { Row("root", true, integerSet) });
        Request request = SubjectOf("x");
        List<AttributeValue> values = request.Categories[0].Attributes[0].Values;
        values.Clear();
        values.Add(new AttributeValue(Integer, "one"));
        EngineResponse response = integers.Evaluate(request, epoch, new NoResolver());
        Assert.Equal(EngineDecision.Indeterminate, response.Decision);
        Assert.Equal("urn:oasis:names:tc:xacml:1.0:status:syntax-error", response.StatusCode);
    }

    [Fact]
    public void Garbage_does_not_panic()
    {
        string[] documents =
        {
            "",
            "not xml",
            "<Policy/>",
            "<PolicySet PolicySetId='x' PolicyCombiningAlgId='nope'/>",
            "<!DOCTYPE x [<!ENTITY a 'b'>]><Policy/>",
            string.Concat(Enumerable.Repeat("<Apply>", 100_000)),
            "<Policy>" + string.Concat(Enumerable.Repeat("<a>", 300)) + string.Concat(Enumerable.Repeat("</a>", 300)) + "</Policy>",
        };
        foreach (string document in documents)
        {
            Assert.Throws<CompileException>(() => Policies.Compile(new List<PolicyDocument> { Row("x", true, document) }));
        }
        string deep =
            "<Policy " + Ns + " PolicyId=\"p\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides\">"
            + "<Rule RuleId=\"r\" Effect=\"Permit\"><Condition>"
            + string.Concat(Enumerable.Repeat("<Apply FunctionId=\"" + F + "not\">", 150))
            + "<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#boolean\">true</AttributeValue>"
            + string.Concat(Enumerable.Repeat("</Apply>", 150))
            + "</Condition></Rule></Policy>";
        Policies policies = Policies.Compile(new List<PolicyDocument> { Row("p", true, deep) });
        Assert.Equal(EngineDecision.Permit, policies.Evaluate(SubjectOf("x"), DateTimeOffset.UnixEpoch, new NoResolver()).Decision);
        Assert.Throws<CompileException>(() => Policies.Compile(new List<PolicyDocument>()));
        string[][] odd =
        {
            new[] { "integer", "170141183460469231731687303715884105727" },
            new[] { "integer", "-170141183460469231731687303715884105728" },
            new[] { "double", "NaN" },
            new[] { "double", "-INF" },
            new[] { "string", "\U0001F600\u0000" },
            new[] { "dateTime", "999999999-12-31T24:59:60.999Z" },
            new[] { "dateTime", "-999999999-01-01T00:00:00+99:99" },
            new[] { "date", "0000-02-29" },
            new[] { "dayTimeDuration", "P99999999999DT1S" },
            new[] { "yearMonthDuration", "-P9999999999Y" },
            new[] { "hexBinary", "" },
            new[] { "base64Binary", "====" },
            new[] { "anyURI", "" },
        };
        string[][] functions =
        {
            new[] { "1.0", "integer-add" }, new[] { "1.0", "integer-multiply" }, new[] { "1.0", "integer-subtract" },
            new[] { "1.0", "integer-divide" }, new[] { "1.0", "integer-mod" }, new[] { "1.0", "integer-abs" },
            new[] { "1.0", "double-divide" }, new[] { "1.0", "double-to-integer" }, new[] { "1.0", "round" },
            new[] { "1.0", "string-regexp-match" }, new[] { "1.0", "n-of" }, new[] { "1.0", "x500Name-match" },
            new[] { "1.0", "dateTime-less-than" }, new[] { "3.0", "string-substring" },
            new[] { "3.0", "dateTime-add-dayTimeDuration" }, new[] { "3.0", "dateTime-subtract-yearMonthDuration" },
            new[] { "3.0", "date-add-yearMonthDuration" }, new[] { "3.0", "any-of" }, new[] { "3.0", "map" },
            new[] { "3.0", "string-concatenate" },
        };
        var body = new System.Text.StringBuilder();
        int n = 0;
        foreach (string[] function in functions)
        {
            foreach (string[] value in odd)
            {
                for (int k = 0; k < 4; k++)
                {
                    string[] value2 = odd[k];
                    body.Append("<Rule RuleId=\"").Append(n).Append("\" Effect=\"Permit\"><Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:")
                        .Append(function[0]).Append(":function:").Append(function[1]).Append("\">")
                        .Append("<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#").Append(value[0]).Append("\">")
                        .Append(value[1].Replace("\u0000", "")).Append("</AttributeValue>")
                        .Append("<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#").Append(value2[0]).Append("\">")
                        .Append(value2[1].Replace("\u0000", "")).Append("</AttributeValue>")
                        .Append(Designator(Names.AccessSubject, "subject-id", Names.String, false))
                        .Append("</Apply></Condition></Rule>");
                    n++;
                }
            }
        }
        string wide =
            "<Policy " + Ns + " PolicyId=\"p\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:permit-unless-deny\">"
            + body + "</Policy>";
        Policies widePolicies = Policies.Compile(new List<PolicyDocument> { Row("p", true, wide) });
        object[] whens = { DateTimeOffset.UnixEpoch, DateTimeOffset.UtcNow, -(1L << 40) };
        foreach (object when in whens)
        {
            Request request = SubjectOf("x");
            List<AttributeValue> values = request.Categories[0].Attributes[0].Values;
            foreach (string[] value in odd)
            {
                values.Add(new AttributeValue("http://www.w3.org/2001/XMLSchema#" + value[0], value[1]));
            }
            EngineResponse response = when is long unix
                ? widePolicies.Evaluate(request, unix, new NoResolver())
                : widePolicies.Evaluate(request, (DateTimeOffset)when, new NoResolver());
            Assert.Equal(EngineDecision.Permit, response.Decision);
        }
    }

    static PolicyDocument Row(string policyId, bool isRoot, string document)
    {
        string trimmed = document.TrimStart();
        string kind = trimmed.StartsWith("<PolicySet", StringComparison.Ordinal) ? "PolicySet" : "Policy";
        return new PolicyDocument(policyId, kind, "1.0", isRoot, document);
    }

    static string Designator(string category, string attributeId, string dataType, bool must) =>
        "<AttributeDesignator Category=\"" + category + "\" AttributeId=\"" + attributeId
        + "\" DataType=\"" + dataType + "\" MustBePresent=\"" + (must ? "true" : "false") + "\"/>";

    static string PermitFor(string policyId, string who) =>
        "<Policy " + Ns + " PolicyId=\"" + policyId
        + "\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides\">"
        + "<Target><AnyOf><AllOf><Match MatchId=\"" + F + "string-equal\"><AttributeValue DataType=\""
        + Names.String + "\">" + who + "</AttributeValue>"
        + Designator(Names.AccessSubject, "subject-id", Names.String, false)
        + "</Match></AllOf></AnyOf></Target><Rule RuleId=\"r\" Effect=\"Permit\"/></Policy>";

    static Request SubjectOf(string subjectId) =>
        new(false, false, new List<Category>
        {
            new(Names.AccessSubject, false, new List<Attribute>
            {
                new("subject-id", null, false, new List<AttributeValue> { AttributeValue.String(subjectId) }),
            }),
        });

    static string SetOf(string policyId, string alg, string children) =>
        "<PolicySet " + Ns + " PolicySetId=\"" + policyId + "\" PolicyCombiningAlgId=\"urn:oasis:names:tc:xacml:"
        + alg + "\"><Target/>" + children + "</PolicySet>";

    sealed class OwnerResolver : Resolver
    {
        public override List<AttributeValue>? Resolve(Designator designator)
        {
            if (designator.AttributeId == "owner")
            {
                return new List<AttributeValue> { AttributeValue.String("a") };
            }
            return null;
        }
    }
}

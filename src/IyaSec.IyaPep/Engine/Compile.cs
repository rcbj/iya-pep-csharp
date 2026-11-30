// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Xml;

namespace IyaSec.IyaPep.Engine;

/// <summary>XACML 3.0 Policy and PolicySet XML into the compiled tree.</summary>
public static class Compiler
{
    public const int MaxDepth = 200;
    public const int MaxXmlDepth = 256;

    sealed class Fault : Exception
    {
        public Fault(string message) : base(message) { }
    }

    sealed class Pending
    {
        public int Node;
        public int Slot;
        public string Target = "";
        public int Row;
    }

    sealed class XNode
    {
        public string Name { get; }
        public Dictionary<string, string> Attrs { get; } = new(StringComparer.Ordinal);
        public List<object> Parts { get; } = new();

        public XNode(string name) => Name = name;
    }

    public static Tree CompileDocuments(List<PolicyDocument> rows)
    {
        var roots = new List<PolicyDocument>();
        foreach (PolicyDocument row in rows)
        {
            if (row.IsRoot)
            {
                roots.Add(row);
            }
        }
        if (roots.Count != 1)
        {
            var ids = new List<string>();
            foreach (PolicyDocument row in roots)
            {
                ids.Add(row.PolicyId);
            }
            throw new CompileException(string.Join(", ", ids),
                "a set needs exactly one root row, and this one has " + roots.Count);
        }
        var compiler = new Builder();
        var byId = new Dictionary<string, int>(StringComparer.Ordinal);
        int root = 0;
        for (int i = 0; i < rows.Count; i++)
        {
            PolicyDocument row = rows[i];
            compiler.Row = i;
            int node;
            try
            {
                node = compiler.Document(row.Document);
            }
            catch (Fault fault)
            {
                throw new CompileException(row.PolicyId, fault.Message);
            }
            if (byId.ContainsKey(row.PolicyId))
            {
                throw new CompileException(row.PolicyId, "two rows of the set carry this policy id");
            }
            byId[row.PolicyId] = node;
            if (row.IsRoot)
            {
                root = node;
            }
        }
        foreach (Pending reference in compiler.PendingRefs)
        {
            PolicyDocument row = rows[reference.Row];
            if (!byId.TryGetValue(reference.Target, out int target))
            {
                throw new CompileException(row.PolicyId,
                    "the reference to \"" + reference.Target + "\" names no row of the set");
            }
            if (compiler.Nodes[reference.Node].Body is ChildrenBody children)
            {
                children.Children[reference.Slot] = target;
            }
        }
        var tree = new Tree(compiler.Nodes, root, compiler.Variables, compiler.Designators, compiler.DesignatorTypes);
        int? cycle = CheckAcyclic(tree);
        if (cycle is not null)
        {
            throw new CompileException(tree.Nodes[cycle.Value].Id,
                "the policy references itself, directly or through others");
        }
        int? deep = TooDeep(tree);
        if (deep is not null)
        {
            string ident = tree.Nodes[deep.Value].Id;
            foreach (KeyValuePair<string, int> pair in byId)
            {
                if (pair.Value == deep.Value)
                {
                    ident = pair.Key;
                    break;
                }
            }
            throw new CompileException(ident, "policies nest more than " + MaxDepth + " deep");
        }
        BuildIndexes(tree);
        return tree;
    }

    static void BuildIndexes(Tree tree)
    {
        foreach (Node node in tree.Nodes)
        {
            var targets = new List<List<List<List<Match>>>>();
            if (node.Body is RulesBody rules)
            {
                foreach (Rule rule in rules.Rules)
                {
                    targets.Add(rule.Target);
                }
            }
            else if (node.Body is ChildrenBody children)
            {
                foreach (int child in children.Children)
                {
                    targets.Add(tree.Nodes[child].Target);
                }
            }
            node.Index = TargetIndex.Build(targets);
        }
    }

    static int? CheckAcyclic(Tree tree)
    {
        var marks = new int[tree.Nodes.Count];
        for (int start = 0; start < tree.Nodes.Count; start++)
        {
            if (marks[start] != 0)
            {
                continue;
            }
            marks[start] = 1;
            var stackNode = new int[tree.Nodes.Count * 2 + 2];
            var stackNext = new int[stackNode.Length];
            int top = 0;
            stackNode[0] = start;
            stackNext[0] = 0;
            while (top >= 0)
            {
                int node = stackNode[top];
                int nxt = stackNext[top];
                top--;
                List<int> children = tree.Nodes[node].Body is ChildrenBody body ? body.Children : new List<int>();
                if (nxt < children.Count)
                {
                    top++;
                    stackNode[top] = node;
                    stackNext[top] = nxt + 1;
                    int child = children[nxt];
                    if (marks[child] == 1)
                    {
                        return node;
                    }
                    if (marks[child] == 0)
                    {
                        marks[child] = 1;
                        top++;
                        if (top >= stackNode.Length)
                        {
                            return node;
                        }
                        stackNode[top] = child;
                        stackNext[top] = 0;
                    }
                }
                else
                {
                    marks[node] = 2;
                }
            }
        }
        return null;
    }

    static int? TooDeep(Tree tree)
    {
        var depth = new int[tree.Nodes.Count];
        for (int i = 0; i < depth.Length; i++)
        {
            depth[i] = 1;
        }
        for (int pass = 0; pass < MaxDepth + 1; pass++)
        {
            bool changed = false;
            for (int i = 0; i < tree.Nodes.Count; i++)
            {
                if (tree.Nodes[i].Body is ChildrenBody body)
                {
                    int deepest = 0;
                    foreach (int child in body.Children)
                    {
                        deepest = Math.Max(deepest, depth[child]);
                    }
                    deepest++;
                    if (deepest > depth[i])
                    {
                        depth[i] = deepest;
                        changed = true;
                    }
                    if (depth[i] > MaxDepth)
                    {
                        return i;
                    }
                }
            }
            if (!changed)
            {
                return null;
            }
        }
        return null;
    }

    public static bool NestsDeeperThan(string xml, int limit)
    {
        int i = 0;
        int depth = 0;
        int length = xml.Length;
        while (i < length)
        {
            int at = xml.IndexOf('<', i);
            if (at < 0)
            {
                break;
            }
            i = at;
            if (xml.AsSpan(i).StartsWith("<!--"))
            {
                i = SkipPast(xml, i, "-->");
            }
            else if (xml.AsSpan(i).StartsWith("<![CDATA["))
            {
                i = SkipPast(xml, i, "]]>");
            }
            else if (xml.AsSpan(i).StartsWith("<?"))
            {
                i = SkipPast(xml, i, "?>");
            }
            else if (xml.AsSpan(i).StartsWith("<!"))
            {
                i = SkipPast(xml, i, ">");
            }
            else if (xml.AsSpan(i).StartsWith("</"))
            {
                depth = Math.Max(0, depth - 1);
                i = SkipPast(xml, i, ">");
            }
            else
            {
                char? quote = null;
                int j = i + 1;
                while (j < length)
                {
                    char c = xml[j];
                    if (quote is null && (c == '"' || c == '\''))
                    {
                        quote = c;
                    }
                    else if (quote is not null && c == quote)
                    {
                        quote = null;
                    }
                    else if (quote is null && c == '>')
                    {
                        break;
                    }
                    j++;
                }
                bool prevSlash = j > 0 && j - 1 < length && xml[j - 1] == '/';
                if (!prevSlash || j == i + 1)
                {
                    depth++;
                    if (depth > limit)
                    {
                        return true;
                    }
                }
                i = Math.Min(j + 1, length);
            }
        }
        return false;
    }

    static int SkipPast(string xml, int start, string end)
    {
        int at = xml.IndexOf(end, start, StringComparison.Ordinal);
        return at < 0 ? xml.Length : at + end.Length;
    }

    static XNode ParseXml(string xml)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            IgnoreComments = true,
            IgnoreProcessingInstructions = true,
            IgnoreWhitespace = false,
            ConformanceLevel = ConformanceLevel.Document,
        };
        try
        {
            using var reader = XmlReader.Create(new StringReader(xml), settings);
            while (reader.Read())
            {
                if (reader.NodeType == XmlNodeType.Element)
                {
                    return ReadElement(reader);
                }
            }
        }
        catch (Fault)
        {
            throw;
        }
        catch (XmlException error)
        {
            if (xml.Contains("<!DOCTYPE", StringComparison.Ordinal) || xml.Contains("<!doctype", StringComparison.OrdinalIgnoreCase))
            {
                throw new Fault("the document is not well-formed XML: a doctype is refused");
            }
            throw new Fault("the document is not well-formed XML: " + error.Message);
        }
        catch (Exception error)
        {
            throw new Fault("the document is not well-formed XML: " + error.Message);
        }
        throw new Fault("the document is not well-formed XML: it has no root element");
    }

    static XNode ReadElement(XmlReader reader)
    {
        var node = new XNode(reader.LocalName);
        if (reader.HasAttributes)
        {
            while (reader.MoveToNextAttribute())
            {
                if (reader.Prefix == "xmlns" || reader.Name == "xmlns")
                {
                    continue;
                }
                node.Attrs[reader.LocalName] = reader.Value;
            }
            reader.MoveToElement();
        }
        if (reader.IsEmptyElement)
        {
            reader.Read();
            return node;
        }
        reader.Read();
        while (!reader.EOF)
        {
            if (reader.NodeType == XmlNodeType.EndElement)
            {
                reader.Read();
                break;
            }
            if (reader.NodeType == XmlNodeType.Element)
            {
                node.Parts.Add(ReadElement(reader));
                continue;
            }
            if (reader.NodeType is XmlNodeType.Text or XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace)
            {
                node.Parts.Add(reader.Value);
                reader.Read();
                continue;
            }
            reader.Read();
        }
        return node;
    }

    static List<XNode> Elements(XNode node)
    {
        var found = new List<XNode>();
        foreach (object part in node.Parts)
        {
            if (part is XNode child)
            {
                found.Add(child);
            }
        }
        return found;
    }

    static List<XNode> Named(XNode node, string name)
    {
        var found = new List<XNode>();
        foreach (XNode child in Elements(node))
        {
            if (child.Name == name)
            {
                found.Add(child);
            }
        }
        return found;
    }

    static XNode? First(XNode node, string name)
    {
        foreach (XNode child in Elements(node))
        {
            if (child.Name == name)
            {
                return child;
            }
        }
        return null;
    }

    static string TextOf(XNode node)
    {
        var outText = new System.Text.StringBuilder();
        void Walk(XNode current)
        {
            foreach (object part in current.Parts)
            {
                if (part is string text)
                {
                    outText.Append(text);
                }
                else if (part is XNode child)
                {
                    Walk(child);
                }
            }
        }
        Walk(node);
        return outText.ToString();
    }

    static string? Attribute(XNode node, string name)
    {
        if (!node.Attrs.TryGetValue(name, out string? value))
        {
            return null;
        }
        return value.Length == 0 ? null : value;
    }

    static string Required(XNode node, string name)
    {
        string? value = Attribute(node, name);
        if (value is null)
        {
            throw new Fault("<" + node.Name + "> lacks its " + name + " attribute");
        }
        return value;
    }

    static bool Flag(XNode node, string name)
    {
        node.Attrs.TryGetValue(name, out string? value);
        return value == "true" || value == "1";
    }

    static XNode OnlyChild(XNode node)
    {
        List<XNode> children = Elements(node);
        if (children.Count != 1)
        {
            throw new Fault("<" + node.Name + "> must hold exactly one expression");
        }
        return children[0];
    }

    static string? Strip(string text, string prefix) =>
        text.StartsWith(prefix, StringComparison.Ordinal) ? text[prefix.Length..] : null;

    static Alg? Algorithm(string uri, bool inPolicySet)
    {
        const string prefix = "urn:oasis:names:tc:xacml:";
        if (!uri.StartsWith(prefix, StringComparison.Ordinal))
        {
            return null;
        }
        string rest = uri[prefix.Length..];
        int colon = rest.IndexOf(':');
        if (colon < 0)
        {
            return null;
        }
        string version = rest[..colon];
        string after = rest[(colon + 1)..];
        string? name = inPolicySet ? Strip(after, "policy-combining-algorithm:") : Strip(after, "rule-combining-algorithm:");
        name ??= Strip(after, "policy-combining-algorithm:");
        name ??= Strip(after, "rule-combining-algorithm:");
        if (name is null)
        {
            return null;
        }
        bool policyLevel = after.StartsWith("policy-", StringComparison.Ordinal);
        string key = version + " " + name;
        if (key is "3.0 deny-overrides" or "3.0 ordered-deny-overrides")
        {
            return Alg.Of(AlgKind.DenyOverrides);
        }
        if (key is "3.0 permit-overrides" or "3.0 ordered-permit-overrides")
        {
            return Alg.Of(AlgKind.PermitOverrides);
        }
        if (key == "3.0 deny-unless-permit")
        {
            return Alg.Of(AlgKind.DenyUnlessPermit);
        }
        if (key == "3.0 permit-unless-deny")
        {
            return Alg.Of(AlgKind.PermitUnlessDeny);
        }
        if (key == "1.0 first-applicable")
        {
            return Alg.Of(AlgKind.FirstApplicable);
        }
        if (key == "1.0 only-one-applicable")
        {
            return policyLevel && inPolicySet ? Alg.Of(AlgKind.OnlyOneApplicable) : null;
        }
        if (key is "1.0 deny-overrides" or "1.1 ordered-deny-overrides")
        {
            return policyLevel ? Alg.LegacyPolicy(Effect.Deny) : Alg.LegacyRule(Effect.Deny);
        }
        if (key is "1.0 permit-overrides" or "1.1 ordered-permit-overrides")
        {
            return policyLevel ? Alg.LegacyPolicy(Effect.Permit) : Alg.LegacyRule(Effect.Permit);
        }
        return null;
    }

    static void References(Expr? expr, List<int> found)
    {
        if (expr is Variable variable)
        {
            found.Add(variable.Index);
        }
        else if (expr is Apply apply)
        {
            foreach (Expr arg in apply.Args)
            {
                References(arg, found);
            }
        }
    }

    sealed class Builder
    {
        public List<Node> Nodes { get; } = new();
        public List<Expr> Variables { get; } = new();
        public List<Designator> Designators { get; } = new();
        public List<DataType> DesignatorTypes { get; } = new();
        public List<Pending> PendingRefs { get; } = new();
        public int Row;
        readonly Dictionary<Designator, int> _interned = new();

        public int Document(string xml)
        {
            if (NestsDeeperThan(xml, MaxXmlDepth))
            {
                throw new Fault("the document's elements nest more than " + MaxXmlDepth + " deep");
            }
            XNode root = ParseXml(xml);
            if (root.Name == "Policy")
            {
                return Policy(root, 1);
            }
            if (root.Name == "PolicySet")
            {
                return PolicySet(root, 1);
            }
            throw new Fault("a policy document's root must be <Policy> or <PolicySet>, not <" + root.Name + ">");
        }

        int Push(Node node)
        {
            Nodes.Add(node);
            return Nodes.Count - 1;
        }

        int PolicySet(XNode node, int depth)
        {
            if (depth > MaxDepth)
            {
                throw new Fault("policies nest more than " + MaxDepth + " deep");
            }
            string ident = Required(node, "PolicySetId");
            string algId = Required(node, "PolicyCombiningAlgId");
            Alg? alg = Algorithm(algId, true);
            if (alg is null)
            {
                throw new Fault("unknown policy-combining algorithm \"" + algId + "\"");
            }
            List<List<List<Match>>> target = Target(First(node, "Target"));
            var children = new List<int>();
            var references = new List<Pending>();
            foreach (XNode child in Elements(node))
            {
                string name = child.Name;
                if (name == "Policy")
                {
                    children.Add(Policy(child, depth + 1));
                }
                else if (name == "PolicySet")
                {
                    children.Add(PolicySet(child, depth + 1));
                }
                else if (name is "PolicyIdReference" or "PolicySetIdReference")
                {
                    references.Add(new Pending
                    {
                        Node = 0,
                        Slot = children.Count,
                        Target = Values.TrimUnicode(TextOf(child)),
                        Row = Row,
                    });
                    children.Add(-1);
                }
            }
            List<Holder> obligations = Holders(node, "ObligationExpressions", "ObligationExpression", "ObligationId", "FulfillOn", null);
            List<Holder> advice = Holders(node, "AdviceExpressions", "AdviceExpression", "AdviceId", "AppliesTo", null);
            int index = Push(new Node(ident, target, alg, new ChildrenBody(children), obligations, advice));
            foreach (Pending reference in references)
            {
                PendingRefs.Add(new Pending
                {
                    Node = index,
                    Slot = reference.Slot,
                    Target = reference.Target,
                    Row = reference.Row,
                });
            }
            return index;
        }

        int Policy(XNode node, int depth)
        {
            if (depth > MaxDepth)
            {
                throw new Fault("policies nest more than " + MaxDepth + " deep");
            }
            string ident = Required(node, "PolicyId");
            string algId = Required(node, "RuleCombiningAlgId");
            Alg? alg = Algorithm(algId, false);
            if (alg is null)
            {
                throw new Fault("unknown rule-combining algorithm \"" + algId + "\"");
            }
            var scope = new Dictionary<string, int>(StringComparer.Ordinal);
            List<XNode> definitions = Named(node, "VariableDefinition");
            int baseIndex = Variables.Count;
            for (int i = 0; i < definitions.Count; i++)
            {
                string variable = Required(definitions[i], "VariableId");
                if (scope.ContainsKey(variable))
                {
                    throw new Fault("VariableId \"" + variable + "\" is defined twice");
                }
                scope[variable] = baseIndex + i;
                Variables.Add(BadLiteral.Instance);
            }
            for (int i = 0; i < definitions.Count; i++)
            {
                Variables[baseIndex + i] = Expression(OnlyChild(definitions[i]), scope, 0);
            }
            CheckVariables(baseIndex, definitions.Count);
            List<List<List<Match>>> target = Target(First(node, "Target"));
            var rules = new List<Rule>();
            var ruleIds = new HashSet<string>(StringComparer.Ordinal);
            foreach (XNode rule in Named(node, "Rule"))
            {
                string ruleId = Required(rule, "RuleId");
                if (!ruleIds.Add(ruleId))
                {
                    throw new Fault("RuleId \"" + ruleId + "\" appears twice");
                }
                rules.Add(RuleOf(rule, scope));
            }
            List<Holder> obligations = Holders(node, "ObligationExpressions", "ObligationExpression", "ObligationId", "FulfillOn", scope);
            List<Holder> advice = Holders(node, "AdviceExpressions", "AdviceExpression", "AdviceId", "AppliesTo", scope);
            return Push(new Node(ident, target, alg, new RulesBody(rules), obligations, advice));
        }

        void CheckVariables(int baseIndex, int count)
        {
            var depends = new List<List<int>>();
            for (int i = 0; i < count; i++)
            {
                var found = new List<int>();
                References(Variables[baseIndex + i], found);
                var local = new List<int>();
                foreach (int variable in found)
                {
                    int relative = variable - baseIndex;
                    if (relative >= 0 && relative < count)
                    {
                        local.Add(relative);
                    }
                }
                depends.Add(local);
            }
            var marks = new int[count];
            for (int start = 0; start < count; start++)
            {
                if (marks[start] != 0)
                {
                    continue;
                }
                marks[start] = 1;
                var stackVar = new int[count * 2 + 2];
                var stackNext = new int[stackVar.Length];
                int top = 0;
                stackVar[0] = start;
                stackNext[0] = 0;
                while (top >= 0)
                {
                    int variable = stackVar[top];
                    int nxt = stackNext[top];
                    top--;
                    List<int> edges = depends[variable];
                    if (nxt < edges.Count)
                    {
                        top++;
                        stackVar[top] = variable;
                        stackNext[top] = nxt + 1;
                        int other = edges[nxt];
                        if (marks[other] == 1)
                        {
                            throw new Fault("a VariableDefinition refers to itself, directly or through another");
                        }
                        if (marks[other] == 0)
                        {
                            marks[other] = 1;
                            top++;
                            stackVar[top] = other;
                            stackNext[top] = 0;
                        }
                    }
                    else
                    {
                        marks[variable] = 2;
                    }
                }
            }
        }

        Rule RuleOf(XNode node, Dictionary<string, int> scope)
        {
            string effectText = Required(node, "Effect");
            Effect? effect = Effects.Parse(effectText);
            if (effect is null)
            {
                throw new Fault("a Rule's Effect cannot be \"" + effectText + "\"");
            }
            XNode? condition = First(node, "Condition");
            Expr? conditionExpr = condition is null ? null : Expression(OnlyChild(condition), scope, 0);
            return new Rule(
                effect.Value,
                Target(First(node, "Target")),
                conditionExpr,
                Holders(node, "ObligationExpressions", "ObligationExpression", "ObligationId", "FulfillOn", scope),
                Holders(node, "AdviceExpressions", "AdviceExpression", "AdviceId", "AppliesTo", scope));
        }

        List<Holder> Holders(XNode parent, string wrapper, string item, string idAttribute, string onAttribute, Dictionary<string, int>? scope)
        {
            XNode? container = First(parent, wrapper);
            if (container is null)
            {
                return new List<Holder>();
            }
            var holders = new List<Holder>();
            foreach (XNode node in Named(container, item))
            {
                var assignments = new List<AssignmentExpr>();
                foreach (XNode assignment in Named(node, "AttributeAssignmentExpression"))
                {
                    assignments.Add(new AssignmentExpr(
                        Required(assignment, "AttributeId"),
                        Attribute(assignment, "Category"),
                        Attribute(assignment, "Issuer"),
                        Expression(OnlyChild(assignment), scope, 0)));
                }
                holders.Add(new Holder(Required(node, idAttribute), Effects.Parse(Required(node, onAttribute)), assignments));
            }
            return holders;
        }

        List<List<List<Match>>> Target(XNode? node)
        {
            var target = new List<List<List<Match>>>();
            if (node is null)
            {
                return target;
            }
            foreach (XNode anyOf in Named(node, "AnyOf"))
            {
                var alls = new List<List<Match>>();
                foreach (XNode allOf in Named(anyOf, "AllOf"))
                {
                    var matches = new List<Match>();
                    foreach (XNode match in Named(allOf, "Match"))
                    {
                        matches.Add(MatchOf(match));
                    }
                    if (matches.Count == 0)
                    {
                        throw new Fault("<AllOf> must hold at least one <Match>");
                    }
                    alls.Add(matches);
                }
                if (alls.Count == 0)
                {
                    throw new Fault("<AnyOf> must hold at least one <AllOf>");
                }
                target.Add(alls);
            }
            return target;
        }

        Match MatchOf(XNode node)
        {
            string matchId = Required(node, "MatchId");
            Func? func = Functions.Lookup(matchId);
            if (func is null)
            {
                throw new Fault("unknown function \"" + matchId + "\"");
            }
            XNode? literal = First(node, "AttributeValue");
            if (literal is null)
            {
                throw new Fault("<Match> must hold an <AttributeValue>");
            }
            XNode? attribute = First(node, "AttributeDesignator") ?? First(node, "AttributeSelector");
            if (attribute is null)
            {
                throw new Fault("<Match> must hold an <AttributeDesignator> or an <AttributeSelector>");
            }
            Expr literalExpr = Expression(literal, null, 0);
            return new Match(Functions.Precompile(func, literalExpr), literalExpr, Expression(attribute, null, 0));
        }

        int Intern(Designator designator)
        {
            if (_interned.TryGetValue(designator, out int existing))
            {
                return existing;
            }
            int ident = Designators.Count;
            DesignatorTypes.Add(DataTypes.FromUri(designator.DataTypeUri));
            Designators.Add(designator);
            _interned[designator] = ident;
            return ident;
        }

        Expr Expression(XNode node, Dictionary<string, int>? scope, int depth)
        {
            if (depth > MaxDepth)
            {
                throw new Fault("an expression nests more than " + MaxDepth + " deep");
            }
            string name = node.Name;
            if (name == "AttributeValue")
            {
                DataType kind = DataTypes.FromUri(Required(node, "DataType"));
                Value? parsed = Values.Parse(kind, TextOf(node));
                if (parsed is null)
                {
                    return BadLiteral.Instance;
                }
                return new Literal(Bag.One(kind, parsed));
            }
            if (name == "AttributeDesignator")
            {
                var designator = new Designator(
                    Required(node, "Category"),
                    Required(node, "AttributeId"),
                    Values.CanonicalUri(Required(node, "DataType")),
                    Attribute(node, "Issuer"));
                return new DesignatorExpr(Intern(designator), Flag(node, "MustBePresent"));
            }
            if (name == "AttributeSelector")
            {
                Required(node, "Category");
                Required(node, "Path");
                Required(node, "DataType");
                return Selector.Instance;
            }
            if (name == "Apply")
            {
                string functionId = Required(node, "FunctionId");
                Func? func = Functions.Lookup(functionId);
                if (func is null)
                {
                    throw new Fault("unknown function \"" + functionId + "\"");
                }
                var args = new List<Expr>();
                foreach (XNode child in Elements(node))
                {
                    if (child.Name != "Description")
                    {
                        args.Add(Expression(child, scope, depth + 1));
                    }
                }
                Expr? first = args.Count > 0 ? args[0] : null;
                return new Apply(Functions.Precompile(func, first), args);
            }
            if (name == "Function")
            {
                string functionId = Required(node, "FunctionId");
                Func? func = Functions.Lookup(functionId);
                if (func is null)
                {
                    throw new Fault("unknown function \"" + functionId + "\"");
                }
                return new FunctionRef(func);
            }
            if (name == "VariableReference")
            {
                string variable = Required(node, "VariableId");
                if (scope is null || !scope.TryGetValue(variable, out int index))
                {
                    throw new Fault("VariableReference names \"" + variable + "\", which no VariableDefinition of the Policy defines");
                }
                return new Variable(index);
            }
            throw new Fault("<" + name + "> is not a XACML expression");
        }
    }
}

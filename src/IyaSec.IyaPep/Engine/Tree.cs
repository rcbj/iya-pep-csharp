// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.IyaPep.Engine;

public sealed class Match
{
    public Func Func { get; }
    public Expr Literal { get; }
    public Expr Attribute { get; }

    public Match(Func func, Expr literal, Expr attribute)
    {
        Func = func;
        Literal = literal;
        Attribute = attribute;
    }
}

public sealed class AssignmentExpr
{
    public string AttributeId { get; }
    public string? Category { get; }
    public string? Issuer { get; }
    public Expr Expr { get; }

    public AssignmentExpr(string attributeId, string? category, string? issuer, Expr expr)
    {
        AttributeId = attributeId;
        Category = category;
        Issuer = issuer;
        Expr = expr;
    }
}

public sealed class Holder
{
    public string Id { get; }
    public Effect? On { get; }
    public List<AssignmentExpr> Assignments { get; }

    public Holder(string id, Effect? on, List<AssignmentExpr> assignments)
    {
        Id = id;
        On = on;
        Assignments = assignments;
    }
}

public sealed class Rule
{
    public Effect Effect { get; }
    public List<List<List<Match>>> Target { get; }
    public Expr? Condition { get; }
    public List<Holder> Obligations { get; }
    public List<Holder> Advice { get; }

    public Rule(Effect effect, List<List<List<Match>>> target, Expr? condition, List<Holder> obligations, List<Holder> advice)
    {
        Effect = effect;
        Target = target;
        Condition = condition;
        Obligations = obligations;
        Advice = advice;
    }
}

public sealed class RulesBody
{
    public List<Rule> Rules { get; }

    public RulesBody(List<Rule> rules)
    {
        Rules = rules;
    }
}

public sealed class ChildrenBody
{
    public List<int> Children { get; }

    public ChildrenBody(List<int> children)
    {
        Children = children;
    }
}

public sealed class Node
{
    public string Id { get; }
    public List<List<List<Match>>> Target { get; }
    public Alg Alg { get; }
    public object Body { get; }
    public TargetIndex? Index { get; set; }
    public List<Holder> Obligations { get; }
    public List<Holder> Advice { get; }

    public Node(string id, List<List<List<Match>>> target, Alg alg, object body, List<Holder> obligations, List<Holder> advice)
    {
        Id = id;
        Target = target;
        Alg = alg;
        Body = body;
        Obligations = obligations;
        Advice = advice;
    }
}

public sealed class Tree
{
    public List<Node> Nodes { get; }
    public int Root { get; }
    public List<Expr> Variables { get; }
    public List<Designator> Designators { get; }
    public List<DataType> DesignatorTypes { get; }

    public Tree(List<Node> nodes, int root, List<Expr> variables, List<Designator> designators, List<DataType> designatorTypes)
    {
        Nodes = nodes;
        Root = root;
        Variables = variables;
        Designators = designators;
        DesignatorTypes = designatorTypes;
    }
}

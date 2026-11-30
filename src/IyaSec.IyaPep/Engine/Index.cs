// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Numerics;

namespace IyaSec.IyaPep.Engine;

/// <summary>Skip children whose target cannot match the request.</summary>
public sealed class TargetIndex
{
    readonly record struct IndexKey(int Kind, string Text, BigInteger Number, bool Flag);

    sealed class Group
    {
        public int Designator { get; }
        public Dictionary<IndexKey, List<int>> ByKey { get; } = new();
        public List<int> Members { get; } = new();

        public Group(int designator) => Designator = designator;
    }

    readonly List<Group> _groups;
    readonly List<int> _unkeyed;
    readonly int _len;

    TargetIndex(List<Group> groups, List<int> unkeyed, int length)
    {
        _groups = groups;
        _unkeyed = unkeyed;
        _len = length;
    }

    public delegate Bag BagLookup(int designator);

    public static TargetIndex? Build(List<List<List<List<Match>>>> targets)
    {
        var groups = new List<Group>();
        var unkeyed = new List<int>();
        int length = targets.Count;
        for (int child = 0; child < targets.Count; child++)
        {
            (int Designator, List<IndexKey> Keys)? keying = KeysOf(targets[child]);
            if (keying is null)
            {
                unkeyed.Add(child);
                continue;
            }
            int designator = keying.Value.Designator;
            Group? group = null;
            foreach (Group candidate in groups)
            {
                if (candidate.Designator == designator)
                {
                    group = candidate;
                    break;
                }
            }
            if (group is null)
            {
                group = new Group(designator);
                groups.Add(group);
            }
            group.Members.Add(child);
            foreach (IndexKey key in keying.Value.Keys)
            {
                if (!group.ByKey.TryGetValue(key, out List<int>? children))
                {
                    children = new List<int>();
                    group.ByKey[key] = children;
                }
                if (children.Count == 0 || children[^1] != child)
                {
                    children.Add(child);
                }
            }
        }
        int keyed = 0;
        foreach (Group group in groups)
        {
            keyed += group.Members.Count;
        }
        if (keyed < 2)
        {
            return null;
        }
        return new TargetIndex(groups, unkeyed, length);
    }

    public bool[] Candidates(BagLookup bags)
    {
        var chosen = new bool[_len];
        foreach (int child in _unkeyed)
        {
            chosen[child] = true;
        }
        foreach (Group group in _groups)
        {
            try
            {
                Bag bag = bags(group.Designator);
                foreach (Value value in bag.Values)
                {
                    IndexKey? key = KeyOf(value);
                    if (key is null)
                    {
                        continue;
                    }
                    if (group.ByKey.TryGetValue(key.Value, out List<int>? children))
                    {
                        foreach (int child in children)
                        {
                            chosen[child] = true;
                        }
                    }
                }
            }
            catch (Indet)
            {
                foreach (int child in group.Members)
                {
                    chosen[child] = true;
                }
            }
        }
        return chosen;
    }

    static (int Designator, List<IndexKey> Keys)? KeysOf(List<List<List<Match>>> target)
    {
        foreach (List<List<Match>> anyOf in target)
        {
            int? designator = null;
            var keys = new List<IndexKey>();
            bool keyed = true;
            foreach (List<Match> allOf in anyOf)
            {
                int? ident = null;
                IndexKey? key = null;
                foreach (Match match in allOf)
                {
                    if (match.Func.Kind != FuncKind.Equal)
                    {
                        continue;
                    }
                    DataType? type = match.Func.Type;
                    if (type is not (DataType.String or DataType.AnyUri or DataType.Integer or DataType.Boolean))
                    {
                        continue;
                    }
                    if (match.Attribute is not DesignatorExpr attribute || attribute.MustBePresent)
                    {
                        continue;
                    }
                    if (match.Literal is not Literal literal || literal.Bag.Values.Count == 0)
                    {
                        continue;
                    }
                    key = KeyOf(literal.Bag.Values[0]);
                    if (key is null)
                    {
                        continue;
                    }
                    ident = attribute.Id;
                    break;
                }
                if (ident is null)
                {
                    keyed = false;
                    break;
                }
                if (designator is null)
                {
                    designator = ident;
                }
                else if (designator != ident)
                {
                    keyed = false;
                    break;
                }
                keys.Add(key!.Value);
            }
            if (keyed && designator is not null)
            {
                return (designator.Value, keys);
            }
        }
        return null;
    }

    static IndexKey? KeyOf(Value value) => value switch
    {
        StrVal s => new IndexKey(1, s.Text, BigInteger.Zero, false),
        AnyUri u => new IndexKey(2, u.Text, BigInteger.Zero, false),
        IntVal i => new IndexKey(3, "", i.Number, false),
        BoolVal b => new IndexKey(4, "", BigInteger.Zero, b.Flag),
        _ => null,
    };
}

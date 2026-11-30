// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.IyaPep.Engine;

/// <summary>A compiled set of policies: the root and everything it references.</summary>
public sealed class Policies
{
    readonly Tree _tree;
    readonly int _documents;

    Policies(Tree tree, int documents)
    {
        _tree = tree;
        _documents = documents;
    }

    public static Policies Compile(List<PolicyDocument> rows) =>
        new(Compiler.CompileDocuments(rows), rows.Count);

    public EngineResponse Evaluate(Request request, DateTimeOffset now, Resolver? resolver = null) =>
        Evaluator.Evaluate(_tree, request, UnixSeconds(now), resolver ?? new NoResolver());

    public EngineResponse Evaluate(Request request, long unixSeconds, Resolver? resolver = null) =>
        Evaluator.Evaluate(_tree, request, unixSeconds, resolver ?? new NoResolver());

    public List<Designator> Designators(string category)
    {
        var found = new List<Designator>();
        foreach (Designator designator in _tree.Designators)
        {
            if (designator.Category == category)
            {
                found.Add(designator);
            }
        }
        found.Sort();
        return found;
    }

    public int Size => _documents;

    /// <summary>The compiled tree. Tests read the target index.</summary>
    internal Tree Compiled => _tree;

    public bool IsEmpty => Size == 0;

    public static long UnixSeconds(DateTimeOffset now)
    {
        long ticks = now.ToUniversalTime().UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks;
        return ticks / TimeSpan.TicksPerSecond;
    }
}

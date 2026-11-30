// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.IyaPep.Engine;

/// <summary>Evaluation of one request against the compiled tree.</summary>
public static class Evaluator
{
    const string CurrentTime = "urn:oasis:names:tc:xacml:1.0:environment:current-time";
    const string CurrentDate = "urn:oasis:names:tc:xacml:1.0:environment:current-date";
    const string CurrentDateTime = "urn:oasis:names:tc:xacml:1.0:environment:current-dateTime";

    enum Ext
    {
        Permit,
        Deny,
        NotApplicable,
        IndD,
        IndP,
        IndDp,
    }

    enum MatchResult
    {
        Match,
        NoMatch,
        Indeterminate,
    }

    sealed class Outcome
    {
        public Ext Decision;
        public StatusCode? Status;
        public List<EngineObligation> Obligations;
        public List<EngineObligation> Advice;

        public Outcome(Ext decision, StatusCode? status, List<EngineObligation> obligations, List<EngineObligation> advice)
        {
            Decision = decision;
            Status = status;
            Obligations = obligations;
            Advice = advice;
        }

        public static Outcome Of(Ext decision) => new(decision, null, new List<EngineObligation>(), new List<EngineObligation>());

        public static Outcome Failed(Ext decision, Indet error) =>
            new(decision, error.Status, new List<EngineObligation>(), new List<EngineObligation>());
    }

    sealed class TargetResult
    {
        public MatchResult Result;
        public Indet? Error;

        public TargetResult(MatchResult result, Indet? error)
        {
            Result = result;
            Error = error;
        }
    }

    sealed class Slot
    {
        public Bag? Bag;
        public Indet? Error;
    }

    sealed class Gathered
    {
        public StatusCode? Status;
        public List<EngineObligation> PermitObligations { get; } = new();
        public List<EngineObligation> PermitAdvice { get; } = new();
        public List<EngineObligation> DenyObligations { get; } = new();
        public List<EngineObligation> DenyAdvice { get; } = new();

        public Ext Add(Outcome outcome)
        {
            if (Status is null)
            {
                Status = outcome.Status;
            }
            if (outcome.Decision == Ext.Permit)
            {
                PermitObligations.AddRange(outcome.Obligations);
                PermitAdvice.AddRange(outcome.Advice);
            }
            else if (outcome.Decision == Ext.Deny)
            {
                DenyObligations.AddRange(outcome.Obligations);
                DenyAdvice.AddRange(outcome.Advice);
            }
            return outcome.Decision;
        }

        public Outcome Finish(Ext decision)
        {
            List<EngineObligation> obligations;
            List<EngineObligation> advice;
            if (decision == Ext.Permit)
            {
                obligations = PermitObligations;
                advice = PermitAdvice;
            }
            else if (decision == Ext.Deny)
            {
                obligations = DenyObligations;
                advice = DenyAdvice;
            }
            else
            {
                obligations = new List<EngineObligation>();
                advice = new List<EngineObligation>();
            }
            return new Outcome(decision, Status, obligations, advice);
        }
    }

    delegate Outcome ChildAt(int index);

    sealed class Eval
    {
        readonly Tree _tree;
        readonly Request _request;
        readonly Resolver _resolver;
        readonly long _now;
        readonly Slot?[] _bags;
        readonly Slot?[] _variables;

        public Eval(Tree tree, Request request, long now, Resolver resolver)
        {
            _tree = tree;
            _request = request;
            _resolver = resolver;
            _now = now;
            _bags = new Slot?[tree.Designators.Count];
            _variables = new Slot?[tree.Variables.Count];
        }

        public Bag Designator(int ident)
        {
            Slot? slot = ident >= 0 && ident < _bags.Length ? _bags[ident] : null;
            if (slot is not null)
            {
                if (slot.Error is not null)
                {
                    throw slot.Error;
                }
                return slot.Bag!;
            }
            Bag? bag = null;
            Indet? error = null;
            try
            {
                bag = Resolve(ident);
            }
            catch (Indet caught)
            {
                error = caught;
            }
            if (ident >= 0 && ident < _bags.Length)
            {
                _bags[ident] = new Slot { Bag = bag, Error = error };
            }
            if (error is not null)
            {
                throw error;
            }
            return bag!;
        }

        Bag Resolve(int ident)
        {
            Designator designator = _tree.Designators[ident];
            DataType kind = _tree.DesignatorTypes[ident];
            var values = new List<Value>();
            foreach (Category? category in _request.Categories)
            {
                if (category is null || designator.Category != category.CategoryUri)
                {
                    continue;
                }
                foreach (Attribute? attribute in category.Attributes)
                {
                    if (attribute is null || designator.AttributeId != attribute.AttributeId)
                    {
                        continue;
                    }
                    if (designator.Issuer is not null && designator.Issuer != attribute.Issuer)
                    {
                        continue;
                    }
                    foreach (AttributeValue value in attribute.Values)
                    {
                        Take(kind, designator.DataTypeUri, value, values);
                    }
                }
            }
            if (values.Count == 0)
            {
                List<AttributeValue>? resolved = _resolver.Resolve(designator);
                if (resolved is not null)
                {
                    foreach (AttributeValue value in resolved)
                    {
                        Take(kind, designator.DataTypeUri, value, values);
                    }
                }
            }
            if (values.Count == 0 && Names.Environment == designator.Category)
            {
                Shape? shape = null;
                if (designator.AttributeId == CurrentDateTime && kind == DataType.DateTime)
                {
                    shape = Shape.DateTime;
                }
                else if (designator.AttributeId == CurrentDate && kind == DataType.Date)
                {
                    shape = Shape.Date;
                }
                else if (designator.AttributeId == CurrentTime && kind == DataType.Time)
                {
                    shape = Shape.Time;
                }
                if (shape is not null)
                {
                    values.Add(new TemporalVal(Values.NowTemporal(_now, shape.Value)));
                }
            }
            return Bag.FromList(kind, values);
        }

        public Bag Variable(int index)
        {
            if (index < 0 || index >= _variables.Length)
            {
                throw Indet.Syntax("an unknown variable");
            }
            Slot? slot = _variables[index];
            if (slot is not null)
            {
                if (slot.Error is not null)
                {
                    throw slot.Error;
                }
                return slot.Bag!;
            }
            Bag? bag = null;
            Indet? error = null;
            try
            {
                Expr? expr = _tree.Variables[index];
                bag = expr is null ? null : ExprOf(expr);
                if (bag is null)
                {
                    throw Indet.Syntax("an unknown variable");
                }
            }
            catch (Indet caught)
            {
                error = caught;
            }
            _variables[index] = new Slot { Bag = bag, Error = error };
            if (error is not null)
            {
                throw error;
            }
            return bag!;
        }

        public Bag ExprOf(Expr expr)
        {
            if (expr is Literal literal)
            {
                return literal.Bag;
            }
            if (expr is BadLiteral)
            {
                throw Indet.Syntax("a literal is not a valid lexical form of its type");
            }
            if (expr is DesignatorExpr designator)
            {
                Bag bag = Designator(designator.Id);
                if (designator.MustBePresent && bag.Count == 0)
                {
                    throw Indet.Missing("a MustBePresent attribute is absent");
                }
                return bag;
            }
            if (expr is Selector)
            {
                throw Indet.Processing("AttributeSelector needs XPath, which this engine does not evaluate");
            }
            if (expr is Variable variable)
            {
                return Variable(variable.Index);
            }
            if (expr is FunctionRef)
            {
                throw Indet.Syntax("a <Function> is only an argument of a higher-order function");
            }
            if (expr is Apply apply)
            {
                if (apply.Func.IsLazy())
                {
                    return Functions.CallLazy(apply.Func, apply.Args, ExprOf);
                }
                var args = new List<Bag>(apply.Args.Count);
                foreach (Expr arg in apply.Args)
                {
                    args.Add(ExprOf(arg));
                }
                return Functions.Call(apply.Func, args);
            }
            throw Indet.Processing("an expression could not be evaluated");
        }

        bool Matches(Match match)
        {
            Bag bag = ExprOf(match.Attribute);
            Bag literal = ExprOf(match.Literal);
            Indet? first = null;
            foreach (Value value in bag.Values)
            {
                try
                {
                    Bag result = Functions.Call(match.Func, new List<Bag> { literal, Bag.One(bag.Ty, value) });
                    if (result.Values.Count == 1 && result.Values[0] is BoolVal flag && flag.Flag)
                    {
                        return true;
                    }
                }
                catch (Indet error)
                {
                    first ??= error;
                }
            }
            if (first is not null)
            {
                throw first;
            }
            return false;
        }

        TargetResult Target(List<List<List<Match>>> target)
        {
            Indet? error = null;
            foreach (List<List<Match>> anyOf in target)
            {
                Indet? anyError = null;
                bool indeterminate = false;
                bool matched = false;
                foreach (List<Match> allOf in anyOf)
                {
                    Indet? allError = null;
                    bool noMatch = false;
                    foreach (Match match in allOf)
                    {
                        try
                        {
                            if (!Matches(match))
                            {
                                noMatch = true;
                                break;
                            }
                        }
                        catch (Indet caught)
                        {
                            allError ??= caught;
                        }
                    }
                    if (noMatch)
                    {
                        continue;
                    }
                    if (allError is null)
                    {
                        matched = true;
                        break;
                    }
                    indeterminate = true;
                    anyError ??= allError;
                }
                if (matched)
                {
                    continue;
                }
                if (!indeterminate)
                {
                    return new TargetResult(MatchResult.NoMatch, null);
                }
                error ??= anyError ?? Indet.Processing("a Target could not be evaluated");
            }
            if (error is not null)
            {
                return new TargetResult(MatchResult.Indeterminate, error);
            }
            return new TargetResult(MatchResult.Match, null);
        }

        Outcome RuleOf(Rule rule)
        {
            Ext failed = FailedExt(rule.Effect);
            TargetResult matched = Target(rule.Target);
            if (matched.Result == MatchResult.NoMatch)
            {
                return Outcome.Of(Ext.NotApplicable);
            }
            if (matched.Result == MatchResult.Indeterminate)
            {
                Indet error = matched.Error ?? Indet.Processing("a Target could not be evaluated");
                return Outcome.Failed(failed, error);
            }
            if (rule.Condition is not null)
            {
                Bag bag;
                try
                {
                    bag = ExprOf(rule.Condition);
                }
                catch (Indet error)
                {
                    return Outcome.Failed(failed, error);
                }
                bool holds;
                try
                {
                    holds = bag.AsBoolean();
                }
                catch (Indet)
                {
                    return Outcome.Failed(failed, Indet.Processing("a Condition must evaluate to exactly one boolean"));
                }
                if (!holds)
                {
                    return Outcome.Of(Ext.NotApplicable);
                }
            }
            Ext decision = OfEffect(rule.Effect);
            try
            {
                List<EngineObligation> obligations = Collect(rule.Obligations, decision);
                List<EngineObligation> advice = Collect(rule.Advice, decision);
                return new Outcome(decision, null, obligations, advice);
            }
            catch (Indet error)
            {
                return Outcome.Failed(failed, error);
            }
        }

        public Outcome Node(int index)
        {
            Node current = _tree.Nodes[index];
            TargetResult matched = Target(current.Target);
            if (matched.Result == MatchResult.NoMatch)
            {
                return Outcome.Of(Ext.NotApplicable);
            }
            if (matched.Result == MatchResult.Indeterminate)
            {
                Indet error = matched.Error ?? Indet.Processing("a Target could not be evaluated");
                return Outcome.Failed(Ext.IndDp, error);
            }
            bool[]? candidates = current.Index?.Candidates(Designator);
            if (current.Body is RulesBody rules)
            {
                List<Rule> list = rules.Rules;
                return Attach(current, Combine(current, list.Count, i =>
                    Skip(candidates, i) ? Outcome.Of(Ext.NotApplicable) : RuleOf(list[i])));
            }
            var children = ((ChildrenBody)current.Body).Children;
            if (current.Alg.Kind == AlgKind.OnlyOneApplicable)
            {
                (Outcome picked, bool refusal) = OnlyOne(children, candidates);
                if (refusal)
                {
                    return picked;
                }
                return Attach(current, picked);
            }
            return Attach(current, Combine(current, children.Count, i =>
                Skip(candidates, i) ? Outcome.Of(Ext.NotApplicable) : Node(children[i])));
        }

        (Outcome, bool) OnlyOne(List<int> children, bool[]? candidates)
        {
            int? selected = null;
            for (int i = 0; i < children.Count; i++)
            {
                if (Skip(candidates, i))
                {
                    continue;
                }
                int child = children[i];
                TargetResult matched = Target(_tree.Nodes[child].Target);
                if (matched.Result == MatchResult.Indeterminate)
                {
                    Indet error = matched.Error ?? Indet.Processing("a Target could not be evaluated");
                    return (Outcome.Failed(Ext.IndDp, error), true);
                }
                if (matched.Result == MatchResult.Match)
                {
                    if (selected is not null)
                    {
                        return (Outcome.Failed(Ext.IndDp, Indet.Processing("more than one policy of an only-one-applicable set applies")), true);
                    }
                    selected = child;
                }
            }
            if (selected is null)
            {
                return (Outcome.Of(Ext.NotApplicable), false);
            }
            return (Node(selected.Value), false);
        }

        Outcome Attach(Node node, Outcome outcome)
        {
            if (outcome.Decision is Ext.Permit or Ext.Deny)
            {
                outcome.Obligations.AddRange(Collect(node.Obligations, outcome.Decision));
                outcome.Advice.AddRange(Collect(node.Advice, outcome.Decision));
            }
            return outcome;
        }

        List<EngineObligation> Collect(List<Holder> holders, Ext decision)
        {
            var resolved = new List<EngineObligation>();
            foreach (Holder holder in holders)
            {
                if (holder.On is null || OfEffect(holder.On.Value) != decision)
                {
                    continue;
                }
                var assignments = new List<Assignment>();
                foreach (AssignmentExpr assignment in holder.Assignments)
                {
                    Assign(assignment, assignments);
                }
                resolved.Add(new EngineObligation(holder.Id, assignments));
            }
            return resolved;
        }

        void Assign(AssignmentExpr assignment, List<Assignment> output)
        {
            Bag bag = ExprOf(assignment.Expr);
            string? dataType = bag.Ty.Uri();
            if (dataType is null)
            {
                throw Indet.Syntax("an assignment's datatype is unknown");
            }
            foreach (Value value in bag.Values)
            {
                string? written = Values.Write(bag.Ty, value);
                if (written is null)
                {
                    throw Indet.Syntax("an assignment's value cannot be written");
                }
                output.Add(new Assignment(assignment.AttributeId, assignment.Category, assignment.Issuer, dataType, written));
            }
        }

        Outcome Combine(Node node, int count, ChildAt child)
        {
            var gathered = new Gathered();
            AlgKind kind = node.Alg.Kind;
            Ext decision;
            if (kind is AlgKind.DenyOverrides or AlgKind.PermitOverrides)
            {
                bool denyWins = kind == AlgKind.DenyOverrides;
                Ext wins = denyWins ? Ext.Deny : Ext.Permit;
                Ext loses = denyWins ? Ext.Permit : Ext.Deny;
                bool seenD = false;
                bool seenP = false;
                bool seenDp = false;
                bool sawLoser = false;
                for (int i = 0; i < count; i++)
                {
                    Ext found = gathered.Add(child(i));
                    if (found == wins)
                    {
                        return gathered.Finish(wins);
                    }
                    if (found == loses)
                    {
                        sawLoser = true;
                    }
                    if (found == Ext.IndD)
                    {
                        seenD = true;
                    }
                    else if (found == Ext.IndP)
                    {
                        seenP = true;
                    }
                    else if (found == Ext.IndDp)
                    {
                        seenDp = true;
                    }
                }
                bool winInd = denyWins ? seenD : seenP;
                bool loseInd = denyWins ? seenP : seenD;
                Ext winExt = denyWins ? Ext.IndD : Ext.IndP;
                Ext loseExt = denyWins ? Ext.IndP : Ext.IndD;
                if (seenDp || (winInd && (loseInd || sawLoser)))
                {
                    decision = Ext.IndDp;
                }
                else if (winInd)
                {
                    decision = winExt;
                }
                else if (sawLoser)
                {
                    decision = loses;
                }
                else if (loseInd)
                {
                    decision = loseExt;
                }
                else
                {
                    decision = Ext.NotApplicable;
                }
            }
            else if (kind is AlgKind.DenyUnlessPermit or AlgKind.PermitUnlessDeny)
            {
                bool permitWins = kind == AlgKind.DenyUnlessPermit;
                Ext wins = permitWins ? Ext.Permit : Ext.Deny;
                for (int i = 0; i < count; i++)
                {
                    if (gathered.Add(child(i)) == wins)
                    {
                        return gathered.Finish(wins);
                    }
                }
                decision = permitWins ? Ext.Deny : Ext.Permit;
            }
            else if (kind == AlgKind.FirstApplicable)
            {
                for (int i = 0; i < count; i++)
                {
                    Ext found = gathered.Add(child(i));
                    if (found == Ext.NotApplicable)
                    {
                        continue;
                    }
                    if (IsIndeterminate(found))
                    {
                        return gathered.Finish(Ext.IndDp);
                    }
                    return gathered.Finish(found);
                }
                decision = Ext.NotApplicable;
            }
            else if (kind is AlgKind.LegacyRuleOverrides or AlgKind.LegacyPolicyOverrides)
            {
                Effect effect = node.Alg.Effect ?? Effect.Deny;
                Ext overriding = OfEffect(effect);
                Ext other = effect == Effect.Deny ? Ext.Permit : Ext.Deny;
                Ext couldOverride = effect == Effect.Deny ? Ext.IndD : Ext.IndP;
                bool error = false;
                bool potential = false;
                bool sawOther = false;
                for (int i = 0; i < count; i++)
                {
                    Ext found = gathered.Add(child(i));
                    if (found == overriding)
                    {
                        return gathered.Finish(overriding);
                    }
                    if (found == other)
                    {
                        sawOther = true;
                    }
                    else if (IsIndeterminate(found))
                    {
                        error = true;
                        if (found == couldOverride || found == Ext.IndDp)
                        {
                            potential = true;
                        }
                    }
                }
                if (kind == AlgKind.LegacyRuleOverrides)
                {
                    if (potential)
                    {
                        decision = Ext.IndDp;
                    }
                    else if (sawOther)
                    {
                        decision = other;
                    }
                    else if (error)
                    {
                        decision = Ext.IndDp;
                    }
                    else
                    {
                        decision = Ext.NotApplicable;
                    }
                }
                else if (error)
                {
                    decision = overriding;
                }
                else if (sawOther)
                {
                    decision = other;
                }
                else
                {
                    decision = Ext.NotApplicable;
                }
            }
            else
            {
                throw Indet.Syntax("only-one-applicable combines policies, not rules");
            }
            return gathered.Finish(decision);
        }
    }

    static bool IsIndeterminate(Ext value) => value is Ext.IndD or Ext.IndP or Ext.IndDp;

    static Ext OfEffect(Effect effect) => effect == Effect.Permit ? Ext.Permit : Ext.Deny;

    static Ext FailedExt(Effect effect) => effect == Effect.Permit ? Ext.IndP : Ext.IndD;

    static bool Skip(bool[]? candidates, int index) =>
        candidates is not null && (index >= candidates.Length || !candidates[index]);

    static void Take(DataType kind, string dataType, AttributeValue? value, List<Value> values)
    {
        if (value is null || Values.CanonicalUri(value.DataTypeUri) != dataType)
        {
            return;
        }
        Value? parsed = Values.Parse(kind, value.Value);
        if (parsed is null)
        {
            throw Indet.Syntax("a request value is not a valid lexical form of its type");
        }
        values.Add(parsed);
    }

    public static EngineResponse Evaluate(Tree tree, Request request, long now, Resolver resolver)
    {
        var runner = new Eval(tree, request, now, resolver);
        Outcome outcome;
        try
        {
            outcome = runner.Node(tree.Root);
        }
        catch (Indet error)
        {
            outcome = Outcome.Failed(Ext.IndDp, error);
        }
        EngineDecision decision = outcome.Decision switch
        {
            Ext.Permit => EngineDecision.Permit,
            Ext.Deny => EngineDecision.Deny,
            Ext.NotApplicable => EngineDecision.NotApplicable,
            _ => EngineDecision.Indeterminate,
        };
        string status = decision == EngineDecision.Indeterminate && outcome.Status is not null
            ? outcome.Status.Value.Uri()
            : Names.StatusOk;
        return new EngineResponse(decision, outcome.Obligations, outcome.Advice, status);
    }
}

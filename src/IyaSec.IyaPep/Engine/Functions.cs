// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.RegularExpressions;

namespace IyaSec.IyaPep.Engine;

public enum FuncKind
{
    Equal, Compare, MakeBag, BagSize, OneAndOnly, IsIn, Intersection, Union,
    AtLeastOneMemberOf, Subset, SetEquals, And, Or, Not, NOf,
    IntegerArith, IntegerAbs, IntegerDivide, IntegerMod,
    DoubleArith, DoubleAbs, DoubleDivide, Round, Floor, DoubleToInteger, IntegerToDouble,
    Text, Substring, NormalizeSpace, NormalizeToLowerCase, Concatenate, StringFrom, FromString,
    TemporalArith, RegexpMatch, Rfc822NameMatch, X500NameMatch, HigherOrder, Map, XPathNodeCount,
}

public enum Cmp
{
    Gt, Ge, Lt, Le,
}

public enum Arith
{
    Add, Subtract, Multiply,
}

public enum TextTest
{
    Contains, StartsWith, EndsWith,
}

public enum Higher
{
    AnyOf, AllOf, AnyOfAny, AllOfAll, AllOfAny, AnyOfAll,
}

public enum PatternKind
{
    Dynamic, Ready, Invalid,
}

public sealed class Func
{
    public FuncKind Kind { get; }
    public DataType? Type { get; }
    public Cmp? Cmp { get; }
    public Arith? Arith { get; }
    public TextTest? Text { get; }
    public Higher? Higher { get; }
    public int Sign { get; }
    public PatternKind? PatternKind { get; }
    public Regex? Pattern { get; }

    public Func(FuncKind kind, DataType? type = null, Cmp? cmp = null, Arith? arith = null,
        TextTest? text = null, Higher? higher = null, int sign = 0,
        PatternKind? patternKind = null, Regex? pattern = null)
    {
        Kind = kind;
        Type = type;
        Cmp = cmp;
        Arith = arith;
        Text = text;
        Higher = higher;
        Sign = sign;
        PatternKind = patternKind;
        Pattern = pattern;
    }

    public Func WithPattern(PatternKind kind, Regex? pattern) =>
        new(Kind, Type, Cmp, Arith, Text, Higher, Sign, kind, pattern);

    public bool IsLazy() => Kind is FuncKind.And or FuncKind.Or or FuncKind.NOf or FuncKind.HigherOrder or FuncKind.Map;

    public DataType? Returns() => Kind switch
    {
        FuncKind.Equal or FuncKind.Compare or FuncKind.IsIn or FuncKind.AtLeastOneMemberOf or FuncKind.Subset
            or FuncKind.SetEquals or FuncKind.And or FuncKind.Or or FuncKind.Not or FuncKind.NOf or FuncKind.Text
            or FuncKind.RegexpMatch or FuncKind.Rfc822NameMatch or FuncKind.X500NameMatch or FuncKind.HigherOrder => DataType.Boolean,
        FuncKind.MakeBag or FuncKind.OneAndOnly or FuncKind.Intersection or FuncKind.Union or FuncKind.FromString => Type,
        FuncKind.BagSize or FuncKind.IntegerArith or FuncKind.IntegerAbs or FuncKind.IntegerDivide or FuncKind.IntegerMod
            or FuncKind.DoubleToInteger or FuncKind.XPathNodeCount => DataType.Integer,
        FuncKind.DoubleArith or FuncKind.DoubleAbs or FuncKind.DoubleDivide or FuncKind.Round or FuncKind.Floor
            or FuncKind.IntegerToDouble => DataType.Double,
        FuncKind.Substring or FuncKind.NormalizeSpace or FuncKind.NormalizeToLowerCase or FuncKind.Concatenate
            or FuncKind.StringFrom => DataType.String,
        FuncKind.TemporalArith => Type,
        _ => null,
    };
}

public sealed class Bag
{
    public DataType Ty { get; }
    public List<Value> Values { get; }

    public Bag(DataType ty, List<Value> items)
    {
        Ty = ty;
        Values = items;
    }

    public static Bag Empty(DataType ty) => new(ty, new List<Value>());

    public static Bag One(DataType ty, Value value) => new(ty, new List<Value> { value });

    public static Bag Bool(bool value) => One(DataType.Boolean, new BoolVal(value));

    public static Bag FromList(DataType ty, List<Value> items)
    {
        if (items.Count == 0)
        {
            return Empty(ty);
        }
        if (items.Count == 1)
        {
            return One(ty, items[0]);
        }
        return new Bag(ty, new List<Value>(items));
    }

    public int Count => Values.Count;

    public Value Single()
    {
        if (Values.Count != 1)
        {
            throw Indet.Processing("a single-value argument was given a bag of zero or several");
        }
        return Values[0];
    }

    public bool AsBoolean()
    {
        if (Ty == DataType.Boolean && Values.Count == 1 && Values[0] is BoolVal b)
        {
            return b.Flag;
        }
        throw Indet.Processing("expected exactly one boolean");
    }
}

public abstract class Expr
{
}

public sealed class Literal : Expr
{
    public Bag Bag { get; }

    public Literal(Bag bag) => Bag = bag;
}

public sealed class BadLiteral : Expr
{
    public static readonly BadLiteral Instance = new();
}

public sealed class DesignatorExpr : Expr
{
    public int Id { get; }
    public bool MustBePresent { get; }

    public DesignatorExpr(int id, bool mustBePresent)
    {
        Id = id;
        MustBePresent = mustBePresent;
    }
}

public sealed class Selector : Expr
{
    public static readonly Selector Instance = new();
}

public sealed class Variable : Expr
{
    public int Index { get; }

    public Variable(int index) => Index = index;
}

public sealed class Apply : Expr
{
    public Func Func { get; }
    public List<Expr> Args { get; }

    public Apply(Func func, List<Expr> args)
    {
        Func = func;
        Args = args;
    }
}

public sealed class FunctionRef : Expr
{
    public Func Func { get; }

    public FunctionRef(Func func) => Func = func;
}

public static class Functions
{
    const string Prefix = "urn:oasis:names:tc:xacml:";

    public static Func? Lookup(string uri)
    {
        if (!uri.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return null;
        }
        string rest = uri[Prefix.Length..];
        const string marker = ":function:";
        int at = rest.IndexOf(marker, StringComparison.Ordinal);
        if (at < 0)
        {
            return null;
        }
        string version = rest[..at];
        string name = rest[(at + marker.Length)..];
        var named = ByName(name);
        if (named is null || named.Value.Version != version)
        {
            return null;
        }
        return named.Value.Func;
    }

    static (Func Func, string Version)? ByName(string name)
    {
        (Func, string)? fixedOne = name switch
        {
            "and" => (new Func(FuncKind.And), "1.0"),
            "or" => (new Func(FuncKind.Or), "1.0"),
            "not" => (new Func(FuncKind.Not), "1.0"),
            "n-of" => (new Func(FuncKind.NOf), "1.0"),
            "integer-add" => (new Func(FuncKind.IntegerArith, arith: Arith.Add), "1.0"),
            "integer-subtract" => (new Func(FuncKind.IntegerArith, arith: Arith.Subtract), "1.0"),
            "integer-multiply" => (new Func(FuncKind.IntegerArith, arith: Arith.Multiply), "1.0"),
            "integer-abs" => (new Func(FuncKind.IntegerAbs), "1.0"),
            "integer-divide" => (new Func(FuncKind.IntegerDivide), "1.0"),
            "integer-mod" => (new Func(FuncKind.IntegerMod), "1.0"),
            "double-add" => (new Func(FuncKind.DoubleArith, arith: Arith.Add), "1.0"),
            "double-subtract" => (new Func(FuncKind.DoubleArith, arith: Arith.Subtract), "1.0"),
            "double-multiply" => (new Func(FuncKind.DoubleArith, arith: Arith.Multiply), "1.0"),
            "double-abs" => (new Func(FuncKind.DoubleAbs), "1.0"),
            "double-divide" => (new Func(FuncKind.DoubleDivide), "1.0"),
            "round" => (new Func(FuncKind.Round), "1.0"),
            "floor" => (new Func(FuncKind.Floor), "1.0"),
            "double-to-integer" => (new Func(FuncKind.DoubleToInteger), "1.0"),
            "integer-to-double" => (new Func(FuncKind.IntegerToDouble), "1.0"),
            "string-normalize-space" => (new Func(FuncKind.NormalizeSpace), "1.0"),
            "string-normalize-to-lower-case" => (new Func(FuncKind.NormalizeToLowerCase), "1.0"),
            "rfc822Name-match" => (new Func(FuncKind.Rfc822NameMatch), "1.0"),
            "x500Name-match" => (new Func(FuncKind.X500NameMatch), "1.0"),
            "all-of-all" => (new Func(FuncKind.HigherOrder, higher: Higher.AllOfAll), "1.0"),
            "all-of-any" => (new Func(FuncKind.HigherOrder, higher: Higher.AllOfAny), "1.0"),
            "any-of-all" => (new Func(FuncKind.HigherOrder, higher: Higher.AnyOfAll), "1.0"),
            "xpath-node-count" => (new Func(FuncKind.XPathNodeCount), "3.0"),
            "string-contains" or "anyURI-contains" => (new Func(FuncKind.Text, text: TextTest.Contains), "3.0"),
            "string-starts-with" or "anyURI-starts-with" => (new Func(FuncKind.Text, text: TextTest.StartsWith), "3.0"),
            "string-ends-with" or "anyURI-ends-with" => (new Func(FuncKind.Text, text: TextTest.EndsWith), "3.0"),
            "string-substring" or "anyURI-substring" => (new Func(FuncKind.Substring), "3.0"),
            "string-concatenate" => (new Func(FuncKind.Concatenate), "3.0"),
            "dateTime-add-dayTimeDuration" or "dateTime-add-yearMonthDuration" => (new Func(FuncKind.TemporalArith, DataType.DateTime, sign: 1), "3.0"),
            "dateTime-subtract-dayTimeDuration" or "dateTime-subtract-yearMonthDuration" => (new Func(FuncKind.TemporalArith, DataType.DateTime, sign: -1), "3.0"),
            "date-add-yearMonthDuration" => (new Func(FuncKind.TemporalArith, DataType.Date, sign: 1), "3.0"),
            "date-subtract-yearMonthDuration" => (new Func(FuncKind.TemporalArith, DataType.Date, sign: -1), "3.0"),
            "any-of" => (new Func(FuncKind.HigherOrder, higher: Higher.AnyOf), "3.0"),
            "all-of" => (new Func(FuncKind.HigherOrder, higher: Higher.AllOf), "3.0"),
            "any-of-any" => (new Func(FuncKind.HigherOrder, higher: Higher.AnyOfAny), "3.0"),
            "map" => (new Func(FuncKind.Map), "3.0"),
            _ => null,
        };
        if (fixedOne is not null)
        {
            return fixedOne;
        }
        if (name.StartsWith("string-from-", StringComparison.Ordinal))
        {
            DataType? type = FamilyType(name["string-from-".Length..]);
            if (type is not null)
            {
                return (new Func(FuncKind.StringFrom, type), "3.0");
            }
        }
        foreach (DataType type in DataTypes.Family)
        {
            string prefix = type.ShortName() + "-";
            if (!name.StartsWith(prefix, StringComparison.Ordinal))
            {
                continue;
            }
            string suffix = name[prefix.Length..];
            string familyVersion = type is DataType.DayTimeDuration or DataType.YearMonthDuration ? "3.0" : "1.0";
            if (suffix == "from-string")
            {
                return (new Func(FuncKind.FromString, type), "3.0");
            }
            if (suffix == "regexp-match")
            {
                if (type == DataType.String)
                {
                    return (new Func(FuncKind.RegexpMatch, type, patternKind: PatternKind.Dynamic), "1.0");
                }
                if (type is DataType.AnyUri or DataType.Rfc822Name or DataType.X500Name or DataType.DnsName or DataType.IpAddress)
                {
                    return (new Func(FuncKind.RegexpMatch, type, patternKind: PatternKind.Dynamic), "2.0");
                }
                return null;
            }
            if (suffix == "equal")
            {
                return (new Func(FuncKind.Equal, type), familyVersion);
            }
            if (suffix == "greater-than")
            {
                return type.IsOrdered() ? (new Func(FuncKind.Compare, cmp: Cmp.Gt), familyVersion) : null;
            }
            if (suffix == "greater-than-or-equal")
            {
                return type.IsOrdered() ? (new Func(FuncKind.Compare, cmp: Cmp.Ge), familyVersion) : null;
            }
            if (suffix == "less-than")
            {
                return type.IsOrdered() ? (new Func(FuncKind.Compare, cmp: Cmp.Lt), familyVersion) : null;
            }
            if (suffix == "less-than-or-equal")
            {
                return type.IsOrdered() ? (new Func(FuncKind.Compare, cmp: Cmp.Le), familyVersion) : null;
            }
            if (suffix == "bag")
            {
                return (new Func(FuncKind.MakeBag, type), familyVersion);
            }
            if (suffix == "bag-size")
            {
                return (new Func(FuncKind.BagSize), familyVersion);
            }
            if (suffix == "one-and-only")
            {
                return (new Func(FuncKind.OneAndOnly, type), familyVersion);
            }
            if (suffix == "is-in")
            {
                return (new Func(FuncKind.IsIn), familyVersion);
            }
            if (suffix == "intersection")
            {
                return (new Func(FuncKind.Intersection, type), familyVersion);
            }
            if (suffix == "union")
            {
                return (new Func(FuncKind.Union, type), familyVersion);
            }
            if (suffix == "at-least-one-member-of")
            {
                return (new Func(FuncKind.AtLeastOneMemberOf), familyVersion);
            }
            if (suffix == "subset")
            {
                return (new Func(FuncKind.Subset), familyVersion);
            }
            if (suffix == "set-equals")
            {
                return (new Func(FuncKind.SetEquals), familyVersion);
            }
            return null;
        }
        return null;
    }

    static DataType? FamilyType(string name)
    {
        foreach (DataType type in DataTypes.Family)
        {
            if (type.ShortName() == name)
            {
                return type;
            }
        }
        return null;
    }

    public static Func Precompile(Func func, Expr? first)
    {
        if (func.Kind == FuncKind.RegexpMatch && func.PatternKind == PatternKind.Dynamic && first is Literal literal)
        {
            if (literal.Bag.Values.Count == 1 && literal.Bag.Values[0] is StrVal s)
            {
                Regex? compiled = XsdRegex.Compile(s.Text);
                if (compiled is null)
                {
                    return func.WithPattern(PatternKind.Invalid, null);
                }
                return func.WithPattern(PatternKind.Ready, compiled);
            }
        }
        return func;
    }

    public static Bag Call(Func func, List<Bag> args)
    {
        switch (func.Kind)
        {
            case FuncKind.Equal:
                Arity(args, 2);
                return Bag.Bool(Values.Equal(args[0].Single(), args[1].Single()));
            case FuncKind.Compare:
            {
                Arity(args, 2);
                int? order = Values.Compare(args[0].Single(), args[1].Single());
                if (order is null)
                {
                    throw Indet.Processing("the two values are not comparable");
                }
                bool result = func.Cmp switch
                {
                    Cmp.Gt => order > 0,
                    Cmp.Ge => order >= 0,
                    Cmp.Lt => order < 0,
                    _ => order <= 0,
                };
                return Bag.Bool(result);
            }
            case FuncKind.MakeBag:
                return Bag.FromList(func.Type!.Value, args.Select(arg => arg.Single()).ToList());
            case FuncKind.BagSize:
                Arity(args, 1);
                return Bag.One(DataType.Integer, new IntVal(args[0].Count));
            case FuncKind.OneAndOnly:
                Arity(args, 1);
                if (args[0].Count == 0)
                {
                    throw Indet.Missing("one-and-only was given an empty bag");
                }
                return Bag.One(func.Type!.Value, args[0].Single());
            case FuncKind.IsIn:
                Arity(args, 2);
                return Bag.Bool(Contains(args[1].Values, args[0].Single()));
            case FuncKind.Intersection:
            {
                Arity(args, 2);
                var outList = new List<Value>();
                foreach (Value value in args[0].Values)
                {
                    if (Contains(args[1].Values, value) && !Contains(outList, value))
                    {
                        outList.Add(value);
                    }
                }
                return Bag.FromList(func.Type!.Value, outList);
            }
            case FuncKind.Union:
            {
                Arity(args, 2);
                var outList = new List<Value>();
                foreach (Bag arg in args)
                {
                    foreach (Value value in arg.Values)
                    {
                        if (!Contains(outList, value))
                        {
                            outList.Add(value);
                        }
                    }
                }
                return Bag.FromList(func.Type!.Value, outList);
            }
            case FuncKind.AtLeastOneMemberOf:
                Arity(args, 2);
                return Bag.Bool(args[0].Values.Any(value => Contains(args[1].Values, value)));
            case FuncKind.Subset:
                Arity(args, 2);
                return Bag.Bool(Subset(args[0].Values, args[1].Values));
            case FuncKind.SetEquals:
                Arity(args, 2);
                return Bag.Bool(Subset(args[0].Values, args[1].Values) && Subset(args[1].Values, args[0].Values));
            case FuncKind.Not:
            {
                Arity(args, 1);
                if (args[0].Single() is BoolVal b)
                {
                    return Bag.Bool(!b.Flag);
                }
                throw Indet.Processing("not expects a boolean");
            }
            case FuncKind.IntegerArith:
            {
                Arity(args, 2);
                BigInteger a = Integer(args[0].Single());
                BigInteger b = Integer(args[1].Single());
                BigInteger result = func.Arith switch
                {
                    Arith.Add => a + b,
                    Arith.Subtract => a - b,
                    _ => a * b,
                };
                return Bag.One(DataType.Integer, new IntVal(RequireI128(result)));
            }
            case FuncKind.IntegerAbs:
            {
                Arity(args, 1);
                BigInteger a = Integer(args[0].Single());
                if (a == Values.I128Min)
                {
                    throw Indet.Processing("integer arithmetic overflowed 128 bits");
                }
                return Bag.One(DataType.Integer, new IntVal(BigInteger.Abs(a)));
            }
            case FuncKind.IntegerDivide:
            case FuncKind.IntegerMod:
            {
                Arity(args, 2);
                BigInteger a = Integer(args[0].Single());
                BigInteger b = Integer(args[1].Single());
                if (b == 0)
                {
                    throw Indet.Processing("division by zero");
                }
                if (a == Values.I128Min && b == -1)
                {
                    throw Indet.Processing("integer arithmetic overflowed 128 bits");
                }
                BigInteger result = func.Kind == FuncKind.IntegerDivide ? a / b : a - (a / b) * b;
                return Bag.One(DataType.Integer, new IntVal(result));
            }
            case FuncKind.DoubleArith:
            {
                Arity(args, 2);
                double a = Dbl(args[0].Single());
                double b = Dbl(args[1].Single());
                double result = func.Arith switch
                {
                    Arith.Add => a + b,
                    Arith.Subtract => a - b,
                    _ => a * b,
                };
                return Bag.One(DataType.Double, new DoubleVal(result));
            }
            case FuncKind.DoubleAbs:
            case FuncKind.Round:
            case FuncKind.Floor:
            {
                Arity(args, 1);
                double a = Dbl(args[0].Single());
                double result = func.Kind switch
                {
                    FuncKind.DoubleAbs => Math.Abs(a),
                    FuncKind.Floor => Math.Floor(a),
                    _ => RoundHalfEven(a),
                };
                return Bag.One(DataType.Double, new DoubleVal(result));
            }
            case FuncKind.DoubleDivide:
            {
                Arity(args, 2);
                double a = Dbl(args[0].Single());
                double b = Dbl(args[1].Single());
                if (b == 0.0)
                {
                    throw Indet.Processing("division by zero");
                }
                return Bag.One(DataType.Double, new DoubleVal(a / b));
            }
            case FuncKind.DoubleToInteger:
            {
                Arity(args, 1);
                double a = Dbl(args[0].Single());
                double t = a < 0 ? Math.Ceiling(a) : Math.Floor(a);
                if (!double.IsFinite(t) || Math.Abs(t) >= 1.7e38)
                {
                    throw Indet.Processing("double-to-integer cannot convert this value");
                }
                return Bag.One(DataType.Integer, new IntVal(Values.DoubleToInteger(t)));
            }
            case FuncKind.IntegerToDouble:
                Arity(args, 1);
                return Bag.One(DataType.Double, new DoubleVal((double)Integer(args[0].Single())));
            case FuncKind.Text:
            {
                Arity(args, 2);
                string needle = Text(args[0].Single());
                string haystack = Text(args[1].Single());
                bool result = func.Text switch
                {
                    TextTest.Contains => haystack.Contains(needle, StringComparison.Ordinal),
                    TextTest.StartsWith => haystack.StartsWith(needle, StringComparison.Ordinal),
                    _ => haystack.EndsWith(needle, StringComparison.Ordinal),
                };
                return Bag.Bool(result);
            }
            case FuncKind.Substring:
                Arity(args, 3);
                return StringBag(SubstringUtf16(Text(args[0].Single()), Integer(args[1].Single()), Integer(args[2].Single())));
            case FuncKind.NormalizeSpace:
            case FuncKind.NormalizeToLowerCase:
            {
                Arity(args, 1);
                string s = Text(args[0].Single());
                return StringBag(func.Kind == FuncKind.NormalizeSpace ? Values.TrimUnicode(s) : s.ToLowerInvariant());
            }
            case FuncKind.Concatenate:
                return StringBag(string.Concat(args.Select(arg => Text(arg.Single()))));
            case FuncKind.StringFrom:
            {
                Arity(args, 1);
                string? written = Values.Write(func.Type!.Value, args[0].Single());
                if (written is null)
                {
                    throw Indet.Processing("the value is not of the type");
                }
                return StringBag(written);
            }
            case FuncKind.FromString:
            {
                Arity(args, 1);
                Value? parsed = Values.Parse(func.Type!.Value, Text(args[0].Single()));
                if (parsed is null)
                {
                    throw Indet.Syntax("not a valid lexical form");
                }
                return Bag.One(func.Type!.Value, parsed);
            }
            case FuncKind.TemporalArith:
            {
                Arity(args, 2);
                if (args[0].Single() is not TemporalVal temporal)
                {
                    throw Indet.Processing("expected a date or dateTime");
                }
                Value duration = args[1].Single();
                Temporal? result;
                if (duration is YearMonth ym)
                {
                    int scaled;
                    try
                    {
                        scaled = Values.MulExact(ym.Months, func.Sign);
                    }
                    catch (OverflowException)
                    {
                        throw Indet.Processing("the date is out of range");
                    }
                    result = Values.AddMonths(temporal.Temporal, scaled);
                }
                else if (duration is DayTime dt)
                {
                    result = Values.AddSeconds(temporal.Temporal, func.Sign * dt.Seconds);
                }
                else
                {
                    throw Indet.Processing("expected a duration");
                }
                if (result is null)
                {
                    throw Indet.Processing("the date is out of range");
                }
                return Bag.One(func.Type!.Value, new TemporalVal(result));
            }
            case FuncKind.RegexpMatch:
            {
                Arity(args, 2);
                string source = Text(args[0].Single());
                string? subject = Values.Write(func.Type!.Value, args[1].Single());
                if (subject is null)
                {
                    throw Indet.Processing("the value is not of the type");
                }
                bool matched;
                if (func.PatternKind == PatternKind.Ready)
                {
                    matched = XsdRegex.Matches(func.Pattern!, subject);
                }
                else if (func.PatternKind == PatternKind.Invalid)
                {
                    throw Indet.Processing("the regular expression is refused or invalid");
                }
                else
                {
                    Regex? compiled = XsdRegex.Compile(source);
                    if (compiled is null)
                    {
                        throw Indet.Processing("the regular expression is refused or invalid");
                    }
                    matched = XsdRegex.Matches(compiled, subject);
                }
                return Bag.Bool(matched);
            }
            case FuncKind.Rfc822NameMatch:
            {
                Arity(args, 2);
                string pattern = Text(args[0].Single());
                if (args[1].Single() is not Rfc822 name)
                {
                    throw Indet.Processing("expected an rfc822Name");
                }
                int at = pattern.LastIndexOf('@');
                bool matched;
                if (at >= 0)
                {
                    matched = pattern[..at] == name.Local && pattern[(at + 1)..].ToLowerInvariant() == name.Domain;
                }
                else if (pattern.StartsWith('.'))
                {
                    matched = name.Domain.EndsWith(pattern.ToLowerInvariant(), StringComparison.Ordinal);
                }
                else
                {
                    matched = name.Domain == pattern.ToLowerInvariant();
                }
                return Bag.Bool(matched);
            }
            case FuncKind.X500NameMatch:
            {
                Arity(args, 2);
                if (args[0].Single() is not X500 pattern || args[1].Single() is not X500 subject)
                {
                    throw Indet.Processing("expected two x500Names");
                }
                int size = pattern.Rdns.Count;
                bool matched = size <= subject.Rdns.Count && Values.X500Equal(pattern.Rdns, subject.Rdns.GetRange(subject.Rdns.Count - size, size));
                return Bag.Bool(matched);
            }
            case FuncKind.XPathNodeCount:
                throw Indet.Processing("XPath is not evaluated by this engine");
            default:
                throw Indet.Processing("a lazy function cannot be applied to values");
        }
    }

    public delegate Bag ExprEval(Expr expr);

    public static Bag CallLazy(Func func, List<Expr> args, ExprEval evalExpr)
    {
        if (func.Kind == FuncKind.And)
        {
            foreach (Expr arg in args)
            {
                if (!evalExpr(arg).AsBoolean())
                {
                    return Bag.Bool(false);
                }
            }
            return Bag.Bool(true);
        }
        if (func.Kind == FuncKind.Or)
        {
            foreach (Expr arg in args)
            {
                if (evalExpr(arg).AsBoolean())
                {
                    return Bag.Bool(true);
                }
            }
            return Bag.Bool(false);
        }
        if (func.Kind == FuncKind.NOf)
        {
            return NOf(args, evalExpr);
        }
        if (func.Kind == FuncKind.HigherOrder)
        {
            Func applied = FunctionArgument(args);
            if (args.Count != 3)
            {
                throw Indet.Processing("a higher-order function takes a function and two arguments");
            }
            Bag a = evalExpr(args[1]);
            Bag b = evalExpr(args[2]);
            return Bag.Bool(Quantify(func.Higher!.Value, applied, a, b));
        }
        if (func.Kind == FuncKind.Map)
        {
            return Map(args, evalExpr);
        }
        throw Indet.Processing("not a lazy function");
    }

    static void Arity(List<Bag> args, int n)
    {
        if (args.Count != n)
        {
            throw Indet.Processing("a function was given the wrong number of arguments");
        }
    }

    static BigInteger Integer(Value value)
    {
        if (value is IntVal i)
        {
            return i.Number;
        }
        throw Indet.Processing("expected an integer");
    }

    static double Dbl(Value value)
    {
        if (value is DoubleVal d)
        {
            return d.Number;
        }
        throw Indet.Processing("expected a double");
    }

    static string Text(Value value)
    {
        string? text = Values.TextOf(value);
        if (text is null)
        {
            throw Indet.Processing("expected a string");
        }
        return text;
    }

    static BigInteger RequireI128(BigInteger value)
    {
        if (!Values.FitsI128(value))
        {
            throw Indet.Processing("integer arithmetic overflowed 128 bits");
        }
        return value;
    }

    static bool Contains(List<Value> items, Value candidate) => items.Any(item => Values.Equal(item, candidate));

    static bool Subset(List<Value> left, List<Value> right) => left.All(item => Contains(right, item));

    static Bag StringBag(string text) => Bag.One(DataType.String, new StrVal(text));

    static double RoundHalfEven(double a)
    {
        if (!double.IsFinite(a))
        {
            return a;
        }
        double floor = Math.Floor(a);
        double difference = a - floor;
        if (difference > 0.5 || (difference == 0.5 && Math.IEEERemainder(floor, 2.0) != 0.0))
        {
            return floor + 1.0;
        }
        return floor;
    }

    static List<char> Utf16Units(string subject)
    {
        var units = new List<char>();
        foreach (Rune rune in subject.EnumerateRunes())
        {
            if (rune.Value > 0xFFFF)
            {
                int baseCp = rune.Value - 0x10000;
                units.Add((char)(0xD800 + (baseCp >> 10)));
                units.Add((char)(0xDC00 + (baseCp & 0x3FF)));
            }
            else
            {
                units.Add((char)rune.Value);
            }
        }
        return units;
    }

    static string Utf16Lossy(List<char> units)
    {
        var outChars = new System.Text.StringBuilder();
        int i = 0;
        while (i < units.Count)
        {
            char c = units[i];
            int o = c;
            if (o is >= 0xD800 and <= 0xDBFF)
            {
                if (i + 1 < units.Count && units[i + 1] is >= (char)0xDC00 and <= (char)0xDFFF)
                {
                    int low = units[i + 1];
                    outChars.Append(char.ConvertFromUtf32(0x10000 + ((o - 0xD800) << 10) + (low - 0xDC00)));
                    i += 2;
                }
                else
                {
                    outChars.Append('\uFFFD');
                    i++;
                }
            }
            else if (o is >= 0xDC00 and <= 0xDFFF)
            {
                outChars.Append('\uFFFD');
                i++;
            }
            else
            {
                outChars.Append(c);
                i++;
            }
        }
        return outChars.ToString();
    }

    static string SubstringUtf16(string subject, BigInteger start, BigInteger end)
    {
        List<char> units = Utf16Units(subject);
        int length = units.Count;
        bool endAll = end == -1;
        if (start < 0 || start > length || (!endAll && (end > length || end < start)))
        {
            throw Indet.Processing("substring indices out of range");
        }
        int startI = (int)start;
        int stop = endAll ? length : (int)end;
        if (stop < startI)
        {
            stop = startI;
        }
        return Utf16Lossy(units.GetRange(startI, stop - startI));
    }

    static Bag NOf(List<Expr> args, ExprEval evalExpr)
    {
        if (args.Count == 0)
        {
            throw Indet.Processing("n-of needs its count");
        }
        Bag count = evalExpr(args[0]);
        if (count.Ty != DataType.Integer || count.Values.Count != 1 || count.Values[0] is not IntVal nval)
        {
            throw Indet.Processing("n-of's count must be one integer");
        }
        BigInteger n = nval.Number;
        int rest = args.Count - 1;
        if (n < 0 || n > rest)
        {
            throw Indet.Processing("n-of's count cannot be satisfied");
        }
        int found = 0;
        for (int i = 1; i < args.Count; i++)
        {
            if (found >= n)
            {
                break;
            }
            if (evalExpr(args[i]).AsBoolean())
            {
                found++;
            }
        }
        return Bag.Bool(found >= n);
    }

    static Bag Map(List<Expr> args, ExprEval evalExpr)
    {
        Func applied = FunctionArgument(args);
        var bags = new List<Bag>();
        for (int i = 1; i < args.Count; i++)
        {
            bags.Add(evalExpr(args[i]));
        }
        if (bags.Count == 0)
        {
            throw Indet.Processing("map takes a function and a bag");
        }
        Bag target = bags[^1];
        bags.RemoveAt(bags.Count - 1);
        DataType? resultType = null;
        var items = new List<Value>();
        foreach (Value candidate in target.Values)
        {
            bags.Add(Bag.One(target.Ty, candidate));
            Bag produced = Call(applied, bags);
            bags.RemoveAt(bags.Count - 1);
            items.Add(produced.Single());
            resultType = produced.Ty;
        }
        DataType ty = resultType ?? applied.Returns() ?? target.Ty;
        return Bag.FromList(ty, items);
    }

    static Func FunctionArgument(List<Expr> args)
    {
        if (args.Count > 0 && args[0] is FunctionRef reference)
        {
            return reference.Func;
        }
        throw Indet.Processing("a higher-order function needs a <Function> first");
    }

    static bool ApplyPair(Func func, DataType leftType, Value left, DataType rightType, Value right)
    {
        if (func.IsLazy())
        {
            throw Indet.Processing("a lazy function cannot be applied to values");
        }
        return Call(func, new List<Bag> { Bag.One(leftType, left), Bag.One(rightType, right) }).AsBoolean();
    }

    static bool Quantify(Higher kind, Func func, Bag a, Bag b)
    {
        if (kind is Higher.AnyOf or Higher.AllOf)
        {
            bool valueFirst = a.Count == 1 && b.Count != 1;
            Bag single = valueFirst ? a : b;
            Bag many = valueFirst ? b : a;
            if (single.Values.Count == 0)
            {
                throw Indet.Processing("any-of and all-of need one value against a bag");
            }
            Value one = single.Values[0];
            bool any = false;
            bool all = true;
            foreach (Value candidate in many.Values)
            {
                bool result = valueFirst
                    ? ApplyPair(func, single.Ty, one, many.Ty, candidate)
                    : ApplyPair(func, many.Ty, candidate, single.Ty, one);
                any |= result;
                all &= result;
            }
            return kind == Higher.AnyOf ? any : all;
        }
        if (kind == Higher.AnyOfAny)
        {
            return a.Values.Any(x => b.Values.Any(y => ApplyPair(func, a.Ty, x, b.Ty, y)));
        }
        if (kind == Higher.AllOfAll)
        {
            return a.Values.All(x => b.Values.All(y => ApplyPair(func, a.Ty, x, b.Ty, y)));
        }
        if (kind == Higher.AllOfAny)
        {
            return a.Values.All(x => b.Values.Any(y => ApplyPair(func, a.Ty, x, b.Ty, y)));
        }
        if (kind == Higher.AnyOfAll)
        {
            return b.Values.All(y => a.Values.Any(x => ApplyPair(func, a.Ty, x, b.Ty, y)));
        }
        throw Indet.Processing("not a higher-order function");
    }
}

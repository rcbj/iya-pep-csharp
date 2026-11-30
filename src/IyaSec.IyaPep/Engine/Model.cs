// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.IyaPep.Engine;

public enum EngineDecision
{
    Permit,
    Deny,
    NotApplicable,
    Indeterminate,
}

public static class EngineDecisionText
{
    public static string AsString(this EngineDecision decision)
    {
        return decision switch
        {
            EngineDecision.Permit => "Permit",
            EngineDecision.Deny => "Deny",
            EngineDecision.NotApplicable => "NotApplicable",
            _ => "Indeterminate",
        };
    }
}

public enum StatusCode
{
    MissingAttribute,
    SyntaxError,
    ProcessingError,
}

public static class StatusCodeText
{
    public const string Missing = "urn:oasis:names:tc:xacml:1.0:status:missing-attribute";
    public const string Syntax = "urn:oasis:names:tc:xacml:1.0:status:syntax-error";
    public const string Processing = "urn:oasis:names:tc:xacml:1.0:status:processing-error";

    public static string Uri(this StatusCode code)
    {
        return code switch
        {
            StatusCode.MissingAttribute => Missing,
            StatusCode.SyntaxError => Syntax,
            _ => Processing,
        };
    }
}

public sealed class Indet : Exception
{
    public StatusCode Status { get; }
    public string Detail { get; }

    public Indet(StatusCode status, string detail) : base(detail)
    {
        Status = status;
        Detail = detail;
    }

    public static Indet Processing(string message) => new(StatusCode.ProcessingError, message);

    public static Indet Syntax(string message) => new(StatusCode.SyntaxError, message);

    public static Indet Missing(string message) => new(StatusCode.MissingAttribute, message);
}

public enum DataType
{
    String,
    Boolean,
    Integer,
    Double,
    Time,
    Date,
    DateTime,
    DayTimeDuration,
    YearMonthDuration,
    AnyUri,
    HexBinary,
    Base64Binary,
    Rfc822Name,
    X500Name,
    DnsName,
    IpAddress,
    XPathExpression,
    Other,
}

public static class DataTypes
{
    public const string Xs = "http://www.w3.org/2001/XMLSchema#";
    const string LegacyXq = "http://www.w3.org/TR/2002/WD-xquery-operators-20020816#";

    public static readonly DataType[] Family =
    {
        DataType.String, DataType.Boolean, DataType.Integer, DataType.Double,
        DataType.Time, DataType.Date, DataType.DateTime, DataType.DayTimeDuration,
        DataType.YearMonthDuration, DataType.AnyUri, DataType.HexBinary, DataType.Base64Binary,
        DataType.Rfc822Name, DataType.X500Name, DataType.DnsName, DataType.IpAddress,
    };

    public static string? Uri(this DataType type) => type switch
    {
        DataType.String => Xs + "string",
        DataType.Boolean => Xs + "boolean",
        DataType.Integer => Xs + "integer",
        DataType.Double => Xs + "double",
        DataType.Time => Xs + "time",
        DataType.Date => Xs + "date",
        DataType.DateTime => Xs + "dateTime",
        DataType.DayTimeDuration => Xs + "dayTimeDuration",
        DataType.YearMonthDuration => Xs + "yearMonthDuration",
        DataType.AnyUri => Xs + "anyURI",
        DataType.HexBinary => Xs + "hexBinary",
        DataType.Base64Binary => Xs + "base64Binary",
        DataType.Rfc822Name => "urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name",
        DataType.X500Name => "urn:oasis:names:tc:xacml:1.0:data-type:x500Name",
        DataType.DnsName => "urn:oasis:names:tc:xacml:2.0:data-type:dnsName",
        DataType.IpAddress => "urn:oasis:names:tc:xacml:2.0:data-type:ipAddress",
        DataType.XPathExpression => "urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression",
        _ => null,
    };

    public static string ShortName(this DataType type) => type switch
    {
        DataType.String => "string",
        DataType.Boolean => "boolean",
        DataType.Integer => "integer",
        DataType.Double => "double",
        DataType.Time => "time",
        DataType.Date => "date",
        DataType.DateTime => "dateTime",
        DataType.DayTimeDuration => "dayTimeDuration",
        DataType.YearMonthDuration => "yearMonthDuration",
        DataType.AnyUri => "anyURI",
        DataType.HexBinary => "hexBinary",
        DataType.Base64Binary => "base64Binary",
        DataType.Rfc822Name => "rfc822Name",
        DataType.X500Name => "x500Name",
        DataType.DnsName => "dnsName",
        DataType.IpAddress => "ipAddress",
        DataType.XPathExpression => "xpathExpression",
        _ => "",
    };

    public static bool IsOrdered(this DataType type) => type is
        DataType.String or DataType.Integer or DataType.Double or DataType.Time or DataType.Date
        or DataType.DateTime or DataType.DayTimeDuration or DataType.YearMonthDuration;

    public static DataType FromUri(string uri)
    {
        if (uri.StartsWith(Xs, StringComparison.Ordinal))
        {
            return uri[Xs.Length..] switch
            {
                "string" => DataType.String,
                "boolean" => DataType.Boolean,
                "integer" => DataType.Integer,
                "double" => DataType.Double,
                "time" => DataType.Time,
                "date" => DataType.Date,
                "dateTime" => DataType.DateTime,
                "dayTimeDuration" => DataType.DayTimeDuration,
                "yearMonthDuration" => DataType.YearMonthDuration,
                "anyURI" => DataType.AnyUri,
                "hexBinary" => DataType.HexBinary,
                "base64Binary" => DataType.Base64Binary,
                _ => DataType.Other,
            };
        }
        if (uri == "urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name")
        {
            return DataType.Rfc822Name;
        }
        if (uri == "urn:oasis:names:tc:xacml:1.0:data-type:x500Name")
        {
            return DataType.X500Name;
        }
        if (uri == "urn:oasis:names:tc:xacml:2.0:data-type:dnsName")
        {
            return DataType.DnsName;
        }
        if (uri == "urn:oasis:names:tc:xacml:2.0:data-type:ipAddress")
        {
            return DataType.IpAddress;
        }
        if (uri == "urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression")
        {
            return DataType.XPathExpression;
        }
        if (uri.StartsWith(LegacyXq, StringComparison.Ordinal))
        {
            string rest = uri[LegacyXq.Length..];
            if (rest == "dayTimeDuration")
            {
                return DataType.DayTimeDuration;
            }
            if (rest == "yearMonthDuration")
            {
                return DataType.YearMonthDuration;
            }
        }
        return DataType.Other;
    }
}

public static class Names
{
    public const string AccessSubject = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";
    public const string Resource = "urn:oasis:names:tc:xacml:3.0:attribute-category:resource";
    public const string Action = "urn:oasis:names:tc:xacml:3.0:attribute-category:action";
    public const string Environment = "urn:oasis:names:tc:xacml:3.0:attribute-category:environment";
    public const string StatusOk = "urn:oasis:names:tc:xacml:1.0:status:ok";
    public const string String = "http://www.w3.org/2001/XMLSchema#string";
}

public sealed class AttributeValue
{
    public string DataTypeUri { get; }
    public string Value { get; }

    public AttributeValue(string dataType, string value)
    {
        DataTypeUri = dataType;
        Value = value;
    }

    public static AttributeValue String(string value) => new(Names.String, value);

    public override bool Equals(object? obj) =>
        obj is AttributeValue other && DataTypeUri == other.DataTypeUri && Value == other.Value;

    public override int GetHashCode() => HashCode.Combine(DataTypeUri, Value);

    public override string ToString() => Value;
}

public sealed class Attribute
{
    public string AttributeId { get; }
    public string? Issuer { get; }
    public bool IncludeInResult { get; }
    public List<AttributeValue> Values { get; }

    public Attribute(string attributeId, string? issuer, bool includeInResult, List<AttributeValue> values)
    {
        AttributeId = attributeId;
        Issuer = issuer;
        IncludeInResult = includeInResult;
        Values = values;
    }
}

public sealed class Category
{
    public string CategoryUri { get; }
    public bool HasContent { get; }
    public List<Attribute> Attributes { get; }

    public Category(string category, bool hasContent, List<Attribute> attributes)
    {
        CategoryUri = category;
        HasContent = hasContent;
        Attributes = attributes;
    }
}

public sealed class Request
{
    public bool ReturnPolicyIdList { get; set; }
    public bool CombinedDecision { get; set; }
    public List<Category> Categories { get; set; }

    public Request(bool returnPolicyIdList = false, bool combinedDecision = false, List<Category>? categories = null)
    {
        ReturnPolicyIdList = returnPolicyIdList;
        CombinedDecision = combinedDecision;
        Categories = categories ?? new List<Category>();
    }
}

public sealed class Assignment
{
    public string AttributeId { get; }
    public string? Category { get; }
    public string? Issuer { get; }
    public string DataTypeUri { get; }
    public string Value { get; }

    public Assignment(string attributeId, string? category, string? issuer, string dataType, string value)
    {
        AttributeId = attributeId;
        Category = category;
        Issuer = issuer;
        DataTypeUri = dataType;
        Value = value;
    }

    public override bool Equals(object? obj) =>
        obj is Assignment other
        && AttributeId == other.AttributeId
        && Category == other.Category
        && Issuer == other.Issuer
        && DataTypeUri == other.DataTypeUri
        && Value == other.Value;

    public override int GetHashCode() => HashCode.Combine(AttributeId, Category, Issuer, DataTypeUri, Value);

    public override string ToString() => AttributeId + "=" + Value;
}

public sealed class EngineObligation
{
    public string Id { get; }
    public List<Assignment> Assignments { get; }

    public EngineObligation(string id, List<Assignment> assignments)
    {
        Id = id;
        Assignments = assignments;
    }
}

public sealed class EngineResponse
{
    public EngineDecision Decision { get; }
    public List<EngineObligation> Obligations { get; }
    public List<EngineObligation> Advice { get; }
    public string StatusCode { get; }

    public EngineResponse(EngineDecision decision, List<EngineObligation> obligations, List<EngineObligation> advice, string statusCode)
    {
        Decision = decision;
        Obligations = obligations;
        Advice = advice;
        StatusCode = statusCode;
    }
}

public sealed class PolicyDocument
{
    public string PolicyId { get; }
    public string Kind { get; }
    public string Version { get; }
    public bool IsRoot { get; }
    public string Document { get; }

    public PolicyDocument(string policyId, string kind, string version, bool isRoot, string document)
    {
        PolicyId = policyId;
        Kind = kind;
        Version = version;
        IsRoot = isRoot;
        Document = document;
    }
}

public sealed class CompileException : Exception
{
    public string PolicyId { get; }
    public string Detail { get; }

    public CompileException(string policyId, string message)
        : base("policy " + policyId + ": " + message)
    {
        PolicyId = policyId;
        Detail = message;
    }
}

public sealed class Designator : IEquatable<Designator>, IComparable<Designator>
{
    public string Category { get; }
    public string AttributeId { get; }
    public string DataTypeUri { get; }
    public string? Issuer { get; }

    public Designator(string category, string attributeId, string dataType, string? issuer)
    {
        Category = category;
        AttributeId = attributeId;
        DataTypeUri = dataType;
        Issuer = issuer;
    }

    public bool Equals(Designator? other) =>
        other is not null
        && Category == other.Category
        && AttributeId == other.AttributeId
        && DataTypeUri == other.DataTypeUri
        && Issuer == other.Issuer;

    public override bool Equals(object? obj) => Equals(obj as Designator);

    public override int GetHashCode() => HashCode.Combine(Category, AttributeId, DataTypeUri, Issuer);

    public int CompareTo(Designator? other)
    {
        if (other is null)
        {
            return 1;
        }
        int c = string.CompareOrdinal(Category, other.Category);
        if (c != 0)
        {
            return c;
        }
        c = string.CompareOrdinal(AttributeId, other.AttributeId);
        if (c != 0)
        {
            return c;
        }
        c = string.CompareOrdinal(DataTypeUri, other.DataTypeUri);
        if (c != 0)
        {
            return c;
        }
        int rank = Issuer is null ? 0 : 1;
        int otherRank = other.Issuer is null ? 0 : 1;
        if (rank != otherRank)
        {
            return rank - otherRank;
        }
        return string.CompareOrdinal(Issuer ?? "", other.Issuer ?? "");
    }

    public override string ToString() => Category + " " + AttributeId;
}

public abstract class Resolver
{
    public virtual List<AttributeValue>? Resolve(Designator designator) => null;
}

public sealed class NoResolver : Resolver
{
    public override List<AttributeValue>? Resolve(Designator designator) => null;
}

public enum Effect
{
    Permit,
    Deny,
}

public static class Effects
{
    public static Effect? Parse(string text)
    {
        if (text == "Permit")
        {
            return Effect.Permit;
        }
        if (text == "Deny")
        {
            return Effect.Deny;
        }
        return null;
    }
}

public enum AlgKind
{
    DenyOverrides,
    PermitOverrides,
    DenyUnlessPermit,
    PermitUnlessDeny,
    FirstApplicable,
    OnlyOneApplicable,
    LegacyRuleOverrides,
    LegacyPolicyOverrides,
}

public sealed class Alg
{
    public AlgKind Kind { get; }
    public Effect? Effect { get; }

    public Alg(AlgKind kind, Effect? effect)
    {
        Kind = kind;
        Effect = effect;
    }

    public static Alg Of(AlgKind kind) => new(kind, null);

    public static Alg LegacyRule(Effect effect) => new(AlgKind.LegacyRuleOverrides, effect);

    public static Alg LegacyPolicy(Effect effect) => new(AlgKind.LegacyPolicyOverrides, effect);
}

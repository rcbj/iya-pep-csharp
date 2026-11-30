// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text.RegularExpressions;
using IyaSec.IyaPep.Engine;

namespace IyaSec.IyaPep;

/// <summary>An AuthZEN evaluation as an XACML request, and the decision back.</summary>
public static class Authzen
{
    public const string RecipientSubject = "urn:oasis:names:tc:xacml:1.0:subject-category:recipient-subject";
    public const string IntermediarySubject = "urn:oasis:names:tc:xacml:1.0:subject-category:intermediary-subject";
    public const string Codebase = "urn:oasis:names:tc:xacml:1.0:subject-category:codebase";
    public const string RequestingMachine = "urn:oasis:names:tc:xacml:1.0:subject-category:requesting-machine";
    public const string SubjectId = "urn:oasis:names:tc:xacml:1.0:subject:subject-id";
    public const string ResourceId = "urn:oasis:names:tc:xacml:1.0:resource:resource-id";
    public const string ActionId = "urn:oasis:names:tc:xacml:1.0:action:action-id";
    public const string CurrentTime = "urn:oasis:names:tc:xacml:1.0:environment:current-time";
    public const string CurrentDate = "urn:oasis:names:tc:xacml:1.0:environment:current-date";
    public const string CurrentDateTime = "urn:oasis:names:tc:xacml:1.0:environment:current-dateTime";
    public const string Boolean = "http://www.w3.org/2001/XMLSchema#boolean";
    public const string Integer = "http://www.w3.org/2001/XMLSchema#integer";
    public const string Double = "http://www.w3.org/2001/XMLSchema#double";
    public const string Time = "http://www.w3.org/2001/XMLSchema#time";
    public const string Date = "http://www.w3.org/2001/XMLSchema#date";
    public const string DateTime = "http://www.w3.org/2001/XMLSchema#dateTime";
    public const string DayTimeDuration = "http://www.w3.org/2001/XMLSchema#dayTimeDuration";
    public const string YearMonthDuration = "http://www.w3.org/2001/XMLSchema#yearMonthDuration";
    public const string AnyUri = "http://www.w3.org/2001/XMLSchema#anyURI";
    public const string HexBinary = "http://www.w3.org/2001/XMLSchema#hexBinary";
    public const string Base64Binary = "http://www.w3.org/2001/XMLSchema#base64Binary";
    public const string Rfc822Name = "urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name";
    public const string X500Name = "urn:oasis:names:tc:xacml:1.0:data-type:x500Name";
    public const string DnsName = "urn:oasis:names:tc:xacml:2.0:data-type:dnsName";
    public const string IpAddress = "urn:oasis:names:tc:xacml:2.0:data-type:ipAddress";
    public const string Protocol = "urn:sts:xacml:protocol";
    public const string RealmAttr = "urn:sts:xacml:realm";
    public const string AuthzenSubjectType = "urn:sts:xacml:authzen:subject-type";
    public const string AuthzenResourceType = "urn:sts:xacml:authzen:resource-type";
    public const string AuthzenCaller = "urn:sts:xacml:authzen:caller";
    public const string AuthzenApplication = "urn:sts:xacml:authzen:application";
    public const string AuthzenSupplied = "urn:sts:xacml:authzen:supplied";

    static readonly (string Name, string Uri)[] Objects =
    {
        ("subject", Names.AccessSubject),
        ("resource", Names.Resource),
        ("action", Names.Action),
        ("context", Names.Environment),
    };
    static readonly string[] RowMembers = { "object", "property", "attributeId", "category", "dataType", "multiplicity", "description" };
    static readonly (string Name, string Uri)[] Categories =
    {
        ("access-subject", Names.AccessSubject),
        ("recipient-subject", RecipientSubject),
        ("intermediary-subject", IntermediarySubject),
        ("codebase", Codebase),
        ("requesting-machine", RequestingMachine),
        ("resource", Names.Resource),
        ("action", Names.Action),
        ("environment", Names.Environment),
    };
    static readonly (string Name, string Uri)[] DataTypes =
    {
        ("string", Names.String), ("boolean", Boolean), ("integer", Integer), ("double", Double),
        ("time", Time), ("date", Date), ("dateTime", DateTime), ("dayTimeDuration", DayTimeDuration),
        ("yearMonthDuration", YearMonthDuration), ("anyURI", AnyUri), ("hexBinary", HexBinary),
        ("base64Binary", Base64Binary), ("rfc822Name", Rfc822Name), ("x500Name", X500Name),
        ("dnsName", DnsName), ("ipAddress", IpAddress),
    };
    static readonly string[] SubjectCategories = { Names.AccessSubject, RecipientSubject, IntermediarySubject, Codebase, RequestingMachine };
    static readonly string[] AdapterIds = { SubjectId, ResourceId, ActionId, CurrentTime, CurrentDate, CurrentDateTime };
    static readonly string[] AdapterContext = { "supported_obligations", "approval", "application" };
    static readonly string[] BindingContext =
    {
        "client_id", "acr", "amr", "auth_time", "cnf", "jti", "subject_token_type",
        "actor_token_type", "subject_token", "act", "may_act",
    };
    static readonly (string Object, string[] Members)[] Entities =
    {
        ("subject", new[] { "type", "id" }),
        ("action", new[] { "name" }),
        ("resource", new[] { "type", "id" }),
    };
    const string Reserved = "urn:sts:xacml:";
    const int MaxPathDepth = 6;
    const int MaxAttributeId = 512;
    const int MaxText = 1024;
    const int MaxValue = 8192;
    const int MaxBag = 256;
    const int MaxNesting = 8;
    const long MaxSafe = 9_007_199_254_740_991;
    const string Log = "urn:sts:xacml:obligation:log";
    const string Missing = "urn:oasis:names:tc:xacml:1.0:status:missing-attribute";
    const string ObligationPrefix = "urn:sts:xacml:authzen:obligation:";
    const long LongMax = 9_223_372_036_854_775_807;
    static readonly Regex Bare = new("^[A-Za-z][A-Za-z0-9;-]*$", RegexOptions.CultureInvariant);
    static readonly Regex Path = new("^[A-Za-z0-9_$@:\\-]{1,64}$", RegexOptions.CultureInvariant);
    static readonly Regex IntegerLex = new("^[+-]?[0-9]+$", RegexOptions.CultureInvariant);
    static readonly Regex DoubleLex = new("^[+-]?([0-9]+(\\.[0-9]*)?|\\.[0-9]+)([eE][+-]?[0-9]+)?$", RegexOptions.CultureInvariant);
    static readonly Regex DateLex = new("^(-?[0-9]{4,})-([0-9]{2})-([0-9]{2})(?:Z|[+-][0-9]{2}:[0-9]{2})?$", RegexOptions.CultureInvariant);
    static readonly Regex TimeLex = new("^([0-9]{2}):([0-9]{2}):([0-9]{2}(?:\\.[0-9]+)?)(?:Z|[+-][0-9]{2}:[0-9]{2})?$", RegexOptions.CultureInvariant);
    static readonly Regex DateTimeLex = new("^(-?[0-9]{4,})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2}(?:\\.[0-9]+)?)(?:Z|[+-][0-9]{2}:[0-9]{2})?$", RegexOptions.CultureInvariant);
    static readonly Regex YearMonth = new("^-?P(?:([0-9]+)Y)?(?:([0-9]+)M)?$", RegexOptions.CultureInvariant);
    static readonly Regex DayTime = new("^-?P(?:([0-9]+)D)?(?:T(?:([0-9]+)H)?(?:([0-9]+)M)?(?:([0-9]+(?:\\.[0-9]+)?)S)?)?$", RegexOptions.CultureInvariant);

    public static string NumberText(double n) => Values.JsNumber(n);

    public static List<string> KeysInJsOrder(JNode mapping)
    {
        var indexed = new List<(long Index, string Key)>();
        var rest = new List<string>();
        foreach (string key in mapping.Keys)
        {
            long? index = ArrayIndex(key);
            if (index is null)
            {
                rest.Add(key);
            }
            else
            {
                indexed.Add((index.Value, key));
            }
        }
        indexed.Sort((a, b) => a.Index.CompareTo(b.Index));
        var ordered = new List<string>();
        foreach ((long _, string key) in indexed)
        {
            ordered.Add(key);
        }
        ordered.AddRange(rest);
        return ordered;
    }

    public static string? Lexical(string dataType, JNode? value)
    {
        if (value is null || value.IsNull)
        {
            return null;
        }
        if (value.IsText)
        {
            return value.Text.Length <= MaxValue ? value.Text : null;
        }
        if (value.IsBool)
        {
            return dataType == Boolean ? (value.Bool ? "true" : "false") : null;
        }
        if (value.IsNumber)
        {
            if (dataType == Integer && value.IsIntegral)
            {
                if (BigAbs(value.Int) > MaxSafe)
                {
                    return null;
                }
                return NumberText((double)value.Int);
            }
            double n = value.AsDouble();
            if (double.IsNaN(n) || double.IsInfinity(n))
            {
                return null;
            }
            if (dataType == Integer)
            {
                if (n != Math.Round(n) || Math.Abs(n) > MaxSafe)
                {
                    return null;
                }
                return NumberText(n);
            }
            if (dataType == Double)
            {
                return NumberText(n);
            }
            return null;
        }
        return null;
    }

    public static bool LexicallyValid(string dataType, string text)
    {
        if (dataType == Boolean)
        {
            string trimmed = Values.TrimUnicode(text);
            return trimmed is "true" or "false" or "1" or "0";
        }
        if (dataType == Integer)
        {
            return IntegerLex.IsMatch(Values.TrimUnicode(text));
        }
        if (dataType == Double)
        {
            return ValidDouble(Values.TrimUnicode(text));
        }
        if (dataType == Date)
        {
            return Temporal(DateLex, text, true, false);
        }
        if (dataType == Time)
        {
            return Temporal(TimeLex, text, false, true);
        }
        if (dataType == DateTime)
        {
            return Temporal(DateTimeLex, text, true, true);
        }
        if (dataType == YearMonthDuration)
        {
            return ValidYearMonth(Values.TrimUnicode(text));
        }
        if (dataType == DayTimeDuration)
        {
            return ValidDayTime(Values.TrimUnicode(text));
        }
        if (dataType == HexBinary)
        {
            string trimmed = Values.TrimUnicode(text);
            if (trimmed.Length % 2 != 0)
            {
                return false;
            }
            foreach (char c in trimmed)
            {
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
                {
                    return false;
                }
            }
            return true;
        }
        if (dataType == Base64Binary)
        {
            return ValidBase64(text);
        }
        if (dataType == Rfc822Name)
        {
            return ValidRfc822(Values.TrimUnicode(text));
        }
        if (dataType == X500Name)
        {
            return ValidX500(Values.TrimUnicode(text));
        }
        if (dataType == DnsName)
        {
            return ValidDns(Values.TrimUnicode(text));
        }
        if (dataType == IpAddress)
        {
            return ValidIp(Values.TrimUnicode(text));
        }
        return true;
    }

    public static Mapped MapEvaluation(JNode body, Catalogue catalogue, Trusted trusted)
    {
        Reading reading = ReadEvaluation(body, catalogue.Rows);
        if (!string.IsNullOrEmpty(reading.Application) && reading.Application != trusted.Application)
        {
            throw new Refusal(403, "STS-AUTHZEN-0025", "context.application \"" + Clip(reading.Application, 120) + "\" is not an application this PEP may ask about.");
        }
        Request request = BuildRequest(reading, trusted);
        if (trusted.Fga)
        {
            AddFga(request, trusted.Application);
        }
        return new Mapped(request, reading.Supported);
    }

    public static Outcome DecideOutcome(EngineResponse response, List<string>? supported, bool profile)
    {
        bool fault = response.Decision == EngineDecision.Indeterminate && response.StatusCode != Missing;
        return OutcomeWithFault(response, fault, supported, profile);
    }

    public static Outcome OutcomeWithFault(EngineResponse response, bool fault, List<string>? supported, bool profile)
    {
        var discharged = new List<string>();
        var undischargeable = new List<string>();
        foreach (EngineObligation obligation in response.Obligations)
        {
            if (obligation.Id == Log)
            {
                discharged.Add(obligation.Id);
            }
            else
            {
                undischargeable.Add(obligation.Id);
            }
        }
        bool permit = response.Decision == EngineDecision.Permit;
        bool decision = !fault && permit && undischargeable.Count == 0;
        string why;
        if (fault)
        {
            why = "The PDP could not evaluate the request (it said " + response.Decision.AsString() + ").";
        }
        else if (!permit)
        {
            why = "The policy said " + response.Decision.AsString() + ", and anything that is not Permit is a refusal.";
        }
        else if (undischargeable.Count == 0)
        {
            why = "The policy said Permit.";
        }
        else
        {
            why = "The policy said Permit, but the decision carries obligation(s) this PEP cannot discharge ("
                + string.Join(", ", undischargeable)
                + "); a PEP that cannot fulfil an obligation must not grant the access.";
        }
        var handed = new List<Handed>();
        var problems = new List<string>();
        if (!fault && profile && supported is not null)
        {
            (List<Handed> profiled, List<string> profileProblems) = Profile(response);
            problems = profileProblems;
            bool allDeclared = profiled.Count > 0 && problems.Count == 0 && profiled.All(item => supported.Contains(item.Kind));
            if (allDeclared)
            {
                handed = profiled;
                undischargeable = new List<string>();
                if (permit)
                {
                    decision = true;
                    why = "The policy said Permit, with obligations the caller declared it carries out.";
                }
            }
        }
        return new Outcome(decision, fault, response.Decision, why, discharged, undischargeable, handed, problems);
    }

    static void AddFga(Request request, string application)
    {
        bool include = true;
        foreach (Category category in request.Categories)
        {
            foreach (Engine.Attribute attribute in category.Attributes)
            {
                include = attribute.IncludeInResult;
                Put(request, Names.Resource, "urn:sts:xacml:fga:application", application, include);
                Put(request, Names.Environment, "urn:sts:xacml:fga:stage", "access", include);
                return;
            }
        }
        Put(request, Names.Resource, "urn:sts:xacml:fga:application", application, include);
        Put(request, Names.Environment, "urn:sts:xacml:fga:stage", "access", include);
    }

    static void Put(Request request, string category, string attributeId, string? value, bool include)
    {
        var values = new List<Engine.AttributeValue>();
        if (!string.IsNullOrEmpty(value))
        {
            values.Add(Engine.AttributeValue.String(value));
        }
        var attribute = new Engine.Attribute(attributeId, null, include, values);
        foreach (Category existing in request.Categories)
        {
            if (existing.CategoryUri == category)
            {
                existing.Attributes.Add(attribute);
                return;
            }
        }
        request.Categories.Add(new Category(category, false, new List<Engine.Attribute> { attribute }));
    }

    static Reading ReadEvaluation(JNode body, List<Row> rows)
    {
        if (!body.IsObject)
        {
            throw Refused("STS-AUTHZEN-0001", "An access evaluation is a JSON object with subject, action, resource and, optionally, context.");
        }
        var required = new List<string>();
        foreach ((string objectName, string[] members) in Entities)
        {
            if (body.Get(objectName) is null)
            {
                var wanted = new List<string>();
                foreach (string member in members)
                {
                    wanted.Add(objectName + "." + member);
                }
                throw Refused("STS-AUTHZEN-0002", "The request has no " + objectName + "; AuthZEN requires " + string.Join(" and ", wanted) + ".");
            }
            JNode? obj = body.Get(objectName);
            if (obj is not { IsObject: true })
            {
                throw Refused("STS-AUTHZEN-0003", objectName + " is a JSON object.");
            }
            foreach (string member in members)
            {
                JNode? value = obj.Get(member);
                if (value is null || value.IsNull || (value.IsText && value.Text.Length == 0))
                {
                    throw Refused("STS-AUTHZEN-0002", objectName + "." + member + " is required, as a non-empty string.");
                }
                if (value.IsText && value.Text.Length <= MaxText)
                {
                    required.Add(value.Text);
                }
                else
                {
                    throw Refused("STS-AUTHZEN-0003", objectName + "." + member + " is a string of at most " + MaxText + " characters.");
                }
            }
            if (obj.Get("properties") is not null && obj.Get("properties") is not { IsObject: true })
            {
                throw Refused("STS-AUTHZEN-0003", objectName + ".properties is a JSON object.");
            }
        }
        JNode context;
        if (body.Get("context") is null)
        {
            context = JNode.Object();
        }
        else if (body.Get("context") is { IsObject: true } given)
        {
            context = given;
        }
        else
        {
            throw Refused("STS-AUTHZEN-0003", "context is a JSON object.");
        }
        JNode? applicationNode = context.Get("application");
        string application;
        if (applicationNode is null || applicationNode.IsNull)
        {
            application = "";
        }
        else if (applicationNode.IsText && applicationNode.Text.Length > 0 && applicationNode.Text.Length <= MaxText)
        {
            application = applicationNode.Text;
        }
        else
        {
            throw Refused("STS-AUTHZEN-0003", "context.application is a non-empty string naming an application this caller may ask about.");
        }
        List<string>? supported = null;
        if (context.Get("supported_obligations") is { IsNull: false })
        {
            supported = Declared(context.Get("supported_obligations")!);
        }
        bool approval = false;
        JNode? approvalNode = context.Get("approval");
        if (approvalNode is not null && !approvalNode.IsNull)
        {
            JNode? ident = approvalNode.IsObject ? approvalNode.Get("id") : null;
            bool well = approvalNode.IsObject && ident is { IsText: true } && ident.Text.Length > 0 && ident.Text.Length <= MaxText;
            if (!well)
            {
                throw Refused("STS-AUTHZEN-0003", "context.approval is the approval object a completed access request returned, with its id.");
            }
            approval = true;
        }
        var supplied = new List<string> { "subject.type", "subject.id", "action.name", "resource.type", "resource.id" };
        if (application.Length > 0)
        {
            supplied.Add("context.application");
        }
        if (supported is not null)
        {
            supplied.Add("context.supported_obligations");
        }
        if (approval)
        {
            supplied.Add("context.approval");
        }
        var walker = new Walker(rows, supplied);
        foreach (string entity in new[] { "subject", "action", "resource" })
        {
            JNode? properties = body.Get(entity)!.Get("properties");
            if (properties is { IsObject: true })
            {
                walker.Walk(entity, entity + ".properties.", properties, "", 0);
            }
        }
        JNode rest = JNode.Object();
        foreach (string key in context.Keys)
        {
            if (!AdapterContext.Contains(key))
            {
                rest.Set(key, context.Get(key)!);
            }
        }
        walker.Walk("context", "context.", rest, "", 0);
        return new Reading(required, application, supported, walker.Supplied, walker.Attributes);
    }

    static List<string> Declared(JNode value)
    {
        Refusal refusal = Refused("STS-AUTHZEN-0003", "context.supported_obligations is an array of at most 32 obligation type names.");
        if (!value.IsArray || value.Items.Count > 32)
        {
            throw refusal;
        }
        var output = new List<string>();
        foreach (JNode item in value.Items)
        {
            if (!item.IsText || item.Text.Length > 64)
            {
                throw refusal;
            }
            output.Add(item.Text);
        }
        return output;
    }

    static Request BuildRequest(Reading reading, Trusted trusted)
    {
        var builder = new Builder();
        builder.Text(Names.AccessSubject, SubjectId, new List<string> { reading.Required[1] });
        builder.Text(Names.AccessSubject, AuthzenSubjectType, One(reading.Required[0]));
        builder.Text(Names.Action, ActionId, new List<string> { reading.Required[2] });
        builder.Text(Names.Resource, ResourceId, new List<string> { reading.Required[4] });
        builder.Text(Names.Resource, AuthzenResourceType, One(reading.Required[3]));
        builder.Text(Names.Environment, Protocol, new List<string> { "authzen" });
        builder.Text(Names.Environment, RealmAttr, One(trusted.Realm));
        builder.Text(Names.Environment, AuthzenCaller, One(trusted.Caller));
        builder.Text(Names.Environment, AuthzenApplication, One(trusted.Application));
        builder.Text(Names.Environment, AuthzenSupplied, reading.Supplied);
        foreach (MappedAttribute mapped in reading.Attributes)
        {
            builder.Add(mapped.Row.Category, mapped.Row.AttributeId, mapped.Values, mapped.Row.DataType);
        }
        return builder.Build();
    }

    static List<string> One(string? value) => string.IsNullOrEmpty(value) ? new List<string>() : new List<string> { value };

    static (List<Handed> Handed, List<string> Problems) Profile(EngineResponse response)
    {
        var handed = new List<Handed>();
        var problems = new List<string>();
        foreach (EngineObligation obligation in response.Obligations)
        {
            if (obligation.Id == Log)
            {
                continue;
            }
            string named = obligation.Id.StartsWith(ObligationPrefix, StringComparison.Ordinal)
                ? obligation.Id[ObligationPrefix.Length..]
                : "";
            string kind = "custom";
            string[] required = Array.Empty<string>();
            string[] arrays = Array.Empty<string>();
            if (named == "step-up")
            {
                kind = "step-up";
                required = new[] { "acr_value" };
                arrays = new[] { "amr_values" };
            }
            else if (named == "notification")
            {
                kind = "notification";
                required = new[] { "to", "body" };
                arrays = new[] { "to" };
            }
            else if (named == "session_termination")
            {
                kind = "session_termination";
                required = new[] { "subject" };
                arrays = Array.Empty<string>();
            }
            JNode properties = JNode.Object();
            if (kind == "custom")
            {
                properties.Set("xacml_obligation", JNode.FromString(obligation.Id));
            }
            foreach (Assignment assignment in obligation.Assignments)
            {
                int colon = assignment.AttributeId.LastIndexOf(':');
                string name = colon < 0 ? assignment.AttributeId : assignment.AttributeId[(colon + 1)..];
                if (name.Length == 0)
                {
                    continue;
                }
                JNode? existing = properties.Get(name);
                if (existing is null && arrays.Contains(name))
                {
                    JNode list = JNode.Array();
                    list.Items.Add(JNode.FromString(assignment.Value));
                    properties.Set(name, list);
                }
                else if (existing is null)
                {
                    properties.Set(name, JNode.FromString(assignment.Value));
                }
                else if (existing.IsArray)
                {
                    existing.Items.Add(JNode.FromString(assignment.Value));
                }
                else
                {
                    JNode list = JNode.Array();
                    list.Items.Add(existing);
                    list.Items.Add(JNode.FromString(assignment.Value));
                    properties.Set(name, list);
                }
            }
            var missing = new List<string>();
            foreach (string name in required)
            {
                JNode? held = properties.Get(name);
                if (held is null || (held.IsText && held.Text.Length == 0))
                {
                    missing.Add(name);
                }
            }
            if (missing.Count > 0)
            {
                problems.Add(obligation.Id + " is a " + kind + " obligation without " + string.Join(", ", missing));
                continue;
            }
            JNode shaped = JNode.Object();
            shaped.Set("id", JNode.FromString("obligation-" + (handed.Count + 1)));
            shaped.Set("type", JNode.FromString(kind));
            shaped.Set("properties", properties);
            handed.Add(new Handed(kind, shaped));
        }
        return (handed, problems);
    }

    static List<string> RowValues(Row row, JNode value, string named)
    {
        string shown = Clip(named, 200);
        if (value.IsObject)
        {
            throw Refused("STS-AUTHZEN-0008", shown + " is an object, which reaches a request only through rows for its own members (" + shown + ".<member>).");
        }
        if (value.IsArray && !row.Bag)
        {
            throw Refused("STS-AUTHZEN-0007", shown + " is an array, and its row sends a single value.");
        }
        List<JNode> items = value.IsArray ? value.Items : new List<JNode> { value };
        if (items.Count > MaxBag)
        {
            throw Refused("STS-AUTHZEN-0007", shown + " carries more than " + MaxBag + " values.");
        }
        var output = new List<string>();
        foreach (JNode item in items)
        {
            if (item.IsNull)
            {
                throw Refused("STS-AUTHZEN-0005", shown + " holds a null, which is not a value.");
            }
            if (item.IsObject || item.IsArray)
            {
                throw Refused("STS-AUTHZEN-0008", shown + " holds an object or an array; a bag holds scalars.");
            }
            string? text = Lexical(row.DataType, item);
            if (text is null)
            {
                throw Refused("STS-AUTHZEN-0006", shown + " is a JSON " + JsonKind(item) + ", which does not reach its row's " + TypeLabel(row.DataType) + ".");
            }
            if (!LexicallyValid(row.DataType, text))
            {
                throw Refused("STS-AUTHZEN-0006", shown + " is not a valid " + TypeLabel(row.DataType) + ".");
            }
            output.Add(text);
        }
        return output;
    }

    static string TypeLabel(string uri)
    {
        foreach ((string name, string typeUri) in DataTypes)
        {
            if (typeUri == uri)
            {
                return name;
            }
        }
        return uri;
    }

    static string JsonKind(JNode value)
    {
        if (value.IsText)
        {
            return "string";
        }
        if (value.IsNumber)
        {
            return "number";
        }
        if (value.IsBool)
        {
            return "boolean";
        }
        return "object";
    }

    static bool Temporal(Regex pattern, string text, bool dated, bool timed)
    {
        System.Text.RegularExpressions.Match caps = pattern.Match(Values.TrimUnicode(text));
        if (!caps.Success)
        {
            return false;
        }
        int next = 1;
        if (dated)
        {
            long? month = ParseLong(caps.Groups[2].Value);
            long? day = ParseLong(caps.Groups[3].Value);
            if (ParseLong(caps.Groups[1].Value) is null || month is null || day is null)
            {
                return false;
            }
            if (month < 1 || month > 12 || day < 1 || day > 31)
            {
                return false;
            }
            next = 4;
        }
        if (timed)
        {
            long? hour = ParseLong(caps.Groups[next].Value);
            long? minute = ParseLong(caps.Groups[next + 1].Value);
            if (hour is null || minute is null || !caps.Groups[next + 2].Success)
            {
                return false;
            }
            if (!double.TryParse(caps.Groups[next + 2].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out double second))
            {
                return false;
            }
            if (hour > 24 || minute > 59 || second >= 61.0)
            {
                return false;
            }
        }
        return true;
    }

    static long? ParseLong(string? text)
    {
        if (text is null)
        {
            return null;
        }
        if (!long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out long value))
        {
            return null;
        }
        if (Math.Abs(value) > LongMax)
        {
            return null;
        }
        return value;
    }

    static bool ValidYearMonth(string text)
    {
        System.Text.RegularExpressions.Match caps = YearMonth.Match(text);
        if (!caps.Success)
        {
            return false;
        }
        bool any = false;
        for (int i = 1; i <= 2; i++)
        {
            if (caps.Groups[i].Success)
            {
                any = true;
                if (ParseLong(caps.Groups[i].Value) is null)
                {
                    return false;
                }
            }
        }
        return any;
    }

    static bool ValidDayTime(string text)
    {
        System.Text.RegularExpressions.Match caps = DayTime.Match(text);
        if (!caps.Success || text.EndsWith('T'))
        {
            return false;
        }
        if (!caps.Groups[1].Success && !caps.Groups[2].Success && !caps.Groups[3].Success && !caps.Groups[4].Success)
        {
            return false;
        }
        for (int i = 1; i <= 3; i++)
        {
            if (caps.Groups[i].Success && ParseLong(caps.Groups[i].Value) is null)
            {
                return false;
            }
        }
        return true;
    }

    static bool ValidDouble(string text)
    {
        if (text is "INF" or "+INF" or "-INF" or "NaN")
        {
            return true;
        }
        if (!DoubleLex.IsMatch(text))
        {
            return false;
        }
        return double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out _);
    }

    static bool ValidBase64(string text)
    {
        var compact = new System.Text.StringBuilder();
        foreach (char c in text)
        {
            if (!Values.IsUnicodeSpace(c))
            {
                compact.Append(c);
            }
        }
        string rawText = compact.ToString();
        int end = rawText.Length;
        while (end > 0 && rawText[end - 1] == '=')
        {
            end--;
        }
        string raw = rawText[..end];
        if (rawText.Length % 4 != 0 || rawText.Length - raw.Length > 2)
        {
            return false;
        }
        foreach (char c in raw)
        {
            bool ok = c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '+' or '/';
            if (!ok)
            {
                return false;
            }
        }
        return true;
    }

    static bool ValidRfc822(string text)
    {
        int at = text.LastIndexOf('@');
        if (at < 0)
        {
            return false;
        }
        string local = text[..at];
        string domain = text[(at + 1)..];
        return local.Length > 0 && domain.Length > 0 && CleanRfc822(local) && CleanRfc822(domain);
    }

    static bool CleanRfc822(string text)
    {
        foreach (char c in text)
        {
            if (Values.IsUnicodeSpace(c) || c == '@')
            {
                return false;
            }
        }
        return true;
    }

    static bool ValidX500(string text)
    {
        if (text.Length == 0)
        {
            return false;
        }
        var pieces = new List<string> { "" };
        bool escaped = false;
        bool quoted = false;
        foreach (char c in text)
        {
            if (escaped)
            {
                escaped = false;
                pieces[^1] += c;
            }
            else if (c == '\\')
            {
                escaped = true;
                pieces[^1] += c;
            }
            else if (c == '"')
            {
                quoted = !quoted;
                pieces[^1] += c;
            }
            else if (c == ',' && !quoted)
            {
                pieces.Add("");
            }
            else
            {
                pieces[^1] += c;
            }
        }
        foreach (string piece in pieces)
        {
            string trimmed = Values.TrimUnicode(piece);
            int eq = trimmed.IndexOf('=');
            if (eq <= 0)
            {
                return false;
            }
        }
        return true;
    }

    static bool ValidPorts(string ports)
    {
        if (ports.Length == 0 || ports.Contains('-'))
        {
            return true;
        }
        string trimmed = ports;
        while (trimmed.Length > 0 && Values.IsUnicodeSpace(trimmed[0]))
        {
            trimmed = trimmed[1..];
        }
        if (trimmed.Length > 0 && (trimmed[0] == '-' || trimmed[0] == '+'))
        {
            trimmed = trimmed[1..];
        }
        int digits = 0;
        while (digits < trimmed.Length && trimmed[digits] >= '0' && trimmed[digits] <= '9')
        {
            digits++;
        }
        if (digits == 0)
        {
            return false;
        }
        return ParseLong(trimmed[..digits]) is not null;
    }

    static bool ValidDns(string text)
    {
        int colon = text.IndexOf(':');
        string host = colon < 0 ? text : text[..colon];
        string ports = colon < 0 ? "" : text[(colon + 1)..];
        if (host.Length == 0 || host.Any(c => Values.IsUnicodeSpace(c)))
        {
            return false;
        }
        return ValidPorts(ports);
    }

    static bool ValidIp(string text)
    {
        if (text.Length == 0)
        {
            return false;
        }
        string rest;
        if (text[0] == '[')
        {
            int close = text.IndexOf(']');
            if (close < 0)
            {
                return false;
            }
            rest = text[(close + 1)..];
        }
        else
        {
            int colon = text.IndexOf(':');
            rest = colon < 0 ? "" : text[colon..];
        }
        if (rest.StartsWith(':'))
        {
            rest = rest[1..];
        }
        return ValidPorts(rest);
    }

    static bool JsSpace(int code) => code == 0xFEFF || Values.IsUnicodeSpace(code);

    static string JsTrim(string text)
    {
        int start = 0;
        int end = text.Length;
        while (start < end && JsSpace(text[start]))
        {
            start++;
        }
        while (end > start && JsSpace(text[end - 1]))
        {
            end--;
        }
        return text[start..end];
    }

    static bool AnyJsSpace(string text)
    {
        foreach (char c in text)
        {
            if (JsSpace(c))
            {
                return true;
            }
        }
        return false;
    }

    public static string Clip(string text, int limit)
    {
        if (text.Length <= limit)
        {
            return text;
        }
        return text[..limit];
    }

    static long? ArrayIndex(string key)
    {
        if (key.Length == 0)
        {
            return null;
        }
        foreach (char c in key)
        {
            if (c < '0' || c > '9')
            {
                return null;
            }
        }
        if (key != "0" && key[0] == '0')
        {
            return null;
        }
        if (!long.TryParse(key, NumberStyles.None, CultureInfo.InvariantCulture, out long value))
        {
            return null;
        }
        if (value >= 0 && value < 4_294_967_295L)
        {
            return value;
        }
        return null;
    }

    static string Member(JNode given, string name)
    {
        JNode? value = given.Get(name);
        if (value is not { IsText: true })
        {
            return "";
        }
        return JsTrim(value.Text);
    }

    static System.Numerics.BigInteger BigAbs(System.Numerics.BigInteger value) => value.Sign < 0 ? -value : value;

    static Refusal RowRefused(string code, string message) => new(400, code, message);

    static Refusal Refused(string code, string message) => new(400, code, message);

    static Refusal? ReservedId(string attributeId, string category)
    {
        if (attributeId.StartsWith(Reserved, StringComparison.OrdinalIgnoreCase))
        {
            return RowRefused("STS-AUTHZEN-0011", "\"" + attributeId + "\" is in " + Reserved + ", where the trusted facts live; a request-supplied value suppresses the PIP, so a row onto it would let a caller forge one");
        }
        if (AdapterIds.Contains(attributeId))
        {
            return RowRefused("STS-AUTHZEN-0011", "\"" + attributeId + "\" is written from subject.id, action.name or resource.id, or supplied by the PDP, and from nothing else");
        }
        if (SubjectCategories.Contains(category) && Bare.IsMatch(attributeId))
        {
            return RowRefused("STS-AUTHZEN-0012", "\"" + attributeId + "\" in a subject category names a directory attribute, which the directory answers; map the property onto an identifier of your own, such as urn:example:" + attributeId);
        }
        return null;
    }

    public static Row ReadRow(JNode value)
    {
        if (value.IsText)
        {
            JNode? parsed = JNode.Parse(value.Text);
            if (parsed is null)
            {
                throw RowRefused("STS-AUTHZEN-0010", "a catalogue row given as text must be JSON: the text is not JSON");
            }
            value = parsed;
        }
        if (!value.IsObject)
        {
            throw RowRefused("STS-AUTHZEN-0010", "a catalogue row is a JSON object: object, property, attributeId, and optionally category, dataType, multiplicity and description");
        }
        var unknown = new List<string>();
        foreach (string key in KeysInJsOrder(value))
        {
            if (!RowMembers.Contains(key))
            {
                unknown.Add("\"" + Clip(key, 40) + "\"");
            }
        }
        if (unknown.Count > 0)
        {
            throw RowRefused("STS-AUTHZEN-0010", "a catalogue row has no member " + string.Join(", ", unknown) + "; its members are " + string.Join(", ", RowMembers));
        }
        string objectName = Member(value, "object");
        string? defaultCategory = null;
        foreach ((string name, string uri) in Objects)
        {
            if (name == objectName)
            {
                defaultCategory = uri;
                break;
            }
        }
        if (defaultCategory is null)
        {
            throw RowRefused("STS-AUTHZEN-0010", "object is one of subject, resource, action, context");
        }
        string propertyPath = Member(value, "property");
        string[] segments = propertyPath.Length == 0 ? Array.Empty<string>() : propertyPath.Split('.');
        bool segmentsOk = segments.Length > 0 && segments.Length <= MaxPathDepth && segments.All(segment => Path.IsMatch(segment));
        if (!segmentsOk)
        {
            throw RowRefused("STS-AUTHZEN-0010", "property is a member name or a dotted path of at most " + MaxPathDepth + " names, each of letters, digits, _ $ @ : or -");
        }
        if (objectName == "context" && AdapterContext.Contains(segments[0]))
        {
            throw RowRefused("STS-AUTHZEN-0011", "context." + segments[0] + " is read by the adapter itself and is never a policy property");
        }
        if (objectName == "context" && BindingContext.Contains(segments[0]))
        {
            throw RowRefused("STS-AUTHZEN-0011", "context." + segments[0] + " is read by the token-exchange binding's fixed rules, which a row may add to but never override");
        }
        string attributeId = Member(value, "attributeId");
        if (attributeId.Length == 0 || attributeId.Length > MaxAttributeId || AnyJsSpace(attributeId))
        {
            throw RowRefused("STS-AUTHZEN-0010", "attributeId is a non-empty identifier without white space, of at most " + MaxAttributeId + " characters");
        }
        string categoryGiven = Member(value, "category");
        string category = defaultCategory;
        if (categoryGiven.Length > 0)
        {
            string? found = null;
            foreach ((string name, string uri) in Categories)
            {
                if (categoryGiven == name || categoryGiven == uri)
                {
                    found = uri;
                    break;
                }
            }
            if (found is null)
            {
                throw RowRefused("STS-AUTHZEN-0010", "category is one of access-subject, recipient-subject, intermediary-subject, codebase, requesting-machine, resource, action, environment, or its XACML URI");
            }
            category = found;
        }
        string typeGiven = Member(value, "dataType");
        if (typeGiven.Length == 0)
        {
            typeGiven = "string";
        }
        string? dataType = null;
        foreach ((string name, string uri) in DataTypes)
        {
            if (typeGiven == name || typeGiven == uri)
            {
                dataType = uri;
                break;
            }
        }
        if (dataType is null)
        {
            throw RowRefused("STS-AUTHZEN-0010", "dataType is one of string, boolean, integer, double, time, date, dateTime, dayTimeDuration, yearMonthDuration, anyURI, hexBinary, base64Binary, rfc822Name, x500Name, dnsName, ipAddress, or its URI");
        }
        string multiplicity = Member(value, "multiplicity");
        bool bag;
        if (multiplicity.Length == 0 || multiplicity == "single")
        {
            bag = false;
        }
        else if (multiplicity == "bag")
        {
            bag = true;
        }
        else
        {
            throw RowRefused("STS-AUTHZEN-0010", "multiplicity is single or bag");
        }
        Refusal? reserved = ReservedId(attributeId, category);
        if (reserved is not null)
        {
            throw reserved;
        }
        return new Row(objectName, string.Join(".", segments), attributeId, category, dataType, bag);
    }

    sealed class Walker
    {
        readonly List<Row> _rows;
        public List<string> Supplied { get; }
        public List<MappedAttribute> Attributes { get; } = new();

        public Walker(List<Row> rows, List<string> supplied)
        {
            _rows = rows;
            Supplied = supplied;
        }

        public void Walk(string objectName, string shown, JNode members, string prefix, int depth)
        {
            foreach (string key in KeysInJsOrder(members))
            {
                string path = prefix.Length == 0 ? key : prefix + "." + key;
                string named = shown + path;
                JNode? value = members.Get(key);
                Row? row = null;
                foreach (Row candidate in _rows)
                {
                    if (candidate.Object == objectName && candidate.Property == path)
                    {
                        row = candidate;
                        break;
                    }
                }
                bool branch = row is null && _rows.Any(candidate => candidate.Object == objectName && candidate.Property.StartsWith(path + ".", StringComparison.Ordinal));
                if (row is null && !(branch && value is { IsObject: true }))
                {
                    throw Refused("STS-AUTHZEN-0004", Clip(named, 200) + " is not in this realm's AuthZEN attribute catalogue, and an undeclared property is refused in every mode.");
                }
                if (value is null || value.IsNull)
                {
                    throw Refused("STS-AUTHZEN-0005", Clip(named, 200) + " is null, which is neither absent nor empty: leave it out, or send a value.");
                }
                Supplied.Add(named);
                if (row is not null)
                {
                    Attributes.Add(new MappedAttribute(row, RowValues(row, value, named)));
                }
                else
                {
                    if (depth + 1 > MaxNesting)
                    {
                        throw Refused("STS-AUTHZEN-0008", Clip(named, 200) + " is nested too deeply.");
                    }
                    if (value.IsObject)
                    {
                        Walk(objectName, shown, value, path, depth + 1);
                    }
                }
            }
        }
    }

    sealed class Builder
    {
        readonly List<Category> _categories = new();

        public void Add(string category, string attributeId, List<string> values, string dataType)
        {
            int index = -1;
            for (int i = 0; i < _categories.Count; i++)
            {
                if (_categories[i].CategoryUri == category)
                {
                    index = i;
                    break;
                }
            }
            if (index < 0)
            {
                _categories.Add(new Category(category, false, new List<Engine.Attribute>()));
                index = _categories.Count - 1;
            }
            var typed = new List<Engine.AttributeValue>();
            foreach (string value in values)
            {
                typed.Add(new Engine.AttributeValue(dataType, value));
            }
            _categories[index].Attributes.Add(new Engine.Attribute(attributeId, null, true, typed));
        }

        public void Text(string category, string attributeId, List<string> values) =>
            Add(category, attributeId, values, Names.String);

        public Request Build() => new(true, false, _categories);
    }

    sealed class Reading
    {
        public List<string> Required { get; }
        public string Application { get; }
        public List<string>? Supported { get; }
        public List<string> Supplied { get; }
        public List<MappedAttribute> Attributes { get; }

        public Reading(List<string> required, string application, List<string>? supported, List<string> supplied, List<MappedAttribute> attributes)
        {
            Required = required;
            Application = application;
            Supported = supported;
            Supplied = supplied;
            Attributes = attributes;
        }
    }

    sealed class MappedAttribute
    {
        public Row Row { get; }
        public List<string> Values { get; }

        public MappedAttribute(Row row, List<string> values)
        {
            Row = row;
            Values = values;
        }
    }
}

public sealed class Refusal : Exception
{
    public int Status { get; }
    public string Code { get; }
    public string RefusalMessage { get; }

    public Refusal(int status, string code, string message) : base(code + ": " + message)
    {
        Status = status;
        Code = code;
        RefusalMessage = message;
    }
}

public sealed class Row
{
    public string Object { get; }
    public string Property { get; }
    public string AttributeId { get; }
    public string Category { get; }
    public string DataType { get; }
    public bool Bag { get; }

    public Row(string objectName, string propertyPath, string attributeId, string category, string dataType, bool bag)
    {
        Object = objectName;
        Property = propertyPath;
        AttributeId = attributeId;
        Category = category;
        DataType = dataType;
        Bag = bag;
    }

    public static Row Read(JNode value) => Authzen.ReadRow(value);
}

public sealed class Catalogue
{
    public List<Row> Rows { get; }
    public bool ObligationsProfile { get; }
    public List<string> FgaApplications { get; }

    public Catalogue(List<Row>? rows = null, bool obligationsProfile = false, List<string>? fgaApplications = null)
    {
        Rows = rows ?? new List<Row>();
        ObligationsProfile = obligationsProfile;
        FgaApplications = fgaApplications ?? new List<string>();
    }

    public static Catalogue FromPull(JNode body)
    {
        if (!body.IsObject || body.Get("rows") is not { IsArray: true } rows)
        {
            throw new Refusal(500, "STS-AUTHZEN-0010", "The catalogue pull's answer is not an AuthZEN catalogue: it has no rows array.");
        }
        var parsed = new List<Row>();
        foreach (JNode value in rows.Items)
        {
            Row row;
            try
            {
                row = Row.Read(value);
            }
            catch (Refusal)
            {
                continue;
            }
            if (parsed.Any(held => held.Object == row.Object && held.Property == row.Property))
            {
                continue;
            }
            parsed.Add(row);
        }
        JNode? settingsNode = body.Get("settings");
        JNode settings = settingsNode is { IsObject: true } ? settingsNode : JNode.Object();
        JNode? profile = settings.Get("obligationsProfile");
        bool obligations = profile is { IsBool: true, Bool: true };
        var fga = new List<string>();
        JNode? applications = body.Get("fgaApplications");
        if (applications is { IsArray: true })
        {
            foreach (JNode item in applications.Items)
            {
                if (item.IsText)
                {
                    fga.Add(item.Text);
                }
            }
        }
        return new Catalogue(parsed, obligations, fga);
    }
}

public sealed class Trusted
{
    public string Realm { get; }
    public string Caller { get; }
    public string Application { get; }
    public bool Fga { get; }

    public Trusted(string? realm = "", string? caller = "", string? application = "", bool fga = false)
    {
        Realm = realm ?? "";
        Caller = caller ?? "";
        Application = application ?? "";
        Fga = fga;
    }
}

public sealed class Mapped
{
    public Request Request { get; }
    public List<string>? SupportedObligations { get; }

    public Mapped(Request request, List<string>? supportedObligations)
    {
        Request = request;
        SupportedObligations = supportedObligations;
    }
}

public sealed class Handed
{
    public string Kind { get; }
    public JNode Obligation { get; }

    public Handed(string kind, JNode obligation)
    {
        Kind = kind;
        Obligation = obligation;
    }
}

public sealed class Outcome
{
    public bool Decision { get; }
    public bool Fault { get; }
    public EngineDecision XacmlDecision { get; }
    public string Why { get; }
    public List<string> Discharged { get; }
    public List<string> Undischargeable { get; }
    public List<Handed> Handed { get; }
    public List<string> ObligationProblems { get; }

    public Outcome(bool decision, bool fault, EngineDecision xacmlDecision, string why,
        List<string> discharged, List<string> undischargeable, List<Handed> handed, List<string>? problems)
    {
        Decision = decision;
        Fault = fault;
        XacmlDecision = xacmlDecision;
        Why = why;
        Discharged = discharged;
        Undischargeable = undischargeable;
        Handed = handed;
        ObligationProblems = problems ?? new List<string>();
    }
}

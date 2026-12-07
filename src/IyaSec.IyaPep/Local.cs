// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Xml.Linq;
using IyaSec.IyaPep.Engine;

namespace IyaSec.IyaPep;

/// <summary>Local mode: the bound application's policies, pulled, compiled, and decided in process.</summary>
public static class Local
{
    public const string PipNs = "urn:sts:xacml:pip:1.0";
    public const string XacmlNs = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";
    const string SubjectId = "urn:oasis:names:tc:xacml:1.0:subject:subject-id";
    const string SubjectKind = "urn:sts:xacml:subject-kind";
    public const int MaxDesignators = 50;

    /// <summary>
    /// How many answers in a row must agree on the same lower revision and the
    /// same sync token before the PEP believes the service really went back (a
    /// restore from backup, or a memory store restarted) and adopts it. Two
    /// pulls racing, or a node a moment behind, give at most one stale answer
    /// between newer ones, and any answer that does not agree starts the count
    /// again; three agreeing answers in a row are the service itself.
    /// </summary>
    public const int RegressionAgreements = 3;

    /// <summary>
    /// Pulls the policies and the catalogue, and compiles. <paramref name="held"/>
    /// is what is held now, whose tokens are sent and whose parts are kept on 304.
    /// Revisions (iya-sts #2352): a set whose top-level <c>revision</c> is lower
    /// than the one held, or that would take any document back to a lower
    /// revision, is not installed; the held set is kept and the catalogue is
    /// still taken. An equal revision under another sync token IS installed: the
    /// service moves the token without a new revision for a change that decides
    /// nothing (a description, an orphan mark), and refusing it would leave the
    /// PEP on a token that is never current. A <c>Policy-Revision</c> on a 304
    /// raises the held revision and never lowers it. A service that sends no
    /// revision is followed by its sync token alone, as before.
    /// <para>
    /// The revision going DOWN (rcbj/iya-sts #2385): a restore from backup rolls
    /// the service's counter back with its policies, and a memory store numbers
    /// from 1 again after a restart. Two escapes, so that neither leaves the PEP
    /// on the old policies (or "not current") until it restarts. A FULL pull,
    /// one sent with no sync token (the first pull), is authoritative: it
    /// installs what the service sends, whatever its revision, and the service's
    /// revisions replace the ones held. And after <see cref="RegressionAgreements"/>
    /// answers in a row that go back to the SAME lower revision under the SAME
    /// sync token, that revision becomes the floor: the set is installed and its
    /// document revisions replace the ones held, or, for a 304, the held
    /// revision is lowered to the header's. Any other answer starts the count again.
    /// </para>
    /// </summary>
    public static PullResult Pull(Credential credential, string baseUrl, string name, Held? held)
    {
        string policiesUrl = baseUrl + "/xacml/pep/policies?scope=bound-application&pep=" + Http.QuotePath(name);
        string catalogueUrl = baseUrl + "/xacml/pep/authzen-catalogue";
        string? sentToken = held?.PolicyToken;
        // Sent with no sync token: the service answers with everything it
        // holds, and that answer is authoritative.
        bool full = string.IsNullOrEmpty(sentToken);
        Answer policiesAnswer = credential.Call(Audience.Pep, "GET", policiesUrl, "application/json", Etag(sentToken), null);
        long? heldRevision = held?.Revision;
        Regression? heldRegression = held?.Regression;
        List<PolicyDocument>? policyRows = null;
        string? policyToken = null;
        long? setRevision = null;
        var rowRevisions = new Dictionary<string, long>(StringComparer.Ordinal);
        string? refused = null;
        // What this answer says about going back: null when it did not, else
        // the run it extends or starts.
        Regression? regression = null;
        string? regressionStarted = null;
        string? adopted = null;
        // Whether the held revision and document revisions are REPLACED by this
        // answer's (a full pull, or a lower floor adopted) rather than only raised.
        bool replace = full;
        if (policiesAnswer.Status == 503 && ErrorOf(policiesAnswer) == "temporarily_unavailable")
        {
            // A change is still being numbered on another node. Not a failure:
            // keep what is held and ask again soon.
            return new PullResult(false, null, true, RetryAfterMs(policiesAnswer.RetryAfter), null);
        }
        else if (policiesAnswer.Status == 304 && held is not null)
        {
            setRevision = RevisionOf(policiesAnswer.PolicyRevision);
            if (heldRevision is not null && setRevision is not null && setRevision < heldRevision)
            {
                // The same set, at a lower revision: what a restore that
                // changed no policy looks like. Lowered only once it agrees.
                regression = Regression.Extend(heldRegression, setRevision, held.PolicyToken);
                string why = "the service answered 304 at revision " + setRevision + ", lower than revision "
                    + heldRevision + " held";
                if (regression.Count >= RegressionAgreements)
                {
                    adopted = why + "; " + regression.Count + " answers in a row agree, so revision "
                        + setRevision + " is the new floor";
                    regression = null;
                    replace = true;
                }
                else
                {
                    if (regression.Count == 1)
                    {
                        regressionStarted = why;
                    }
                    setRevision = null;
                }
            }
        }
        else if (policiesAnswer.Status == 200)
        {
            JNode? json = policiesAnswer.Json();
            if (json is not { IsObject: true })
            {
                throw new PepException("policy", "the policy pull is not JSON");
            }
            JNode? sync = json.Get("syncToken");
            policyToken = sync is { IsText: true } ? sync.Text : Unquote(policiesAnswer.Etag);
            policyRows = Rows(json);
            setRevision = RevisionOf(json.Get("revision")) ?? RevisionOf(policiesAnswer.PolicyRevision);
            foreach (JNode row in json.Get("policies")!.Items)
            {
                long? revision = row is { IsObject: true } ? RevisionOf(row.Get("revision")) : null;
                if (revision is not null)
                {
                    rowRevisions[DocumentKey(row)] = revision.Value;
                }
            }
            if (held is not null && !full)
            {
                if (heldRevision is not null && setRevision is not null && setRevision < heldRevision)
                {
                    refused = "the pulled set is at revision " + setRevision + ", older than revision " + heldRevision + " held";
                }
                else
                {
                    // Run whenever the answer carries document revisions, with
                    // or without a top-level one.
                    foreach (KeyValuePair<string, long> row in rowRevisions)
                    {
                        if (held.DocumentRevisions.TryGetValue(row.Key, out long kept) && row.Value < kept)
                        {
                            refused = "the pulled set has policy " + row.Key + " at revision " + row.Value
                                + ", older than revision " + kept + " held";
                            break;
                        }
                    }
                }
                if (refused is not null)
                {
                    regression = Regression.Extend(heldRegression, setRevision, policyToken);
                    if (regression.Count >= RegressionAgreements)
                    {
                        adopted = refused + "; " + regression.Count + " answers in a row agree, so the set is"
                            + " installed and revision " + setRevision + " is the new floor";
                        refused = null;
                        regression = null;
                        replace = true;
                    }
                    else
                    {
                        if (regression.Count == 1)
                        {
                            regressionStarted = refused;
                        }
                        policyRows = null;
                        setRevision = null;
                    }
                }
            }
        }
        else
        {
            throw Refusal("the policy pull", policiesAnswer);
        }
        Answer catalogueAnswer = credential.Call(Audience.Pep, "GET", catalogueUrl, "application/json", Etag(held?.CatalogueToken), null);
        Catalogue? catalogue = null;
        string? catalogueToken = null;
        if (catalogueAnswer.Status == 304 && held is not null)
        {
            catalogue = null;
        }
        else if (catalogueAnswer.Status == 200)
        {
            JNode? json = catalogueAnswer.Json();
            if (json is not { IsObject: true })
            {
                throw new PepException("policy", "the catalogue pull is not JSON");
            }
            JNode? sync = json.Get("syncToken");
            catalogueToken = sync is { IsText: true } ? sync.Text : Unquote(catalogueAnswer.Etag);
            try
            {
                catalogue = Catalogue.FromPull(json);
            }
            catch (Refusal refusal)
            {
                throw new PepException("policy", "the catalogue was refused: " + refusal.Code + " " + refusal.RefusalMessage);
            }
        }
        else
        {
            throw Refusal("the catalogue pull", catalogueAnswer);
        }
        // The held revision only ever rises (the higher of what is held and
        // what this answer carried: a 304's header, or an installed set's),
        // except when this answer replaces it: a full pull, or a floor adopted
        // after agreeing answers.
        long? keptRevision = heldRevision;
        if (replace && setRevision is not null)
        {
            keptRevision = setRevision;
        }
        else if (setRevision is not null && (keptRevision is null || setRevision > keptRevision))
        {
            keptRevision = setRevision;
        }
        bool revisionMoved = keptRevision != heldRevision;
        bool regressionMoved = held is not null && !Regression.SameRun(heldRegression, regression);
        IReadOnlyDictionary<string, long> heldDocuments = held?.DocumentRevisions ?? new Dictionary<string, long>();
        if (policyRows is null && replace && keptRevision is long floor)
        {
            // A 304 floor: the set is unchanged, but no document can be at a
            // revision above the repository's, so a copy held above the new
            // floor is forgotten rather than allowed to refuse the service's
            // next set.
            var lowered = new Dictionary<string, long>(StringComparer.Ordinal);
            foreach (KeyValuePair<string, long> entry in heldDocuments)
            {
                if (entry.Value <= floor)
                {
                    lowered[entry.Key] = entry.Value;
                }
            }
            heldDocuments = lowered;
        }
        if (policyRows is null && catalogue is null)
        {
            if (revisionMoved || regressionMoved)
            {
                return new PullResult(false, new Held(held!.Policies, held.Catalogue, held.PolicyToken, held.CatalogueToken,
                    held.SubjectDesignators, keptRevision, heldDocuments, regression), false, null, refused, regressionStarted, adopted);
            }
            return new PullResult(false, null, false, null, refused, regressionStarted, adopted);
        }
        Policies compiled;
        string keptPolicyToken;
        IReadOnlyDictionary<string, long> keptDocuments;
        if (policyRows is not null)
        {
            try
            {
                compiled = Policies.Compile(policyRows);
            }
            catch (CompileException error)
            {
                throw new PepException("policy", "the pulled set does not compile: " + error.Message);
            }
            keptPolicyToken = policyToken ?? "";
            keptDocuments = rowRevisions;
        }
        else
        {
            compiled = held!.Policies;
            keptPolicyToken = held.PolicyToken;
            keptDocuments = heldDocuments;
        }
        Catalogue keptCatalogue;
        string keptCatalogueToken;
        if (catalogue is not null)
        {
            keptCatalogue = catalogue;
            keptCatalogueToken = catalogueToken ?? "";
        }
        else
        {
            keptCatalogue = held!.Catalogue;
            keptCatalogueToken = held.CatalogueToken;
        }
        return new PullResult(true, new Held(compiled, keptCatalogue, keptPolicyToken, keptCatalogueToken,
            compiled.Designators(Names.AccessSubject), keptRevision, keptDocuments, regression), false, null, refused,
            regressionStarted, adopted);
    }

    public static Made Decide(Credential credential, string baseUrl, Held held, JNode body, Trusted trusted,
        string? subjectId, bool applicationSubject, DateTimeOffset now)
    {
        Mapped mapped;
        try
        {
            mapped = Authzen.MapEvaluation(body, held.Catalogue, trusted);
        }
        catch (Refusal refusal)
        {
            return new Made(Decision.Deny("the evaluation was refused (" + refusal.Code + "): " + refusal.RefusalMessage), null);
        }
        PipAnswers pip = ResolveSubject(credential, baseUrl, held, mapped.Request, subjectId, applicationSubject);
        EngineResponse response = held.Policies.Evaluate(mapped.Request, now, pip);
        Outcome result = Authzen.DecideOutcome(response, mapped.SupportedObligations, held.Catalogue.ObligationsProfile);
        Decision decision;
        if (result.Fault)
        {
            decision = Decision.Unavailable(result.Why);
        }
        else if (result.Decision)
        {
            var obligations = new List<Obligation>();
            foreach (Handed handed in result.Handed)
            {
                Obligation? obligation = Bodies.ObligationFrom(handed.Obligation);
                if (obligation is not null)
                {
                    obligations.Add(obligation);
                }
            }
            var advice = new List<Obligation>();
            foreach (EngineObligation item in response.Advice)
            {
                advice.Add(AdviceOf(item));
            }
            decision = Decision.Permit(obligations, advice);
        }
        else
        {
            decision = Decision.Deny(result.Why);
        }
        return new Made(decision, result);
    }

    public static string PipQuery(string? subjectId, bool applicationSubject, List<Designator>? designators)
    {
        var output = new System.Text.StringBuilder();
        output.Append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        output.Append("<PIPRequest xmlns=\"" + PipNs + "\">\n");
        output.Append("  <Request xmlns=\"" + XacmlNs + "\" CombinedDecision=\"false\" ReturnPolicyIdList=\"false\">\n");
        output.Append("    <Attributes Category=\"" + Names.AccessSubject + "\">\n");
        output.Append("      <Attribute AttributeId=\"" + SubjectId + "\" IncludeInResult=\"true\">\n");
        output.Append("        <AttributeValue DataType=\"" + Names.String + "\">" + Escape(subjectId) + "</AttributeValue>\n");
        output.Append("      </Attribute>\n");
        if (applicationSubject)
        {
            output.Append("      <Attribute AttributeId=\"" + SubjectKind + "\" IncludeInResult=\"false\">\n");
            output.Append("        <AttributeValue DataType=\"" + Names.String + "\">application</AttributeValue>\n");
            output.Append("      </Attribute>\n");
        }
        output.Append("    </Attributes>\n  </Request>\n");
        if (designators is not null)
        {
            foreach (Designator designator in designators)
            {
                output.Append("  <AttributeDesignator xmlns=\"" + XacmlNs + "\" Category=\"" + Escape(designator.Category)
                    + "\" AttributeId=\"" + Escape(designator.AttributeId) + "\" DataType=\""
                    + Escape(designator.DataTypeUri) + "\" MustBePresent=\"false\"/>\n");
            }
        }
        output.Append("</PIPRequest>\n");
        return output.ToString();
    }

    public static PipAnswers ReadPipAnswer(string? text)
    {
        var output = new PipAnswers();
        if (text is null || text.Contains("<!DOCTYPE", StringComparison.OrdinalIgnoreCase))
        {
            return output;
        }
        XElement root;
        try
        {
            root = XElement.Parse(text, LoadOptions.PreserveWhitespace);
        }
        catch (System.Xml.XmlException)
        {
            return output;
        }
        if (root.Name.LocalName != "PIPResponse")
        {
            return output;
        }
        foreach (XElement attributes in Descendants(root, "Attributes"))
        {
            string category = (string?)attributes.Attribute("Category") ?? "";
            foreach (XElement attribute in Children(attributes, "Attribute"))
            {
                string attributeId = (string?)attribute.Attribute("AttributeId") ?? "";
                foreach (XElement value in Children(attribute, "AttributeValue"))
                {
                    XAttribute? type = value.Attribute("DataType");
                    string dataType = type is null ? Names.String : type.Value;
                    string lexical = string.Concat(value.DescendantNodes().OfType<XText>().Select(node => node.Value)).Trim();
                    string key = Key(category, attributeId, dataType);
                    if (!output.Answers.TryGetValue(key, out List<Engine.AttributeValue>? list))
                    {
                        list = new List<Engine.AttributeValue>();
                        output.Answers[key] = list;
                    }
                    list.Add(new Engine.AttributeValue(dataType, lexical));
                }
            }
        }
        return output;
    }

    static PipAnswers ResolveSubject(Credential credential, string baseUrl, Held held, Request request, string? subjectId, bool applicationSubject)
    {
        var carried = new List<string>();
        foreach (Category category in request.Categories)
        {
            if (category.CategoryUri != Names.AccessSubject)
            {
                continue;
            }
            foreach (Engine.Attribute attribute in category.Attributes)
            {
                carried.Add(category.CategoryUri + "\n" + attribute.AttributeId);
            }
        }
        var wanted = new List<Designator>();
        foreach (Designator designator in held.SubjectDesignators)
        {
            if (wanted.Count >= MaxDesignators)
            {
                break;
            }
            if (!carried.Contains(designator.Category + "\n" + designator.AttributeId))
            {
                wanted.Add(designator);
            }
        }
        if (wanted.Count == 0 || string.IsNullOrEmpty(subjectId))
        {
            return new PipAnswers();
        }
        string query = PipQuery(subjectId, applicationSubject, wanted);
        try
        {
            Answer answer = credential.Call(Audience.Pep, "POST", baseUrl + "/xacml/pip", "application/xml", new List<Field>(), Body.XmlBody(query));
            if (answer.Status == 200)
            {
                return ReadPipAnswer(answer.Body);
            }
        }
        catch (PepException)
        {
            return new PipAnswers();
        }
        return new PipAnswers();
    }

    static Obligation AdviceOf(EngineObligation advice)
    {
        JNode properties = JNode.Object();
        foreach (Assignment assignment in advice.Assignments)
        {
            JNode? existing = properties.Get(assignment.AttributeId);
            if (existing is null)
            {
                properties.Set(assignment.AttributeId, JNode.FromString(assignment.Value));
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
                properties.Set(assignment.AttributeId, list);
            }
        }
        string id = advice.Id ?? "";
        return new Obligation(id, id, properties);
    }

    static List<PolicyDocument> Rows(JNode json)
    {
        JNode? listed = json.Get("policies");
        if (listed is not { IsArray: true })
        {
            throw new PepException("policy", "the policy pull has no policies array");
        }
        var rows = new List<PolicyDocument>();
        foreach (JNode row in listed.Items)
        {
            rows.Add(new PolicyDocument(
                Text(row, "policyId"),
                Text(row, "kind"),
                Text(row, "version"),
                row is { IsObject: true } && row.Get("isRoot") is { IsBool: true, Bool: true },
                Text(row, "document")));
        }
        int roots = rows.Count(row => row.IsRoot);
        if (roots != 1)
        {
            string note = Text(json, "rootNote");
            throw new PepException("policy", ("the pulled set has no single root policy " + note).TrimEnd());
        }
        return rows;
    }

    static string ErrorOf(Answer answer)
    {
        JNode? json = answer.Json();
        return json is { IsObject: true } && json.Get("error") is { IsText: true } error ? error.Text : "";
    }

    /// <summary>A revision: a non-negative JSON integer, or null when there is none to read.</summary>
    static long? RevisionOf(JNode? value)
    {
        if (value is not { IsIntegral: true } || value.Int < 0 || value.Int > long.MaxValue)
        {
            return null;
        }
        return (long)value.Int;
    }

    /// <summary>A <c>Policy-Revision</c> header: decimal digits only, or null.</summary>
    static long? RevisionOf(string? header)
    {
        string text = (header ?? "").Trim();
        if (text.Length == 0 || text.Length > 18 || !text.All(c => c >= '0' && c <= '9'))
        {
            return null;
        }
        return long.Parse(text, System.Globalization.CultureInfo.InvariantCulture);
    }

    /// <summary><c>Retry-After</c> in milliseconds: delay-seconds or an HTTP-date; null when it is neither.</summary>
    static long? RetryAfterMs(string? header)
    {
        string text = (header ?? "").Trim();
        if (text.Length == 0)
        {
            return null;
        }
        long? seconds = RevisionOf(text);
        if (seconds is not null)
        {
            return seconds.Value > long.MaxValue / 1000 ? long.MaxValue : seconds.Value * 1000;
        }
        if (DateTimeOffset.TryParseExact(text, "r", System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal, out DateTimeOffset at))
        {
            return Math.Max(0, (long)(at - DateTimeOffset.UtcNow).TotalMilliseconds);
        }
        return null;
    }

    /// <summary>A policy row's repository name, which its revision belongs to; its policyId if it has none.</summary>
    static string DocumentKey(JNode row)
    {
        string name = Text(row, "name");
        return name.Length == 0 ? Text(row, "policyId") : name;
    }

    static PepException Refusal(string what, Answer answer)
    {
        JNode? json = answer.Json();
        string error = "";
        string description = "";
        if (json is { IsObject: true })
        {
            if (json.Get("error") is { IsText: true } err)
            {
                error = err.Text;
            }
            if (json.Get("error_description") is { IsText: true } desc)
            {
                description = desc.Text;
            }
        }
        return new PepException("refused", (what + " answered " + answer.Status + " " + error + " " + description).TrimEnd());
    }

    static List<Field> Etag(string? token)
    {
        if (string.IsNullOrEmpty(token))
        {
            return new List<Field>();
        }
        return new List<Field> { new("If-None-Match", "\"" + token + "\"") };
    }

    static string Unquote(string? etag)
    {
        if (etag is null)
        {
            return "";
        }
        string text = etag.Trim();
        if (text.StartsWith("W/", StringComparison.Ordinal))
        {
            text = text[2..].Trim();
        }
        while (text.StartsWith('"'))
        {
            text = text[1..];
        }
        while (text.EndsWith('"'))
        {
            text = text[..^1];
        }
        return text;
    }

    static string Text(JNode node, string field)
    {
        if (!node.IsObject)
        {
            return "";
        }
        JNode? value = node.Get(field);
        return value is { IsText: true } ? value.Text : "";
    }

    public static string Escape(string? text)
    {
        if (text is null)
        {
            return "";
        }
        return text.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;");
    }

    static string Key(string category, string attributeId, string dataType) =>
        category + "\n" + attributeId + "\n" + dataType;

    static List<XElement> Children(XElement parent, string name)
    {
        var found = new List<XElement>();
        foreach (XElement child in parent.Elements())
        {
            if (child.Name.LocalName == name)
            {
                found.Add(child);
            }
        }
        return found;
    }

    static List<XElement> Descendants(XElement root, string name)
    {
        var found = new List<XElement>();
        void Walk(XElement node)
        {
            foreach (XElement child in node.Elements())
            {
                if (child.Name.LocalName == name)
                {
                    found.Add(child);
                }
                Walk(child);
            }
        }
        Walk(root);
        return found;
    }
}

public sealed class Held
{
    public Policies Policies { get; }
    public Catalogue Catalogue { get; }
    public string PolicyToken { get; }
    public string CatalogueToken { get; }
    public List<Designator> SubjectDesignators { get; }
    /// <summary>
    /// The highest repository revision installed or told on a 304, or null
    /// while the service has sent none (an older service).
    /// </summary>
    public long? Revision { get; }
    /// <summary>The revision of each document held, by its repository name; a document the service sent none for is absent.</summary>
    public IReadOnlyDictionary<string, long> DocumentRevisions { get; }

    public Held(Policies policies, Catalogue catalogue, string policyToken, string catalogueToken, List<Designator> subjectDesignators)
        : this(policies, catalogue, policyToken, catalogueToken, subjectDesignators, null, new Dictionary<string, long>())
    {
    }

    /// <summary>
    /// The run of consecutive answers that went back to a lower revision and
    /// agreed with each other, or null when the last answer did not go back.
    /// Part of what is held, so it is counted and acted on in the same
    /// compare-and-install step as the set itself.
    /// </summary>
    public Regression? Regression { get; }

    public Held(Policies policies, Catalogue catalogue, string policyToken, string catalogueToken, List<Designator> subjectDesignators,
        long? revision, IReadOnlyDictionary<string, long> documentRevisions)
        : this(policies, catalogue, policyToken, catalogueToken, subjectDesignators, revision, documentRevisions, null)
    {
    }

    public Held(Policies policies, Catalogue catalogue, string policyToken, string catalogueToken, List<Designator> subjectDesignators,
        long? revision, IReadOnlyDictionary<string, long> documentRevisions, Regression? regression)
    {
        Policies = policies;
        Catalogue = catalogue;
        PolicyToken = policyToken;
        CatalogueToken = catalogueToken;
        SubjectDesignators = subjectDesignators;
        Revision = revision;
        DocumentRevisions = new Dictionary<string, long>(documentRevisions, StringComparer.Ordinal);
        Regression = regression;
    }
}

/// <summary>
/// Consecutive answers that went back: the lower top-level revision they
/// carried (null when only a document went back and the answer had none), the
/// sync token they carried, and how many agreed in a row.
/// </summary>
public sealed class Regression
{
    public long? Revision { get; }
    public string? Token { get; }
    public int Count { get; }

    Regression(long? revision, string? token, int count)
    {
        Revision = revision;
        Token = token;
        Count = count;
    }

    bool Agrees(long? revision, string? token) => Revision == revision && string.Equals(Token, token, StringComparison.Ordinal);

    /// <summary>The run of going-back answers this one extends, if it agrees with the last, or starts.</summary>
    internal static Regression Extend(Regression? run, long? revision, string? token) =>
        run is not null && run.Agrees(revision, token) ? new Regression(revision, token, run.Count + 1) : new Regression(revision, token, 1);

    internal static bool SameRun(Regression? a, Regression? b)
    {
        if (a is null || b is null)
        {
            return ReferenceEquals(a, b);
        }
        return a.Agrees(b.Revision, b.Token) && a.Count == b.Count;
    }
}

/// <summary>
/// What one pull did. <see cref="Held"/> is null when nothing held changes:
/// both answers 304 with no higher revision, a set refused as older with an
/// unchanged catalogue, or a deferral.
/// </summary>
public sealed class PullResult
{
    public bool Changed { get; }
    public Held? Held { get; }
    /// <summary>
    /// The service answered 503 <c>temporarily_unavailable</c>: a revision is
    /// still being assigned. Nothing was installed, and this is not a failure.
    /// </summary>
    public bool Deferred { get; }
    /// <summary>With <see cref="Deferred"/>: the <c>Retry-After</c> in milliseconds, or null when there was none to read.</summary>
    public long? RetryAfterMs { get; }
    /// <summary>Why the pulled policy set was not installed (older than the one held), or null.</summary>
    public string? Refused { get; }
    /// <summary>
    /// Why the answer went back to a lower revision and was not taken (a set
    /// refused, or a 304 whose <c>Policy-Revision</c> is lower), set only on
    /// the FIRST answer of an agreeing run, so it is reported once per state
    /// change rather than on every poll; or null.
    /// </summary>
    public string? RegressionStarted { get; }
    /// <summary>What was adopted after <see cref="Local.RegressionAgreements"/> agreeing answers said the service went back, or null.</summary>
    public string? Adopted { get; }

    public PullResult(bool changed, Held? held)
        : this(changed, held, false, null, null)
    {
    }

    public PullResult(bool changed, Held? held, bool deferred, long? retryAfterMs, string? refused)
        : this(changed, held, deferred, retryAfterMs, refused, null, null)
    {
    }

    public PullResult(bool changed, Held? held, bool deferred, long? retryAfterMs, string? refused,
        string? regressionStarted, string? adopted)
    {
        Changed = changed;
        Held = held;
        Deferred = deferred;
        RetryAfterMs = retryAfterMs;
        Refused = refused;
        RegressionStarted = regressionStarted;
        Adopted = adopted;
    }
}

public sealed class Made
{
    public Decision Decision { get; }
    public Outcome? Result { get; }

    public Made(Decision decision, Outcome? result)
    {
        Decision = decision;
        Result = result;
    }
}

public sealed class PipAnswers : Resolver
{
    public Dictionary<string, List<Engine.AttributeValue>> Answers { get; } = new(StringComparer.Ordinal);

    public override List<Engine.AttributeValue>? Resolve(Designator designator)
    {
        string key = designator.Category + "\n" + designator.AttributeId + "\n" + designator.DataTypeUri;
        if (!Answers.TryGetValue(key, out List<Engine.AttributeValue>? found))
        {
            return null;
        }
        return new List<Engine.AttributeValue>(found);
    }
}

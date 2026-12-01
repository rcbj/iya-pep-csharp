// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace IyaSec.IyaPep.Tests;

/// <summary>A stub PDP and P-256 keys for the PEP tests.</summary>
public static class Support
{
    public const string Realm = "r1";
    public const string Name = "pep-orders";
    public const string Identity = "cn=pep-orders,ou=users,dc=example,dc=com";
    public const string App = "orders";

    public static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "VERSION")))
            {
                return dir.FullName;
            }
            dir = dir.Parent;
        }
        throw new InvalidOperationException("VERSION was not found above " + AppContext.BaseDirectory);
    }

    public static string EcPem(byte fill)
    {
        var d = new byte[32];
        Array.Fill(d, fill);
        (byte[] x, byte[] y) = Secp256R1.Public(d);
        using var ec = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = d,
            Q = new ECPoint { X = x, Y = y },
        });
        return Pem("PRIVATE KEY", ec.ExportPkcs8PrivateKey());
    }

    public static string RsaPem(int bits)
    {
        using var rsa = RSA.Create(bits);
        return Pem("PRIVATE KEY", rsa.ExportPkcs8PrivateKey());
    }

    public static string KeyFile(string tag, string? pem = null)
    {
        string path = Path.Combine(Path.GetTempPath(), "iya-pep-test-" + tag + "-" + Environment.ProcessId + ".pem");
        File.WriteAllText(path, pem ?? EcPem(9));
        return path;
    }

    public static JNode OrdersPolicy(bool readAllowed)
    {
        const string action = "urn:oasis:names:tc:xacml:3.0:attribute-category:action";
        const string subject = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";
        const string type = "http://www.w3.org/2001/XMLSchema#string";
        string read = readAllowed
            ? "<Rule RuleId=\"read\" Effect=\"Permit\">" + ActionIs("read", action, type) + "</Rule>"
            : "";
        string document =
            "<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"orders\" Version=\"1.0\" "
            + "RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit\"><Target/>"
            + read
            + "<Rule RuleId=\"delete\" Effect=\"Permit\">" + ActionIs("delete", action, type) + SubjectHas("urn:example:dept", "eng", subject, type) + "</Rule>"
            + "<Rule RuleId=\"update\" Effect=\"Permit\">" + ActionIs("update", action, type) + SubjectHas("urn:example:acr", "urn:example:mfa", subject, type) + "</Rule></Policy>";
        return Policy("orders", document);
    }

    public static JNode CallerPolicy(string caller)
    {
        const string action = "urn:oasis:names:tc:xacml:3.0:attribute-category:action";
        const string environment = "urn:oasis:names:tc:xacml:3.0:attribute-category:environment";
        const string type = "http://www.w3.org/2001/XMLSchema#string";
        string document =
            "<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"caller\" Version=\"1.0\" "
            + "RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit\"><Target/>"
            + "<Rule RuleId=\"who\" Effect=\"Permit\">" + ActionIs("who", action, type)
            + "<Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-is-in\"><AttributeValue DataType=\""
            + type + "\">" + caller + "</AttributeValue><AttributeDesignator Category=\"" + environment
            + "\" AttributeId=\"urn:sts:xacml:authzen:caller\" DataType=\"" + type
            + "\" MustBePresent=\"false\"/></Apply></Condition></Rule></Policy>";
        return Policy("caller", document);
    }

    public static Stub LocalStub()
    {
        var stub = new Stub();
        lock (stub.Script.Gate)
        {
            stub.Script.Policies.Add(OrdersPolicy(true));
            stub.Script.CatalogueRows.Add(Row("subject", "acr", "urn:example:acr"));
        }
        return stub;
    }

    public static PepConfig LocalConfig(Stub stub, string tag)
    {
        var configuration = new PepConfig(Name, Mode.Local, KeyFile(tag), stub.Base, App)
        {
            HeartbeatIntervalMs = 1000,
        };
        return configuration;
    }

    public static PepConfig CentralConfig(Stub stub, string tag)
    {
        var configuration = new PepConfig(Name, Mode.Central, KeyFile(tag), stub.Base, App)
        {
            HeartbeatIntervalMs = 1000,
        };
        return configuration;
    }

    public static Subject Alice(string? acr)
    {
        var subject = Subject.User("alice");
        if (acr is not null)
        {
            subject.Properties.Set("acr", JNode.FromString(acr));
        }
        return subject;
    }

    public static Subject AliceMfa()
    {
        var subject = Subject.User("alice");
        subject.Properties.Set("acr", JNode.FromString("urn:example:mfa"));
        return subject;
    }

    public static Access On(string action) => Access.Of(action, "order", "42");

    static JNode Policy(string policyId, string document)
    {
        JNode row = JNode.Object();
        row.Set("name", JNode.FromString(policyId));
        row.Set("policyId", JNode.FromString(policyId));
        row.Set("kind", JNode.FromString("Policy"));
        row.Set("version", JNode.FromString("1.0"));
        row.Set("combiningAlgId", JNode.FromString("urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"));
        row.Set("isRoot", JNode.FromBool(true));
        row.Set("description", JNode.FromString(""));
        row.Set("document", JNode.FromString(document));
        return row;
    }

    static JNode Row(string objectName, string property, string attributeId)
    {
        JNode row = JNode.Object();
        row.Set("object", JNode.FromString(objectName));
        row.Set("property", JNode.FromString(property));
        row.Set("attributeId", JNode.FromString(attributeId));
        return row;
    }

    static string ActionIs(string name, string action, string type) =>
        "<Target><AnyOf><AllOf><Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\"><AttributeValue DataType=\""
        + type + "\">" + name + "</AttributeValue><AttributeDesignator Category=\"" + action
        + "\" AttributeId=\"urn:oasis:names:tc:xacml:1.0:action:action-id\" DataType=\"" + type
        + "\" MustBePresent=\"false\"/></Match></AllOf></AnyOf></Target>";

    static string SubjectHas(string attribute, string value, string subject, string type) =>
        "<Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-is-in\"><AttributeValue DataType=\""
        + type + "\">" + value + "</AttributeValue><AttributeDesignator Category=\"" + subject
        + "\" AttributeId=\"" + attribute + "\" DataType=\"" + type + "\" MustBePresent=\"false\"/></Apply></Condition>";

    static string Pem(string label, byte[] der)
    {
        var builder = new StringBuilder();
        builder.Append("-----BEGIN ").Append(label).Append("-----\n");
        string b64 = Convert.ToBase64String(der);
        for (int i = 0; i < b64.Length; i += 64)
        {
            builder.Append(b64, i, Math.Min(64, b64.Length - i)).Append('\n');
        }
        builder.Append("-----END ").Append(label).Append("-----\n");
        return builder.ToString();
    }
}

public sealed class Seen
{
    public string Method { get; }
    public string Path { get; }
    public string Query { get; }
    public List<(string Name, string Value)> Headers { get; }
    public string Body { get; }

    public Seen(string method, string path, string query, List<(string, string)> headers, string body)
    {
        Method = method;
        Path = path;
        Query = query;
        Headers = headers;
        Body = body;
    }

    public string? Header(string name)
    {
        foreach ((string key, string value) in Headers)
        {
            if (key.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                return value;
            }
        }
        return null;
    }

    public JNode? Json() => JNode.Parse(Body);

    public string? Form(string key)
    {
        if (string.IsNullOrEmpty(Body))
        {
            return null;
        }
        foreach (string pair in Body.Split('&'))
        {
            int eq = pair.IndexOf('=');
            string rawKey = eq < 0 ? pair : pair[..eq];
            string rawValue = eq < 0 ? "" : pair[(eq + 1)..];
            if (UnquotePlus(rawKey) == key)
            {
                return UnquotePlus(rawValue);
            }
        }
        return null;
    }

    public JNode? Proof() => Part(Header("DPoP") ?? "", 1);

    public JNode? ProofHeader() => Part(Header("DPoP") ?? "", 0);

    public static JNode? Claims(string? jws) => Part(jws ?? "", 1);

    static JNode? Part(string jws, int index)
    {
        string[] pieces = jws.Split('.');
        if (index >= pieces.Length || pieces[index].Length == 0)
        {
            return null;
        }
        try
        {
            string json = Encoding.UTF8.GetString(SigningKey.B64UrlDecode(pieces[index]));
            return JNode.Parse(json);
        }
        catch (Exception)
        {
            return null;
        }
    }

    static string UnquotePlus(string text)
    {
        return Uri.UnescapeDataString(text.Replace('+', ' '));
    }
}

public sealed class Scripted
{
    public int Status { get; }
    public JNode? Body { get; }
    public List<(string Name, string Value)> Headers { get; }

    public Scripted(int status, JNode? body, List<(string, string)>? headers = null)
    {
        Status = status;
        Body = body;
        Headers = headers ?? new List<(string, string)>();
    }
}

/// <summary>
/// One scripted policy answer. A 200 carries the token, the revision (when not
/// null) and the policies; a 304 the Policy-Revision header (when not null);
/// anything else an OAuth error body. The headers are added as they are.
/// </summary>
public sealed class PolicyReply
{
    public int Status { get; }
    public string Token { get; }
    public long? Revision { get; }
    public List<JNode> Policies { get; }
    public List<(string Name, string Value)> Headers { get; }

    public PolicyReply(int status, string token, long? revision, List<JNode>? policies = null, List<(string, string)>? headers = null)
    {
        Status = status;
        Token = token;
        Revision = revision;
        Policies = policies ?? new List<JNode>();
        Headers = headers ?? new List<(string, string)>();
    }
}

public sealed class Script
{
    public readonly object Gate = new();
    public bool TokenNonceFirst;
    public bool TokenRefused;
    public Queue<Scripted> Evaluations { get; } = new();
    public int EvaluationStatus = 200;
    public JNode EvaluationBody = BoolDecision(true);
    public int HeartbeatStatus = 200;
    public bool HeartbeatCurrent = true;
    public List<JNode> Policies { get; } = new();
    public string PolicyToken = "p1";
    // The repository revision the policy pull carries, in the body and the
    // Policy-Revision header (200 and 304). Null is a service from before
    // revisions, which sends neither.
    public long? PolicyRevision;
    // Answers for GET /xacml/pep/policies, taken in order before the fields
    // above are used.
    public Queue<PolicyReply> PolicyReplies { get; } = new();
    public List<JNode> CatalogueRows { get; } = new();
    public string CatalogueToken = "c1";
    public bool ObligationsProfile;
    public string PipAnswer = "";
    public int RegisterStatus = 201;
    public int EvaluationDelayMs;
    // Per-request delays, taken in arrival order when the request is
    // recorded, so a test can make one answer slow and the next one fast.
    public Queue<int> EvaluationDelays { get; } = new();
    public Queue<int> PolicyDelays { get; } = new();
    // When set, the evaluation's answer is decided from its body (the
    // concurrency tests answer each subject differently).
    public Func<JNode, bool>? Decides;
    // When set, the evaluation is answered 302 with this Location.
    public string? EvaluationRedirect;

    /// <summary>How long to hold this answer. The caller holds <see cref="Gate"/>.</summary>
    public int DelayFor(string path)
    {
        if (path.EndsWith("/access/v1/evaluation", StringComparison.Ordinal))
        {
            return EvaluationDelays.Count > 0 ? EvaluationDelays.Dequeue() : EvaluationDelayMs;
        }
        if (path.EndsWith("/xacml/pep/policies", StringComparison.Ordinal))
        {
            return PolicyDelays.Count > 0 ? PolicyDelays.Dequeue() : 0;
        }
        return 0;
    }

    public (int Status, string Body, List<(string, string)> Headers) Answer(Seen request, int[] tokens, bool[] nonceAsked)
    {
        string prefix = "/realm/" + Support.Realm;
        string path = request.Path.StartsWith(prefix, StringComparison.Ordinal) ? request.Path[prefix.Length..] : request.Path;
        string? authorization = request.Header("Authorization");
        bool authorized = authorization is not null && authorization.StartsWith("DPoP ", StringComparison.Ordinal) && request.Header("DPoP") is not null;
        if (request.Method == "POST" && path == "/oauth2/token")
        {
            if (TokenRefused)
            {
                return Json(400, Error("invalid_grant", "no key is registered for the PEP"));
            }
            if (TokenNonceFirst && !nonceAsked[0])
            {
                nonceAsked[0] = true;
                (int status, string body, List<(string, string)> headers) = Json(400, Error("use_dpop_nonce", null));
                headers.Add(("DPoP-Nonce", "n-token"));
                return (status, body, headers);
            }
            tokens[0]++;
            string scope = request.Form("scope") ?? "";
            JNode token = JNode.Object();
            token.Set("access_token", JNode.FromString("tok-" + scope + "-" + tokens[0]));
            token.Set("token_type", JNode.FromString("DPoP"));
            token.Set("expires_in", JNode.FromInt(300));
            return Json(200, token);
        }
        if (!authorized)
        {
            (int status, string body, List<(string, string)> headers) = Json(401, Error("invalid_token", null));
            headers.Add(("WWW-Authenticate", "DPoP error=\"invalid_token\""));
            return (status, body, headers);
        }
        if (request.Method == "POST" && path == "/xacml/pep/register")
        {
            JNode body = JNode.Object();
            body.Set("registered", JNode.FromBool(true));
            body.Set("name", JNode.FromString(Support.Name));
            body.Set("created", JNode.FromBool(true));
            body.Set("identity", JNode.FromString(Support.Identity));
            return Json(RegisterStatus, body);
        }
        if (request.Method == "POST" && path == "/xacml/pep/heartbeat")
        {
            JNode body = JNode.Object();
            body.Set("acknowledged", JNode.FromBool(true));
            body.Set("name", JNode.FromString(Support.Name));
            body.Set("syncToken", JNode.FromString(PolicyToken));
            body.Set("current", JNode.FromBool(HeartbeatCurrent));
            body.Set("action", JNode.FromString(""));
            return Json(HeartbeatStatus, body);
        }
        if (request.Method == "GET" && path == "/xacml/pep/policies")
        {
            if (PolicyReplies.Count > 0)
            {
                return PolicyAnswer(PolicyReplies.Dequeue());
            }
            string etag = "\"" + PolicyToken + "\"";
            if (etag == request.Header("If-None-Match"))
            {
                return PolicyAnswer(new PolicyReply(304, PolicyToken, PolicyRevision));
            }
            return PolicyAnswer(new PolicyReply(200, PolicyToken, PolicyRevision, Policies));
        }
        if (request.Method == "GET" && path == "/xacml/pep/authzen-catalogue")
        {
            string etag = "\"" + CatalogueToken + "\"";
            if (etag == request.Header("If-None-Match"))
            {
                return (304, "", new List<(string, string)> { ("ETag", etag) });
            }
            JNode settings = JNode.Object();
            settings.Set("enabled", JNode.FromBool(true));
            JNode types = JNode.Array();
            types.Items.Add(JNode.FromString("user"));
            settings.Set("resolveSubjectTypes", types);
            settings.Set("batchEnabled", JNode.FromBool(true));
            settings.Set("maxEvaluations", JNode.FromInt(100));
            settings.Set("maxBodyBytes", JNode.FromInt(65536));
            settings.Set("returnReasons", JNode.FromBool(false));
            settings.Set("obligationsProfile", JNode.FromBool(ObligationsProfile));
            settings.Set("tokenExchange", JNode.FromBool(false));
            settings.Set("tokenExchangeDetailTypes", JNode.Array());
            settings.Set("tokenExchangeTokenTypes", JNode.Array());
            JNode body = JNode.Object();
            body.Set("syncToken", JNode.FromString(CatalogueToken));
            body.Set("realm", JNode.FromString(Support.Realm));
            body.Set("apiObject", JNode.Null());
            JNode rows = JNode.Array();
            foreach (JNode row in CatalogueRows)
            {
                rows.Items.Add(row.Copy());
            }
            body.Set("rows", rows);
            body.Set("leftOut", JNode.FromInt(0));
            body.Set("settings", settings);
            body.Set("note", JNode.FromString(""));
            (int status, string text, List<(string, string)> headers) = Json(200, body);
            headers.Add(("ETag", etag));
            return (status, text, headers);
        }
        if (request.Method == "POST" && path == "/xacml/pip")
        {
            return (200, PipAnswer, new List<(string, string)> { ("Content-Type", "application/xml") });
        }
        if (request.Method == "POST" && path == "/access/v1/evaluation" && EvaluationRedirect is not null)
        {
            return (302, "", new List<(string, string)> { ("Location", EvaluationRedirect) });
        }
        if (request.Method == "POST" && path == "/access/v1/evaluation")
        {
            Scripted? scripted = Evaluations.Count > 0 ? Evaluations.Dequeue() : null;
            int status = scripted is null ? EvaluationStatus : scripted.Status;
            JNode? value = scripted is null ? EvaluationBody : scripted.Body;
            if (scripted is null && Decides is not null)
            {
                value = BoolDecision(Decides(request.Json() ?? JNode.Object()));
            }
            (int code, string text, List<(string, string)> headers) = Json(status, value);
            if (scripted is not null)
            {
                headers.AddRange(scripted.Headers);
            }
            return (code, text, headers);
        }
        if (request.Method == "POST" && path == "/admin-api/pep-audit")
        {
            JNode? parsed = request.Json();
            long last = 0;
            if (parsed is { IsObject: true } && parsed.Get("events") is { IsArray: true } events && events.Items.Count > 0)
            {
                JNode tail = events.Items[^1];
                if (tail.IsObject && tail.Get("seq") is { IsIntegral: true } seq)
                {
                    last = (long)seq.Int;
                }
            }
            JNode body = JNode.Object();
            body.Set("acknowledged", JNode.FromInt(last));
            body.Set("recorded", JNode.FromInt(1));
            body.Set("duplicates", JNode.FromInt(0));
            body.Set("ignored", JNode.FromInt(0));
            body.Set("recording", JNode.FromBool(true));
            return Json(200, body);
        }
        return Json(404, Error("not_found", null));
    }

    static (int, string, List<(string, string)>) PolicyAnswer(PolicyReply scripted)
    {
        string etag = "\"" + scripted.Token + "\"";
        (int, string, List<(string, string)>) reply;
        if (scripted.Status == 304)
        {
            reply = (304, "", new List<(string, string)> { ("ETag", etag) });
        }
        else if (scripted.Status == 200)
        {
            JNode body = JNode.Object();
            body.Set("syncToken", JNode.FromString(scripted.Token));
            if (scripted.Revision is long revision)
            {
                body.Set("revision", JNode.FromInt(revision));
            }
            body.Set("root", JNode.FromString("root"));
            JNode policies = JNode.Array();
            foreach (JNode policy in scripted.Policies)
            {
                policies.Items.Add(policy.Copy());
            }
            body.Set("policies", policies);
            body.Set("withheld", JNode.Array());
            body.Set("note", JNode.FromString(""));
            reply = Json(200, body);
            reply.Item3.Add(("ETag", etag));
        }
        else
        {
            reply = Json(scripted.Status, Error(scripted.Status == 503 ? "temporarily_unavailable" : "server_error", "scripted"));
        }
        if (scripted.Revision is long told && (scripted.Status == 200 || scripted.Status == 304))
        {
            reply.Item3.Add(("Policy-Revision", told.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        }
        reply.Item3.AddRange(scripted.Headers);
        return reply;
    }

    public static JNode BoolDecision(bool decision)
    {
        JNode body = JNode.Object();
        body.Set("decision", JNode.FromBool(decision));
        return body;
    }

    public static JNode Error(string error, string? description)
    {
        JNode body = JNode.Object();
        body.Set("error", JNode.FromString(error));
        if (description is not null)
        {
            body.Set("error_description", JNode.FromString(description));
        }
        return body;
    }

    static (int, string, List<(string, string)>) Json(int status, JNode? value)
    {
        string text = value is null ? "null" : value.Dump();
        return (status, text, new List<(string, string)> { ("Content-Type", "application/json") });
    }
}

public sealed class Stub : IDisposable
{
    readonly TcpListener _listener;
    readonly Thread _thread;
    readonly List<Seen> _seen = new();
    readonly object _seenLock = new();
    int _tokens;
    bool _nonceAsked;
    volatile bool _open = true;

    public Script Script { get; } = new();
    public string Base { get; }

    public Stub()
    {
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        int port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        Base = "http://127.0.0.1:" + port + "/realm/" + Support.Realm;
        _thread = new Thread(Accept) { IsBackground = true, Name = "iya-pep-stub" };
        _thread.Start();
    }

    public List<Seen> Seen(string pathEnds)
    {
        lock (_seenLock)
        {
            return _seen.Where(one => one.Path.EndsWith(pathEnds, StringComparison.Ordinal)).ToList();
        }
    }

    public int Count(string pathEnds) => Seen(pathEnds).Count;

    public bool WaitUntil(double seconds, Func<Stub, bool> condition)
    {
        var until = DateTime.UtcNow.AddSeconds(seconds);
        while (DateTime.UtcNow < until)
        {
            if (condition(this))
            {
                return true;
            }
            Thread.Sleep(50);
        }
        return condition(this);
    }

    public void Dispose()
    {
        _open = false;
        try
        {
            _listener.Stop();
        }
        catch (Exception)
        {
            // The listener is already closed.
        }
        _thread.Join(2000);
    }

    void Accept()
    {
        while (_open)
        {
            TcpClient client;
            try
            {
                client = _listener.AcceptTcpClient();
            }
            catch (Exception)
            {
                break;
            }
            ThreadPool.QueueUserWorkItem(_ => Serve(client));
        }
    }

    void Serve(TcpClient client)
    {
        using (client)
        {
            try
            {
                client.NoDelay = true;
                using NetworkStream stream = client.GetStream();
                stream.ReadTimeout = 30000;
                while (_open)
                {
                    byte[] headerBytes;
                    try
                    {
                        headerBytes = ReadHeaders(stream);
                    }
                    catch (Exception)
                    {
                        break;
                    }
                    string head = Encoding.ASCII.GetString(headerBytes);
                    string[] lines = head.Split("\r\n");
                    if (lines.Length == 0 || string.IsNullOrEmpty(lines[0]))
                    {
                        break;
                    }
                    string[] request = lines[0].Split(' ');
                    if (request.Length < 2)
                    {
                        break;
                    }
                    string target = request[1];
                    string path = target;
                    string query = "";
                    int q = target.IndexOf('?');
                    if (q >= 0)
                    {
                        path = target[..q];
                        query = target[(q + 1)..];
                    }
                    var headers = new List<(string, string)>();
                    int length = 0;
                    for (int i = 1; i < lines.Length; i++)
                    {
                        if (lines[i].Length == 0)
                        {
                            continue;
                        }
                        int colon = lines[i].IndexOf(':');
                        if (colon < 0)
                        {
                            continue;
                        }
                        string name = lines[i][..colon].Trim();
                        string value = lines[i][(colon + 1)..].Trim();
                        headers.Add((name, value));
                        if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) && int.TryParse(value, out int parsed))
                        {
                            length = parsed;
                        }
                    }
                    byte[] raw = length == 0 ? Array.Empty<byte>() : ReadExact(stream, length);
                    var seen = new Seen(request[0], path, query, headers, Encoding.UTF8.GetString(raw));
                    (int status, string responseBody, List<(string, string)> extra, int delay) = Record(seen);
                    if (delay > 0)
                    {
                        Thread.Sleep(delay);
                    }
                    byte[] data = Encoding.UTF8.GetBytes(responseBody);
                    var writer = new StringBuilder();
                    writer.Append("HTTP/1.1 ").Append(status).Append(' ').Append(Reason(status)).Append("\r\n");
                    foreach ((string name, string value) in extra)
                    {
                        writer.Append(name).Append(": ").Append(value).Append("\r\n");
                    }
                    writer.Append("Content-Length: ").Append(data.Length).Append("\r\n");
                    writer.Append("Connection: keep-alive\r\n\r\n");
                    byte[] prefix = Encoding.ASCII.GetBytes(writer.ToString());
                    stream.Write(prefix);
                    stream.Write(data);
                    stream.Flush();
                }
            }
            catch (Exception)
            {
                // A dropped connection ends this client.
            }
        }
    }

    (int, string, List<(string, string)>, int) Record(Seen seen)
    {
        lock (_seenLock)
        {
            _seen.Add(seen);
        }
        lock (Script.Gate)
        {
            int[] tokens = { _tokens };
            bool[] asked = { _nonceAsked };
            (int status, string body, List<(string, string)> headers) = Script.Answer(seen, tokens, asked);
            _tokens = tokens[0];
            _nonceAsked = asked[0];
            return (status, body, headers, Script.DelayFor(seen.Path));
        }
    }

    static byte[] ReadHeaders(NetworkStream stream)
    {
        var data = new List<byte>();
        var buf = new byte[1];
        while (true)
        {
            int n = stream.Read(buf, 0, 1);
            if (n == 0)
            {
                throw new EndOfStreamException();
            }
            data.Add(buf[0]);
            int c = data.Count;
            if (c >= 4 && data[c - 4] == '\r' && data[c - 3] == '\n' && data[c - 2] == '\r' && data[c - 1] == '\n')
            {
                return data.ToArray();
            }
            if (c > 65536)
            {
                throw new InvalidOperationException("headers too long");
            }
        }
    }

    static byte[] ReadExact(NetworkStream stream, int length)
    {
        var data = new byte[length];
        int read = 0;
        while (read < length)
        {
            int n = stream.Read(data, read, length - read);
            if (n == 0)
            {
                throw new EndOfStreamException();
            }
            read += n;
        }
        return data;
    }

    static string Reason(int status) => status switch
    {
        200 => "OK",
        201 => "Created",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    };
}

static class Secp256R1
{
    static readonly BigInteger P = BigInteger.Parse("0FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", System.Globalization.NumberStyles.HexNumber);
    static readonly BigInteger A = P - 3;
    static readonly BigInteger Gx = BigInteger.Parse("06B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296", System.Globalization.NumberStyles.HexNumber);
    static readonly BigInteger Gy = BigInteger.Parse("04FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5", System.Globalization.NumberStyles.HexNumber);

    public static (byte[] X, byte[] Y) Public(byte[] d)
    {
        var k = new BigInteger(d, isUnsigned: true, isBigEndian: true);
        (BigInteger x, BigInteger y) = Mul(k);
        return (Fixed(x), Fixed(y));
    }

    static (BigInteger X, BigInteger Y) Mul(BigInteger k)
    {
        BigInteger rx = 0;
        BigInteger ry = 0;
        bool inf = true;
        BigInteger x = Gx;
        BigInteger y = Gy;
        while (k > 0)
        {
            if (!k.IsEven)
            {
                if (inf)
                {
                    rx = x;
                    ry = y;
                    inf = false;
                }
                else
                {
                    (rx, ry) = Add(rx, ry, x, y);
                }
            }
            (x, y) = Double(x, y);
            k >>= 1;
        }
        return (rx, ry);
    }

    static (BigInteger, BigInteger) Add(BigInteger x1, BigInteger y1, BigInteger x2, BigInteger y2)
    {
        if (x1 == x2 && y1 == y2)
        {
            return Double(x1, y1);
        }
        BigInteger lambda = Mod((y2 - y1) * Inv(x2 - x1));
        BigInteger x3 = Mod(lambda * lambda - x1 - x2);
        BigInteger y3 = Mod(lambda * (x1 - x3) - y1);
        return (x3, y3);
    }

    static (BigInteger, BigInteger) Double(BigInteger x, BigInteger y)
    {
        BigInteger lambda = Mod((3 * x * x + A) * Inv(2 * y));
        BigInteger x3 = Mod(lambda * lambda - 2 * x);
        BigInteger y3 = Mod(lambda * (x - x3) - y);
        return (x3, y3);
    }

    static BigInteger Mod(BigInteger v)
    {
        v %= P;
        return v < 0 ? v + P : v;
    }

    static BigInteger Inv(BigInteger v) => BigInteger.ModPow(Mod(v), P - 2, P);

    static byte[] Fixed(BigInteger v)
    {
        byte[] raw = v.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (raw.Length == 32)
        {
            return raw;
        }
        var padded = new byte[32];
        Buffer.BlockCopy(raw, 0, padded, 32 - raw.Length, raw.Length);
        return padded;
    }
}

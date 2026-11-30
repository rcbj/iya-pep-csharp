// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;

namespace IyaSec.IyaPep;

public enum Audience
{
    Pep,
    Audit,
    Access,
}

public static class Audiences
{
    public static int Index(this Audience audience) => (int)audience;

    public static string Path(this Audience audience) => audience switch
    {
        Audience.Pep => "/xacml/pep",
        Audience.Audit => "/admin-api",
        _ => "/access/v1",
    };

    public static string Scope(this Audience audience) => audience switch
    {
        Audience.Pep => "xacml:pep",
        Audience.Audit => "xacml:pep-audit",
        _ => "authzen:evaluate",
    };
}

/// <summary>One credential: an RFC 7523 self-assertion for a DPoP-bound token, on every call.</summary>
public sealed class Credential
{
    public const string TokenPath = "/oauth2/token";
    const string JwtBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    const int AssertionLifetimeS = 120;
    const int RenewBeforeS = 30;
    const int RefusedHoldS = 5;

    readonly string _name;
    readonly string _clientId;
    readonly string _base;
    readonly string _keyPath;
    readonly Http _client;
    readonly object _keyLock = new();
    Loaded _key;
    readonly object _tokenLock = new();
    readonly Held?[] _tokens = new Held?[3];
    readonly Refused?[] _refused = new Refused?[3];
    // One token request per audience at a time. A semaphore rather than a
    // lock, so that the asynchronous path can wait for it without holding a
    // thread, and the two paths share one gate.
    readonly SemaphoreSlim[] _gates = { new(1, 1), new(1, 1), new(1, 1) };
    readonly object _nonceLock = new();
    readonly Dictionary<string, string> _nonces = new(StringComparer.Ordinal);

    Credential(string name, string clientId, string baseUrl, string keyPath, Http client, Loaded key)
    {
        _name = name;
        _clientId = clientId;
        _base = baseUrl;
        _keyPath = keyPath;
        _client = client;
        _key = key;
    }

    public static Credential Create(PepConfig config, Http client)
    {
        string path = config.AssertionKey;
        return new Credential(config.Name, config.ClientId, config.Base(), path, client, ReadKey(path));
    }

    public string Thumbprint()
    {
        lock (_keyLock)
        {
            return _key.Key.Thumbprint;
        }
    }

    public bool ReloadKey()
    {
        long? modified = Mtime(_keyPath);
        lock (_keyLock)
        {
            if (modified == _key.Modified)
            {
                return false;
            }
        }
        Loaded loaded = ReadKey(_keyPath);
        bool changed;
        lock (_keyLock)
        {
            changed = _key.Key.Thumbprint != loaded.Key.Thumbprint;
            _key = loaded;
        }
        if (changed)
        {
            lock (_tokenLock)
            {
                _tokens[0] = _tokens[1] = _tokens[2] = null;
            }
        }
        return changed;
    }

    public void DropToken(Audience audience, string token)
    {
        lock (_tokenLock)
        {
            Held? held = _tokens[audience.Index()];
            if (held is not null && held.Value == token)
            {
                _tokens[audience.Index()] = null;
            }
        }
    }

    public bool Holds(Audience audience) => Fresh(audience) is not null;

    public string Token(Audience audience)
    {
        string? held = Fresh(audience);
        if (held is not null)
        {
            return held;
        }
        SemaphoreSlim gate = _gates[audience.Index()];
        gate.Wait();
        try
        {
            held = Fresh(audience);
            if (held is not null)
            {
                return held;
            }
            HeldBack(audience);
            Held fetched;
            try
            {
                fetched = Fetch(audience);
            }
            catch (PepException error)
            {
                NoteRefusal(audience, error);
                throw;
            }
            return Keep(audience, fetched);
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary><see cref="Token"/>, with the token request awaited rather than blocking.</summary>
    public async Task<string> TokenAsync(Audience audience, CancellationToken cancel = default)
    {
        string? held = Fresh(audience);
        if (held is not null)
        {
            return held;
        }
        SemaphoreSlim gate = _gates[audience.Index()];
        await gate.WaitAsync(cancel).ConfigureAwait(false);
        try
        {
            held = Fresh(audience);
            if (held is not null)
            {
                return held;
            }
            HeldBack(audience);
            Held fetched;
            try
            {
                fetched = await FetchAsync(audience, cancel).ConfigureAwait(false);
            }
            catch (PepException error)
            {
                NoteRefusal(audience, error);
                throw;
            }
            return Keep(audience, fetched);
        }
        finally
        {
            gate.Release();
        }
    }

    void HeldBack(Audience audience)
    {
        lock (_tokenLock)
        {
            Refused? refused = _refused[audience.Index()];
            if (refused is not null && SecondsNow() < refused.Until)
            {
                throw new PepException("refused", refused.Why);
            }
        }
    }

    void NoteRefusal(Audience audience, PepException error)
    {
        if (error.Code == "refused")
        {
            lock (_tokenLock)
            {
                _refused[audience.Index()] = new Refused(SecondsNow() + RefusedHoldS, error.Detail);
            }
        }
    }

    string Keep(Audience audience, Held fetched)
    {
        lock (_tokenLock)
        {
            _tokens[audience.Index()] = fetched;
            _refused[audience.Index()] = null;
        }
        return fetched.Value;
    }

    public Answer Call(Audience audience, string method, string url, string accept, List<Field>? extra, Body? body)
    {
        string role = audience.Scope();
        var retries = new Retries();
        while (true)
        {
            string token = Token(audience);
            Answer answer = _client.Send(method, url, CallHeaders(method, url, role, token, accept, extra), body);
            if (!Again(audience, url, role, token, answer, retries))
            {
                return answer;
            }
        }
    }

    /// <summary>
    /// <see cref="Call"/> without blocking a thread: the token request and the
    /// call itself are awaited, with the same nonce and token retries.
    /// </summary>
    public async Task<Answer> CallAsync(Audience audience, string method, string url, string accept, List<Field>? extra,
        Body? body, CancellationToken cancel = default)
    {
        string role = audience.Scope();
        var retries = new Retries();
        while (true)
        {
            string token = await TokenAsync(audience, cancel).ConfigureAwait(false);
            Answer answer = await _client
                .SendAsync(method, url, CallHeaders(method, url, role, token, accept, extra), body, cancel)
                .ConfigureAwait(false);
            if (!Again(audience, url, role, token, answer, retries))
            {
                return answer;
            }
        }
    }

    List<Field> CallHeaders(string method, string url, string role, string token, string accept, List<Field>? extra)
    {
        string? nonce = Nonce(url, role);
        var headers = new List<Field>
        {
            new("Authorization", "DPoP " + token),
            new("DPoP", Proof(method, url, token, nonce)),
            new("Accept", accept),
        };
        if (extra is not null)
        {
            headers.AddRange(extra);
        }
        return headers;
    }

    /// <summary>Whether a call's answer asks for one more try: a fresh nonce once, a fresh token once.</summary>
    bool Again(Audience audience, string url, string role, string token, Answer answer, Retries retries)
    {
        RememberNonce(url, role, answer);
        if (answer.Status != 401)
        {
            return false;
        }
        string challenge = (answer.WwwAuthenticate ?? "").ToLowerInvariant();
        if (challenge.Contains("use_dpop_nonce", StringComparison.Ordinal) && !retries.Nonce && !string.IsNullOrEmpty(answer.DpopNonce))
        {
            retries.Nonce = true;
            return true;
        }
        if (challenge.Contains("invalid_token", StringComparison.Ordinal) && !retries.Token)
        {
            retries.Token = true;
            DropToken(audience, token);
            return true;
        }
        return false;
    }

    Held Fetch(Audience audience)
    {
        string tokenUrl = _base + TokenPath;
        bool retried = false;
        while (true)
        {
            (List<Field> headers, Body form) = Grant(audience, tokenUrl);
            Answer answer = _client.Send("POST", tokenUrl, headers, form);
            Held? held = Granted(audience, tokenUrl, answer, ref retried);
            if (held is not null)
            {
                return held;
            }
        }
    }

    async Task<Held> FetchAsync(Audience audience, CancellationToken cancel)
    {
        string tokenUrl = _base + TokenPath;
        bool retried = false;
        while (true)
        {
            (List<Field> headers, Body form) = Grant(audience, tokenUrl);
            Answer answer = await _client.SendAsync("POST", tokenUrl, headers, form, cancel).ConfigureAwait(false);
            Held? held = Granted(audience, tokenUrl, answer, ref retried);
            if (held is not null)
            {
                return held;
            }
        }
    }

    (List<Field> Headers, Body Form) Grant(Audience audience, string tokenUrl)
    {
        string? nonce = Nonce(tokenUrl, "token");
        string dpop = Proof("POST", tokenUrl, null, nonce);
        var form = new List<Field>
        {
            new("grant_type", JwtBearer),
            new("assertion", Assertion(tokenUrl)),
            new("client_id", _clientId),
            new("scope", audience.Scope()),
            new("resource", _base + audience.Path()),
        };
        var headers = new List<Field>
        {
            new("DPoP", dpop),
            new("Accept", "application/json"),
        };
        return (headers, Body.FormBody(form));
    }

    /// <summary>The token endpoint's answer: the token, null for one retry with its nonce, or a refusal.</summary>
    Held? Granted(Audience audience, string tokenUrl, Answer answer, ref bool retried)
    {
        RememberNonce(tokenUrl, "token", answer);
        JNode? json = answer.Json();
        string error = Text(json, "error");
        if (answer.Status == 400 && error == "use_dpop_nonce" && !retried && !string.IsNullOrEmpty(answer.DpopNonce))
        {
            retried = true;
            return null;
        }
        if (answer.Status != 200)
        {
            string description = Text(json, "error_description");
            string message = ("the token endpoint refused " + audience.Scope() + " for " + _name + ": "
                + answer.Status + " " + error + " " + description).TrimEnd();
            throw new PepException("refused", message);
        }
        string value = Text(json, "access_token");
        if (string.IsNullOrEmpty(value))
        {
            throw new PepException("transport", "the token endpoint answered 200 without an access_token");
        }
        string kind = Text(json, "token_type");
        if (!kind.Equals("dpop", StringComparison.OrdinalIgnoreCase))
        {
            throw new PepException("refused", "the token endpoint issued a token that is not DPoP-bound");
        }
        long expiresIn = 60;
        if (json is { IsObject: true })
        {
            JNode? expires = json.Get("expires_in");
            if (expires is { IsIntegral: true } && expires.Int >= 0)
            {
                expiresIn = (long)expires.Int;
            }
        }
        long life = Math.Max(0, expiresIn - RenewBeforeS);
        return new Held(value, SecondsNow() + life);
    }

    sealed class Retries
    {
        public bool Nonce;
        public bool Token;
    }

    string? Fresh(Audience audience)
    {
        lock (_tokenLock)
        {
            Held? held = _tokens[audience.Index()];
            if (held is not null && SecondsNow() < held.RenewAt)
            {
                return held.Value;
            }
            return null;
        }
    }

    string Proof(string method, string url, string? token, string? nonce)
    {
        SigningKey signing = SigningKeyOf();
        JNode claims = JNode.Object();
        claims.Set("jti", JNode.FromString(SigningKey.RandomId()));
        claims.Set("htm", JNode.FromString(method));
        claims.Set("htu", JNode.FromString(Http.Htu(url)));
        claims.Set("iat", JNode.FromInt(SecondsNow()));
        if (token is not null)
        {
            claims.Set("ath", JNode.FromString(SigningKey.B64Url(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(token)))));
        }
        if (nonce is not null)
        {
            claims.Set("nonce", JNode.FromString(nonce));
        }
        JNode header = JNode.Object();
        header.Set("typ", JNode.FromString("dpop+jwt"));
        header.Set("jwk", signing.Jwk());
        return signing.Jws(header, claims);
    }

    string Assertion(string audience)
    {
        long now = SecondsNow();
        JNode claims = JNode.Object();
        claims.Set("iss", JNode.FromString(_name));
        claims.Set("sub", JNode.FromString(_name));
        claims.Set("aud", JNode.FromString(audience));
        claims.Set("iat", JNode.FromInt(now));
        claims.Set("exp", JNode.FromInt(now + AssertionLifetimeS));
        claims.Set("jti", JNode.FromString(SigningKey.RandomId()));
        JNode header = JNode.Object();
        header.Set("typ", JNode.FromString("JWT"));
        return SigningKeyOf().Jws(header, claims);
    }

    SigningKey SigningKeyOf()
    {
        lock (_keyLock)
        {
            return _key.Key;
        }
    }

    string? Nonce(string url, string role)
    {
        lock (_nonceLock)
        {
            return _nonces.TryGetValue(Origin(url) + " " + role, out string? nonce) ? nonce : null;
        }
    }

    void RememberNonce(string url, string role, Answer answer)
    {
        string nonce = (answer.DpopNonce ?? "").Trim();
        if (nonce.Length > 0)
        {
            lock (_nonceLock)
            {
                _nonces[Origin(url) + " " + role] = nonce;
            }
        }
    }

    static string Text(JNode? node, string field)
    {
        if (node is not { IsObject: true })
        {
            return "";
        }
        JNode? value = node.Get(field);
        return value is { IsText: true } ? value.Text : "";
    }

    static long SecondsNow() => DateTimeOffset.UtcNow.ToUnixTimeSeconds();

    public static string Origin(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? parsed) || string.IsNullOrEmpty(parsed.Host))
        {
            return "";
        }
        if (!parsed.Authority.Contains(':') || parsed.IsDefaultPort && !url.Contains(":" + parsed.Port, StringComparison.Ordinal))
        {
            bool explicitPort = url.Contains("://" + parsed.Host + ":" + parsed.Port, StringComparison.OrdinalIgnoreCase)
                || url.Contains("://" + parsed.IdnHost + ":" + parsed.Port, StringComparison.OrdinalIgnoreCase);
            if (!explicitPort)
            {
                return parsed.Scheme + "://" + parsed.Host;
            }
        }
        return parsed.Scheme + "://" + parsed.Host + ":" + parsed.Port;
    }

    static Loaded ReadKey(string path)
    {
        long? modified = Mtime(path);
        try
        {
            string pem = File.ReadAllText(path);
            return new Loaded(SigningKey.FromPem(pem), modified);
        }
        catch (PepException)
        {
            throw;
        }
        catch (Exception error)
        {
            throw new PepException("config", "the assertion key " + path + " could not be read: " + error.Message);
        }
    }

    static long? Mtime(string path)
    {
        try
        {
            return File.GetLastWriteTimeUtc(path).Ticks;
        }
        catch (Exception)
        {
            return null;
        }
    }

    sealed class Held
    {
        public string Value { get; }
        public long RenewAt { get; }

        public Held(string value, long renewAt)
        {
            Value = value;
            RenewAt = renewAt;
        }
    }

    sealed class Refused
    {
        public long Until { get; }
        public string Why { get; }

        public Refused(long until, string why)
        {
            Until = until;
            Why = why;
        }
    }

    sealed class Loaded
    {
        public SigningKey Key { get; }
        public long? Modified { get; }

        public Loaded(SigningKey key, long? modified)
        {
            Key = key;
            Modified = modified;
        }
    }
}

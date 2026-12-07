// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace IyaSec.IyaPep;

/// <summary>
/// Back-channel HTTP to the service. Redirects are not followed. One instance
/// is shared by every thread of its PEP: <see cref="HttpClient"/> is safe for
/// concurrent requests.
/// </summary>
public sealed class Http
{
    public const int MaxBody = 8 * 1024 * 1024;
    public const string UserAgent = "iya-pep-csharp/0.1.0";

    /// <summary>How long a pooled back-channel connection is kept before it is replaced.</summary>
    public static readonly TimeSpan PooledConnectionLifetime = TimeSpan.FromMinutes(2);

    readonly HttpClient _client;

    Http(HttpClient client) => _client = client;

    public static Http Create(string? ca, double timeoutSeconds)
    {
        X509Certificate2Collection? anchors = Trust(ca);
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = System.Net.DecompressionMethods.None,
            // As the Rust package (try_proxy_from_env(false)): the back
            // channel never goes through a proxy named by the environment.
            UseProxy = false,
            Proxy = null,
            // One client serves the PEP for its whole life, so its pooled
            // connections are retired after a while: a DNS change of the
            // service is then seen by the next connection.
            PooledConnectionLifetime = PooledConnectionLifetime,
        };
        if (anchors is not null)
        {
            X509Certificate2Collection extra = anchors;
            handler.SslOptions.RemoteCertificateValidationCallback = (sender, cert, chain, errors) =>
                Accept(extra, cert as X509Certificate2 ?? (cert is null ? null : new X509Certificate2(cert)), chain, errors);
        }
        var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(timeoutSeconds <= 0 ? 0.001 : timeoutSeconds),
        };
        return new Http(client);
    }

    const string ServerAuth = "1.3.6.1.5.5.7.3.1";

    /// <summary>
    /// The server certificate check when <c>tlsCa</c> is set: the anchors are
    /// ADDED to the platform's roots, and nothing else is relaxed. A name
    /// mismatch or a missing certificate is refused whatever the chain; a
    /// chain the platform did not trust is rebuilt against the anchors, with
    /// the intermediates the server sent and the serverAuth EKU required.
    /// </summary>
    internal static bool Accept(X509Certificate2Collection anchors, X509Certificate2? cert, X509Chain? chain,
        System.Net.Security.SslPolicyErrors errors)
    {
        if (cert is null)
        {
            return false;
        }
        const System.Net.Security.SslPolicyErrors fatal =
            System.Net.Security.SslPolicyErrors.RemoteCertificateNameMismatch
            | System.Net.Security.SslPolicyErrors.RemoteCertificateNotAvailable;
        if ((errors & fatal) != 0)
        {
            return false;
        }
        if (errors == System.Net.Security.SslPolicyErrors.None)
        {
            return true;
        }
        using var custom = new X509Chain();
        custom.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        custom.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        custom.ChainPolicy.CustomTrustStore.AddRange(anchors);
        custom.ChainPolicy.ApplicationPolicy.Add(new System.Security.Cryptography.Oid(ServerAuth));
        if (chain is not null)
        {
            custom.ChainPolicy.ExtraStore.AddRange(chain.ChainPolicy.ExtraStore);
            foreach (X509ChainElement element in chain.ChainElements)
            {
                if (!element.Certificate.RawData.AsSpan().SequenceEqual(cert.RawData))
                {
                    custom.ChainPolicy.ExtraStore.Add(element.Certificate);
                }
            }
        }
        return custom.Build(cert);
    }

    public Answer Send(string method, string url, List<Field>? headers, Body? body)
    {
        try
        {
            using HttpRequestMessage request = Request(method, url, headers, body);
            using HttpResponseMessage response = _client.Send(request, HttpCompletionOption.ResponseHeadersRead);
            Answer answer = Head(response);
            using Stream stream = response.Content.ReadAsStream();
            var buffer = new byte[MaxBody + 1];
            int read = 0;
            while (read <= MaxBody)
            {
                int n = stream.Read(buffer, read, buffer.Length - read);
                if (n == 0)
                {
                    break;
                }
                read += n;
            }
            return Finish(answer, url, buffer, read);
        }
        catch (PepException)
        {
            throw;
        }
        catch (Exception error)
        {
            throw Transport(url, error);
        }
    }

    /// <summary>
    /// <see cref="Send"/> without blocking a thread: the request, the headers
    /// and the body are all awaited. A cancelled <paramref name="cancel"/>
    /// throws <see cref="OperationCanceledException"/>; the client's own
    /// timeout is a transport failure, as it is for <see cref="Send"/>.
    /// </summary>
    public async Task<Answer> SendAsync(string method, string url, List<Field>? headers, Body? body,
        CancellationToken cancel = default)
    {
        try
        {
            using HttpRequestMessage request = Request(method, url, headers, body);
            using HttpResponseMessage response = await _client
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancel)
                .ConfigureAwait(false);
            Answer answer = Head(response);
            using Stream stream = await response.Content.ReadAsStreamAsync(cancel).ConfigureAwait(false);
            var buffer = new byte[MaxBody + 1];
            int read = 0;
            while (read <= MaxBody)
            {
                int n = await stream.ReadAsync(buffer.AsMemory(read, buffer.Length - read), cancel).ConfigureAwait(false);
                if (n == 0)
                {
                    break;
                }
                read += n;
            }
            return Finish(answer, url, buffer, read);
        }
        catch (PepException)
        {
            throw;
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
        {
            throw Transport(url, error);
        }
    }

    static HttpRequestMessage Request(string method, string url, List<Field>? headers, Body? body)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) || string.IsNullOrEmpty(uri.Host))
        {
            throw new PepException("transport", url + ": the URL has no host");
        }
        var request = new HttpRequestMessage(new HttpMethod(method), uri);
        request.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
        if (headers is not null)
        {
            foreach (Field header in headers)
            {
                request.Headers.TryAddWithoutValidation(header.Name, header.Value);
            }
        }
        if (body is null)
        {
            if (method == "POST")
            {
                request.Content = new ByteArrayContent(Array.Empty<byte>());
            }
        }
        else if (body.Kind == "json")
        {
            string json = body.Json is null ? "null" : body.Json.Dump();
            request.Content = new ByteArrayContent(Encoding.UTF8.GetBytes(json));
            request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
        }
        else if (body.Kind == "form")
        {
            request.Content = new ByteArrayContent(Encoding.UTF8.GetBytes(EncodeForm(body.Form)));
            request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/x-www-form-urlencoded");
        }
        else
        {
            request.Content = new ByteArrayContent(Encoding.UTF8.GetBytes(body.Xml ?? ""));
            request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/xml");
        }
        return request;
    }

    static Answer Head(HttpResponseMessage response)
    {
        var answer = new Answer
        {
            Status = (int)response.StatusCode,
            ContentType = response.Content.Headers.ContentType?.ToString() ?? "",
        };
        if (response.Headers.TryGetValues("DPoP-Nonce", out IEnumerable<string>? nonces))
        {
            answer.DpopNonce = string.Join(", ", nonces);
        }
        if (response.Headers.ETag is not null)
        {
            answer.Etag = response.Headers.ETag.ToString();
        }
        else if (response.Headers.TryGetValues("ETag", out IEnumerable<string>? etags))
        {
            answer.Etag = string.Join(", ", etags);
        }
        if (response.Headers.TryGetValues("Policy-Revision", out IEnumerable<string>? revisions))
        {
            answer.PolicyRevision = revisions.FirstOrDefault() ?? "";
        }
        if (response.Headers.TryGetValues("Retry-After", out IEnumerable<string>? retries))
        {
            answer.RetryAfter = retries.FirstOrDefault() ?? "";
        }
        if (response.Headers.WwwAuthenticate is not null && response.Headers.WwwAuthenticate.Count > 0)
        {
            answer.WwwAuthenticate = string.Join(", ", response.Headers.WwwAuthenticate);
        }
        else if (response.Headers.TryGetValues("WWW-Authenticate", out IEnumerable<string>? challenges))
        {
            answer.WwwAuthenticate = string.Join(", ", challenges);
        }
        return answer;
    }

    static Answer Finish(Answer answer, string url, byte[] buffer, int read)
    {
        if (read > MaxBody)
        {
            throw new PepException("transport", url + " answered more than " + MaxBody + " bytes");
        }
        answer.Body = Encoding.UTF8.GetString(buffer, 0, read);
        return answer;
    }

    static PepException Transport(string url, Exception error)
    {
        string message = error.Message;
        if (string.IsNullOrEmpty(message))
        {
            message = error.GetType().Name;
        }
        return new PepException("transport", url + ": " + message);
    }

    public static string Htu(string? url)
    {
        if (url is null)
        {
            return "";
        }
        int end = url.Length;
        int query = url.IndexOf('?');
        int fragment = url.IndexOf('#');
        if (query >= 0)
        {
            end = Math.Min(end, query);
        }
        if (fragment >= 0)
        {
            end = Math.Min(end, fragment);
        }
        return url[..end];
    }

    public static string EncodeForm(List<Field>? fields)
    {
        if (fields is null || fields.Count == 0)
        {
            return "";
        }
        var parts = new List<string>();
        foreach (Field field in fields)
        {
            parts.Add(FormEncode(field.Name) + "=" + FormEncode(field.Value ?? ""));
        }
        return string.Join("&", parts);
    }

    public static string FormEncode(string text)
    {
        var builder = new StringBuilder();
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        foreach (byte b in bytes)
        {
            char c = (char)b;
            bool safe = c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '.' or '_' or '~' or '*';
            if (c == ' ')
            {
                builder.Append('+');
            }
            else if (safe)
            {
                builder.Append(c);
            }
            else
            {
                builder.Append('%');
                builder.Append(b.ToString("X2"));
            }
        }
        return builder.ToString();
    }

    public static string QuotePath(string? text)
    {
        string encoded = FormEncode(text ?? "").Replace("+", "%20").Replace("~", "%7E");
        return encoded;
    }

    static X509Certificate2Collection? Trust(string? ca)
    {
        if (string.IsNullOrWhiteSpace(ca))
        {
            return null;
        }
        var blocks = new List<string>();
        foreach (string part in ca.Split("-----END CERTIFICATE-----"))
        {
            string block = part.Trim();
            if (!block.Contains("BEGIN CERTIFICATE", StringComparison.Ordinal))
            {
                continue;
            }
            string pem = block + "\n-----END CERTIFICATE-----\n";
            if (!blocks.Contains(pem))
            {
                blocks.Add(pem);
            }
        }
        if (blocks.Count == 0)
        {
            throw new PepException("config", "tlsCa holds no PEM certificate");
        }
        var certs = new X509Certificate2Collection();
        try
        {
            foreach (string pem in blocks)
            {
                certs.Add(X509Certificate2.CreateFromPem(pem));
            }
            return certs;
        }
        catch (PepException)
        {
            throw;
        }
        catch (Exception error)
        {
            string message = error.Message;
            if (message.Contains("PEM", StringComparison.Ordinal) || message.Contains("certificate", StringComparison.OrdinalIgnoreCase))
            {
                throw new PepException("config", "tlsCa is not a PEM trust anchor");
            }
            throw new PepException("config", "tlsCa: " + message);
        }
    }
}

public sealed class Field
{
    public string Name { get; }
    public string Value { get; }

    public Field(string name, string? value)
    {
        Name = name;
        Value = value ?? "";
    }
}

public sealed class Answer
{
    public int Status { get; set; }
    public string ContentType { get; set; } = "";
    public string Body { get; set; } = "";
    public string DpopNonce { get; set; } = "";
    public string WwwAuthenticate { get; set; } = "";
    public string Etag { get; set; } = "";
    /// <summary><c>Policy-Revision</c>, or empty.</summary>
    public string PolicyRevision { get; set; } = "";
    /// <summary><c>Retry-After</c>, or empty.</summary>
    public string RetryAfter { get; set; } = "";

    public JNode? Json() => JNode.Parse(Body);
}

public sealed class Body
{
    public string Kind { get; }
    public JNode? Json { get; }
    public List<Field>? Form { get; }
    public string? Xml { get; }

    Body(string kind, JNode? json, List<Field>? form, string? xml)
    {
        Kind = kind;
        Json = json;
        Form = form;
        Xml = xml;
    }

    public static Body JsonBody(JNode? value) => new("json", value, null, null);

    public static Body FormBody(List<Field> fields) => new("form", null, fields, null);

    public static Body XmlBody(string xml) => new("xml", null, null, xml);
}

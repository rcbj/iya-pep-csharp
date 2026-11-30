// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace IyaSec.IyaPep.Tests;

/// <summary>
/// The back channel against a real TLS server whose chain ends at a
/// <c>tlsCa</c> anchor generated for the test. The anchor ADDS trust; it never
/// relaxes the hostname, the chain or the extended key usage.
/// </summary>
public class TlsServerTests
{
    [Fact]
    public void A_certificate_for_the_right_host_is_taken()
    {
        using var pki = new TestPki();
        using X509Certificate2 leaf = pki.Leaf(ip: IPAddress.Loopback, dns: null, serverAuth: true, viaIntermediate: false);
        using var server = new TlsServer(leaf, null);
        Answer answer = Http.Create(pki.AnchorPem, 10).Send("GET", server.Url, null, null);
        Assert.Equal(200, answer.Status);
        Assert.Equal(1, server.Requests);
    }

    [Fact]
    public void The_intermediate_the_server_sends_completes_the_chain()
    {
        using var pki = new TestPki();
        using X509Certificate2 leaf = pki.Leaf(ip: IPAddress.Loopback, dns: null, serverAuth: true, viaIntermediate: true);
        using var server = new TlsServer(leaf, pki.Intermediate);
        Answer answer = Http.Create(pki.AnchorPem, 10).Send("GET", server.Url, null, null);
        Assert.Equal(200, answer.Status);
        Assert.Equal(1, server.Requests);
    }

    [Fact]
    public void A_certificate_that_chains_to_the_anchor_but_names_another_host_is_refused_before_any_request()
    {
        using var pki = new TestPki();
        using X509Certificate2 leaf = pki.Leaf(ip: null, dns: "wrong.example", serverAuth: true, viaIntermediate: false);
        using var server = new TlsServer(leaf, null);
        PepException refused = Assert.Throws<PepException>(
            () => Http.Create(pki.AnchorPem, 10).Send("GET", server.Url, null, null));
        Assert.Equal("transport", refused.Code);
        Assert.Equal(0, server.Requests);
    }

    [Fact]
    public void A_certificate_without_the_server_auth_eku_is_refused_before_any_request()
    {
        using var pki = new TestPki();
        using X509Certificate2 leaf = pki.Leaf(ip: IPAddress.Loopback, dns: null, serverAuth: false, viaIntermediate: false);
        using var server = new TlsServer(leaf, null);
        PepException refused = Assert.Throws<PepException>(
            () => Http.Create(pki.AnchorPem, 10).Send("GET", server.Url, null, null));
        Assert.Equal("transport", refused.Code);
        Assert.Equal(0, server.Requests);
    }

    [Fact]
    public void A_chain_to_another_anchor_is_refused_before_any_request()
    {
        using var pki = new TestPki();
        using var other = new TestPki();
        using X509Certificate2 leaf = pki.Leaf(ip: IPAddress.Loopback, dns: null, serverAuth: true, viaIntermediate: false);
        using var server = new TlsServer(leaf, null);
        Assert.Throws<PepException>(() => Http.Create(other.AnchorPem, 10).Send("GET", server.Url, null, null));
        Assert.Equal(0, server.Requests);
    }

    /// <summary>A root (the <c>tlsCa</c> anchor) and an intermediate, made per test.</summary>
    sealed class TestPki : IDisposable
    {
        readonly ECDsa _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        readonly ECDsa _intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        readonly X509Certificate2 _root;

        public TestPki()
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var root = new CertificateRequest("CN=iya-pep test root " + Guid.NewGuid().ToString("N"), _rootKey, HashAlgorithmName.SHA256);
            root.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            root.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            root.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(root.PublicKey, false));
            _root = root.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(1));
            var intermediate = new CertificateRequest("CN=iya-pep test intermediate", _intermediateKey, HashAlgorithmName.SHA256);
            intermediate.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            intermediate.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            intermediate.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(intermediate.PublicKey, false));
            intermediate.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(_root, true, false));
            Intermediate = intermediate.Create(_root, now.AddMinutes(-5), now.AddDays(1), Serial());
            AnchorPem = _root.ExportCertificatePem();
        }

        public string AnchorPem { get; }
        public X509Certificate2 Intermediate { get; }

        public X509Certificate2 Leaf(IPAddress? ip, string? dns, bool serverAuth, bool viaIntermediate)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest("CN=iya-pep test server", key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            var usages = new OidCollection { new Oid(serverAuth ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2") };
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages, false));
            var names = new SubjectAlternativeNameBuilder();
            if (ip is not null)
            {
                names.AddIpAddress(ip);
            }
            if (dns is not null)
            {
                names.AddDnsName(dns);
            }
            request.CertificateExtensions.Add(names.Build());
            X509Certificate2 issuer = viaIntermediate ? Intermediate : _root;
            request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));
            using X509Certificate2 issuerWithKey = viaIntermediate
                ? Intermediate.CopyWithPrivateKey(_intermediateKey)
                : new X509Certificate2(_root);
            using X509Certificate2 signed = request.Create(issuerWithKey, now.AddMinutes(-5), now.AddHours(12), Serial());
            using X509Certificate2 withKey = signed.CopyWithPrivateKey(key);
            // A PKCS #12 round trip, so the platform's TLS stack holds the key.
            return new X509Certificate2(withKey.Export(X509ContentType.Pkcs12));
        }

        static byte[] Serial() => RandomNumberGenerator.GetBytes(12);

        public void Dispose()
        {
            _root.Dispose();
            Intermediate.Dispose();
            _rootKey.Dispose();
            _intermediateKey.Dispose();
        }
    }

    /// <summary>
    /// A one-connection-at-a-time HTTPS server on loopback. It counts the
    /// requests that reached it AFTER a completed handshake, which is what
    /// "refused before any request is sent" means.
    /// </summary>
    sealed class TlsServer : IDisposable
    {
        readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        readonly CancellationTokenSource _stop = new();
        readonly Task _loop;
        readonly SslStreamCertificateContext _context;
        int _requests;

        public TlsServer(X509Certificate2 leaf, X509Certificate2? intermediate)
        {
            var extra = new X509Certificate2Collection();
            if (intermediate is not null)
            {
                extra.Add(intermediate);
            }
            _context = SslStreamCertificateContext.Create(leaf, extra, offline: true);
            _listener.Start();
            Url = "https://127.0.0.1:" + ((IPEndPoint)_listener.LocalEndpoint).Port + "/probe";
            _loop = Task.Run(Serve);
        }

        public string Url { get; }
        public int Requests => Volatile.Read(ref _requests);

        async Task Serve()
        {
            while (!_stop.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_stop.Token);
                }
                catch (Exception)
                {
                    return;
                }
                using (client)
                {
                    try
                    {
                        using var tls = new SslStream(client.GetStream());
                        await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                        {
                            ServerCertificateContext = _context,
                            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        }, _stop.Token);
                        var buffer = new byte[8192];
                        var head = new StringBuilder();
                        while (!head.ToString().Contains("\r\n\r\n", StringComparison.Ordinal))
                        {
                            int n = await tls.ReadAsync(buffer, _stop.Token);
                            if (n == 0)
                            {
                                break;
                            }
                            head.Append(Encoding.ASCII.GetString(buffer, 0, n));
                        }
                        if (head.Length == 0)
                        {
                            continue;
                        }
                        Interlocked.Increment(ref _requests);
                        byte[] reply = Encoding.ASCII.GetBytes(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
                        await tls.WriteAsync(reply, _stop.Token);
                        await tls.FlushAsync(_stop.Token);
                    }
                    catch (Exception)
                    {
                        // The client refused the handshake: no request arrived.
                    }
                }
            }
        }

        public void Dispose()
        {
            _stop.Cancel();
            _listener.Stop();
            try
            {
                _loop.Wait(TimeSpan.FromSeconds(5));
            }
            catch (Exception)
            {
                // Stopping.
            }
            _stop.Dispose();
        }
    }
}

/// <summary>
/// The process-wide default proxy is changed here, so this runs alone.
/// </summary>
[CollectionDefinition("default proxy", DisableParallelization = true)]
public class DefaultProxyCollection
{
}

[Collection("default proxy")]
public class ProxyTests
{
    [Fact]
    public async Task The_default_proxy_from_the_environment_is_never_dialled()
    {
        using var proxy = new TcpListener(IPAddress.Loopback, 0);
        proxy.Start();
        int proxied = 0;
        var accepting = Task.Run(async () =>
        {
            try
            {
                using TcpClient client = await proxy.AcceptTcpClientAsync();
                Interlocked.Increment(ref proxied);
            }
            catch (Exception)
            {
                // The listener stopped: nothing dialled it.
            }
        });
        IWebProxy before = HttpClient.DefaultProxy;
        try
        {
            // What HTTPS_PROXY / HTTP_PROXY would install.
            HttpClient.DefaultProxy = new WebProxy("http://127.0.0.1:" + ((IPEndPoint)proxy.LocalEndpoint).Port);
            PepException refused = Assert.Throws<PepException>(
                () => Http.Create(null, 5).Send("GET", "http://iya-pep-proxy-probe.invalid/", null, null));
            Assert.Equal("transport", refused.Code);
        }
        finally
        {
            HttpClient.DefaultProxy = before;
            proxy.Stop();
        }
        await accepting.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(0, proxied);
    }
}

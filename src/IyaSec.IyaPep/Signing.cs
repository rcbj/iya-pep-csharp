// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;

namespace IyaSec.IyaPep;

/// <summary>The PEP's own key. It signs the self-assertion and every DPoP proof.</summary>
public sealed class SigningKey
{
    public const int MinRsaBits = 2048;

    readonly ECDsa? _ec;
    readonly RSA? _rsa;
    readonly JNode _jwk;

    SigningKey(ECDsa? ec, RSA? rsa, string alg, JNode jwk, string thumbprint)
    {
        _ec = ec;
        _rsa = rsa;
        Alg = alg;
        _jwk = jwk;
        Thumbprint = thumbprint;
    }

    public string Alg { get; }
    public string Thumbprint { get; }

    /// <summary>
    /// Reads a PEM PRIVATE key: PKCS #8, SEC 1 or PKCS #1. A public key, a
    /// certificate or anything else is refused here, at load.
    /// </summary>
    public static SigningKey FromPem(string? pem)
    {
        string text = pem ?? "";
        ECDsa? ec = null;
        try
        {
            ec = ECDsa.Create();
            ec.ImportFromPem(text);
            // ImportFromPem takes a PUBLIC KEY too; a key that cannot sign
            // is refused here, at load, as the Rust package refuses it.
            ec.ExportParameters(true);
        }
        catch (Exception)
        {
            ec?.Dispose();
            ec = null;
        }
        if (ec is not null)
        {
            ECParameters parameters = ec.ExportParameters(false);
            string? oid = parameters.Curve.Oid?.Value;
            bool p256 = ec.KeySize == 256 && oid == ECCurve.NamedCurves.nistP256.Oid.Value;
            if (!p256)
            {
                ec.Dispose();
                throw Neither();
            }
            return Ec(ec);
        }
        RSA? rsa = null;
        try
        {
            rsa = RSA.Create();
            rsa.ImportFromPem(text);
            // The same for RSA: a public key is not an assertion key.
            rsa.ExportParameters(true);
        }
        catch (Exception)
        {
            rsa?.Dispose();
            throw Neither();
        }
        if (rsa.KeySize < MinRsaBits)
        {
            int bits = rsa.KeySize;
            rsa.Dispose();
            throw new PepException("config", "the assertion key is RSA of " + bits + " bits; at least " + MinRsaBits + " are required");
        }
        return Rsa(rsa);
    }

    public JNode Jwk() => _jwk.Copy();

    public string Jws(JNode? header, JNode? claims)
    {
        JNode signed = header is null || !header.IsObject ? JNode.Object() : header.Copy();
        signed.Set("alg", JNode.FromString(Alg));
        JNode payload = claims is null || !claims.IsObject ? JNode.Object() : claims;
        string signingInput;
        try
        {
            signingInput = B64Url(JsonBytes(signed)) + "." + B64Url(JsonBytes(payload));
        }
        catch (Exception)
        {
            signingInput = B64Url(Array.Empty<byte>()) + "." + B64Url(Array.Empty<byte>());
        }
        byte[] data = System.Text.Encoding.UTF8.GetBytes(signingInput);
        byte[] signature;
        if (Alg == "ES256")
        {
            signature = _ec!.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        else
        {
            signature = _rsa!.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        return signingInput + "." + B64Url(signature);
    }

    public static string? JwkThumbprint(JNode? jwk)
    {
        if (jwk is null || !jwk.IsObject)
        {
            return null;
        }
        JNode? ktyNode = jwk.Get("kty");
        if (ktyNode is null || !ktyNode.IsText)
        {
            return null;
        }
        string? canonical = null;
        if (ktyNode.Text == "EC")
        {
            JNode? crv = jwk.Get("crv");
            JNode? x = jwk.Get("x");
            JNode? y = jwk.Get("y");
            if (crv is { IsText: true } && x is { IsText: true } && y is { IsText: true })
            {
                canonical = "{\"crv\":\"" + crv.Text + "\",\"kty\":\"EC\",\"x\":\"" + x.Text + "\",\"y\":\"" + y.Text + "\"}";
            }
        }
        else if (ktyNode.Text == "RSA")
        {
            JNode? e = jwk.Get("e");
            JNode? n = jwk.Get("n");
            if (e is { IsText: true } && n is { IsText: true })
            {
                canonical = "{\"e\":\"" + e.Text + "\",\"kty\":\"RSA\",\"n\":\"" + n.Text + "\"}";
            }
        }
        else if (ktyNode.Text == "OKP")
        {
            JNode? crv = jwk.Get("crv");
            JNode? x = jwk.Get("x");
            if (crv is { IsText: true } && x is { IsText: true })
            {
                canonical = "{\"crv\":\"" + crv.Text + "\",\"kty\":\"OKP\",\"x\":\"" + x.Text + "\"}";
            }
        }
        if (canonical is null)
        {
            return null;
        }
        return B64Url(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(canonical)));
    }

    public static string? PemThumbprint(string? pem)
    {
        try
        {
            return FromPem(pem).Thumbprint;
        }
        catch (PepException)
        {
            return null;
        }
    }

    public static string RandomId() => Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();

    public static string B64Url(byte[] data)
    {
        string text = Convert.ToBase64String(data);
        return text.TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public static byte[] B64UrlDecode(string? text)
    {
        string padded = text ?? "";
        int mod = padded.Length % 4;
        if (mod != 0)
        {
            padded += new string('=', 4 - mod);
        }
        return Convert.FromBase64String(padded.Replace('-', '+').Replace('_', '/'));
    }

    static SigningKey Ec(ECDsa key)
    {
        ECParameters pub = key.ExportParameters(false);
        string x = B64Url(Fixed(pub.Q.X!, 32));
        string y = B64Url(Fixed(pub.Q.Y!, 32));
        string canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" + x + "\",\"y\":\"" + y + "\"}";
        JNode jwk = JNode.Object();
        jwk.Set("kty", JNode.FromString("EC"));
        jwk.Set("crv", JNode.FromString("P-256"));
        jwk.Set("x", JNode.FromString(x));
        jwk.Set("y", JNode.FromString(y));
        string thumb = B64Url(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(canonical)));
        return new SigningKey(key, null, "ES256", jwk, thumb);
    }

    static SigningKey Rsa(RSA key)
    {
        RSAParameters pub = key.ExportParameters(false);
        string n = B64Url(Unsigned(pub.Modulus!));
        string e = B64Url(Unsigned(pub.Exponent!));
        string canonical = "{\"e\":\"" + e + "\",\"kty\":\"RSA\",\"n\":\"" + n + "\"}";
        JNode jwk = JNode.Object();
        jwk.Set("kty", JNode.FromString("RSA"));
        jwk.Set("n", JNode.FromString(n));
        jwk.Set("e", JNode.FromString(e));
        string thumb = B64Url(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(canonical)));
        return new SigningKey(null, key, "RS256", jwk, thumb);
    }

    static byte[] Fixed(byte[] raw, int size)
    {
        if (raw.Length == size)
        {
            return raw;
        }
        if (raw.Length > size)
        {
            return raw[^size..];
        }
        var padded = new byte[size];
        raw.CopyTo(padded.AsSpan(size - raw.Length));
        return padded;
    }

    static byte[] Unsigned(byte[] raw)
    {
        int i = 0;
        while (i < raw.Length - 1 && raw[i] == 0)
        {
            i++;
        }
        if (i == 0)
        {
            return raw.Length == 0 ? new byte[] { 0 } : raw;
        }
        return raw[i..];
    }

    static byte[] JsonBytes(JNode node)
    {
        try
        {
            return System.Text.Encoding.UTF8.GetBytes(node.Dump());
        }
        catch (Exception)
        {
            return Array.Empty<byte>();
        }
    }

    static PepException Neither() =>
        new("config", "the assertion key is neither an EC P-256 nor an RSA private key in PEM");
}

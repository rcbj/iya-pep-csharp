// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Numerics;
using System.Text.Json;
using IyaSec.IyaPep.Engine;

namespace IyaSec.IyaPep.Tests;

public class ConfigTests
{
    [Fact]
    public void A_section_reads_with_defaults_and_refuses_unknown_members()
    {
        PepConfig defaults = PepConfig.FromJson(
            "{\"name\":\"pep-1\",\"assertionKey\":\"/k.pem\"}",
            "https://sts.example/realm/r1/",
            "app");
        Assert.Equal(Mode.Local, defaults.Mode);
        PepConfig central = PepConfig.FromJson(
            "{\"name\":\"pep-1\",\"assertionKey\":\"/k.pem\",\"mode\":\"central\"}",
            "https://sts.example/realm/r1/",
            "app");
        Assert.Equal("sts-remote-pep", central.ClientId);
        Assert.Equal("https://sts.example/realm/r1", central.Base());
        Assert.Equal("r1", central.Realm());
        Assert.Equal(300_000, central.FallbackPollMs);
        PepException caught = Assert.Throws<PepException>(() =>
            PepConfig.FromJson("{\"name\":\"p\",\"assertionKey\":\"k\",\"polIntervalMs\":5}", "https://s", "a"));
        Assert.Contains("polIntervalMs", caught.Detail);
    }

    [Fact]
    public void Bad_values_are_refused()
    {
        Assert.Throws<PepException>(() => Read("{\"mode\":\"remote\"}"));
        Assert.Throws<PepException>(() => Read("{\"name\":\"a b\"}"));
        Assert.Throws<PepException>(() => Read("{\"pdpUrl\":\"ftp://x\"}"));
        Assert.Throws<PepException>(() => Read("{\"pollIntervalMs\":10}"));
        Assert.Throws<PepException>(() => Read("{\"permitCacheMs\":120000}"));
        Assert.Throws<PepException>(() => Read("{\"application\":\"\"}"));
        PepConfig bare = Read("{}");
        Assert.Equal("", bare.Realm());
    }

    [Fact]
    public void A_number_written_with_a_fraction_or_exponent_is_refused_as_rust_as_u64_refuses_it()
    {
        foreach (string member in new[] { "pollIntervalMs", "fallbackPollMs", "heartbeatIntervalMs", "permitCacheMs", "timeoutMs" })
        {
            foreach (string written in new[] { "15000.0", "1.5e4", "15000.5", "-1" })
            {
                PepException caught = Assert.Throws<PepException>(() => Read("{\"" + member + "\":" + written + "}"));
                Assert.Equal("config", caught.Code);
                Assert.Contains(member + " must be a non-negative integer", caught.Detail);
            }
        }
        Assert.Equal(15000, Read("{\"pollIntervalMs\":15000}").PollIntervalMs);
        Assert.Equal(0, Read("{\"permitCacheMs\":0}").PermitCacheMs);
    }

    static PepConfig Read(string extraObject)
    {
        using JsonDocument extra = JsonDocument.Parse(extraObject);
        using JsonDocument baseDoc = JsonDocument.Parse("{\"name\":\"pep-1\",\"assertionKey\":\"/k.pem\",\"mode\":\"central\"}");
        var merged = new Dictionary<string, JsonElement>();
        foreach (JsonProperty prop in baseDoc.RootElement.EnumerateObject())
        {
            merged[prop.Name] = prop.Value;
        }
        foreach (JsonProperty prop in extra.RootElement.EnumerateObject())
        {
            merged[prop.Name] = prop.Value;
        }
        string json = "{" + string.Join(",", merged.Select(pair => JsonEncoded(pair.Key) + ":" + pair.Value.GetRawText())) + "}";
        return PepConfig.FromJson(json, "https://sts.example", "app");
    }

    static string JsonEncoded(string text) => "\"" + text + "\"";
}

public class DecisionTests
{
    [Fact]
    public void A_permit_is_200_and_everything_else_403()
    {
        Assert.Equal(200, Decision.Permit(Array.Empty<Obligation>(), Array.Empty<Obligation>()).HttpStatus);
        Assert.Equal(403, Decision.Deny("no").HttpStatus);
        Assert.Equal(403, Decision.Unavailable("down").HttpStatus);
        Assert.False(Decision.Deny("no").IsPermit);
    }

    [Fact]
    public void The_body_carries_the_bound_application_and_no_empty_properties()
    {
        Access access = Access.Of("read", "document", "42");
        access.Context.Set("application", JNode.FromString("someone-else"));
        access.Context.Set("ip", JNode.FromString("10.0.0.1"));
        JNode body = Bodies.EvaluationBody(Subject.User("alice"), access, "app-a", new List<string> { "step-up" });
        Assert.Equal("app-a", body.Get("context")!.Get("application")!.Text);
        Assert.Equal("10.0.0.1", body.Get("context")!.Get("ip")!.Text);
        Assert.Equal("step-up", body.Get("context")!.Get("supported_obligations")!.Items[0].Text);
        Assert.Null(body.Get("subject")!.Get("properties"));
        Assert.Equal("read", body.Get("action")!.Get("name")!.Text);
        Assert.Null(body.Get("action")!.Get("properties"));
    }
}

public class SigningTests
{
    [Fact]
    public void An_ec_key_signs_es256_with_a_64_byte_signature()
    {
        SigningKey key = SigningKey.FromPem(Support.EcPem(7));
        Assert.Equal("ES256", key.Alg);
        JNode header = JNode.Object();
        header.Set("typ", JNode.FromString("JWT"));
        JNode claims = JNode.Object();
        claims.Set("a", JNode.FromInt(1));
        string jws = key.Jws(header, claims);
        string[] parts = jws.Split('.');
        Assert.Equal(3, parts.Length);
        Assert.Equal(64, SigningKey.B64UrlDecode(parts[2]).Length);
        JNode signed = JNode.Parse(System.Text.Encoding.UTF8.GetString(SigningKey.B64UrlDecode(parts[0])))!;
        Assert.Equal("ES256", signed.Get("alg")!.Text);
        Assert.Equal(key.Thumbprint, SigningKey.JwkThumbprint(key.Jwk()));
    }

    [Fact]
    public void A_pem_thumbprint_is_the_keys()
    {
        string pem = Support.EcPem(7);
        SigningKey key = SigningKey.FromPem(pem);
        Assert.Equal(key.Thumbprint, SigningKey.PemThumbprint(pem));
        Assert.Null(SigningKey.PemThumbprint("garbage"));
    }

    [Fact]
    public void A_small_rsa_key_and_garbage_are_refused()
    {
        PepException small = Assert.Throws<PepException>(() => SigningKey.FromPem(Support.RsaPem(1024)));
        Assert.Contains("1024", small.Detail);
        PepException garbage = Assert.Throws<PepException>(() => SigningKey.FromPem("not a key"));
        Assert.Equal("config", garbage.Code);
    }

    [Fact]
    public void A_public_key_is_refused_at_load()
    {
        using var ec = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        PepException ecPublic = Assert.Throws<PepException>(() => SigningKey.FromPem(ec.ExportSubjectPublicKeyInfoPem()));
        Assert.Equal("config", ecPublic.Code);
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        PepException rsaPublic = Assert.Throws<PepException>(() => SigningKey.FromPem(rsa.ExportSubjectPublicKeyInfoPem()));
        Assert.Equal("config", rsaPublic.Code);
        PepException pkcs1Public = Assert.Throws<PepException>(() => SigningKey.FromPem(rsa.ExportRSAPublicKeyPem()));
        Assert.Equal("config", pkcs1Public.Code);
        Assert.Null(SigningKey.PemThumbprint(ec.ExportSubjectPublicKeyInfoPem()));
    }

    [Fact]
    public void An_rsa_key_signs_rs256_and_has_a_stable_thumbprint()
    {
        SigningKey loaded = SigningKey.FromPem(Support.RsaPem(2048));
        Assert.Equal("RS256", loaded.Alg);
        Assert.Equal(loaded.Thumbprint, SigningKey.JwkThumbprint(loaded.Jwk()));
    }
}

public class RecordsTests
{
    [Fact]
    public void Days_become_dates()
    {
        Assert.Equal((1970, 1, 1), Records.CivilFromDays(0));
        Assert.Equal((2026, 1, 1), Records.CivilFromDays(20_454));
        Assert.Equal((2000, 2, 29), Records.CivilFromDays(11_016));
        Assert.EndsWith("Z", Records.NowRfc3339());
    }

    [Fact]
    public void A_full_queue_drops_the_oldest()
    {
        var records = new Records("i");
        for (int i = 0; i < Records.Buffer + 3; i++)
        {
            JNode row = JNode.Object();
            row.Set("kind", JNode.FromString("authzen"));
            records.Push(row);
        }
        Assert.Equal(Records.Buffer, records.Queued());
        Assert.Equal(3, records.Counts().Dropped);
    }
}

public class GuardTests
{
    [Fact]
    public void A_panic_while_deciding_is_unavailable_and_noted()
    {
        string noted = "";
        Decision failed = Pep.Guarded(
            () => throw new InvalidOperationException("engine bug"),
            why => noted = why);
        Assert.Equal(DecisionKind.Unavailable, failed.Kind);
        Assert.Contains("engine bug", failed.Why);
        Assert.Contains("engine bug", noted);
        Assert.Equal(403, failed.HttpStatus);
        Decision ok = Pep.Guarded(
            () => Decision.Deny("policy"),
            _ => throw new InvalidOperationException("not noted"));
        Assert.Equal(Decision.Deny("policy"), ok);
    }
}

public class AuthzenUnitTests
{
    [Fact]
    public void Numbers_read_as_javascript_writes_them()
    {
        Assert.Equal("1", Authzen.NumberText(1.0));
        Assert.Equal("1.5", Authzen.NumberText(1.5));
        Assert.Equal("-0.25", Authzen.NumberText(-0.25));
        Assert.Equal("1e+21", Authzen.NumberText(1e21));
        Assert.Equal("100000000000000000000", Authzen.NumberText(1e20));
        Assert.Equal("1.5e-7", Authzen.NumberText(1.5e-7));
        Assert.Equal("0.000001", Authzen.NumberText(0.000001));
        Assert.Equal("123.456", Authzen.NumberText(123.456));
        Assert.Equal("3", Authzen.Lexical(Authzen.Integer, JNode.Parse("3.0")));
        Assert.Null(Authzen.Lexical(Authzen.Integer, JNode.Parse("1.5")));
        Assert.Null(Authzen.Lexical(Authzen.Integer, JNode.Parse("9007199254740993")));
        Assert.Null(Authzen.Lexical(Names.String, JNode.Parse("3")));
        Assert.Equal("true", Authzen.Lexical(Authzen.Boolean, JNode.Parse("true")));
    }

    [Fact]
    public void Keys_follow_object_keys_order()
    {
        JNode value = JNode.Parse("{\"b\":1,\"10\":1,\"a\":1,\"2\":1,\"01\":1}")!;
        Assert.Equal(new[] { "2", "10", "b", "a", "01" }, Authzen.KeysInJsOrder(value));
    }

    [Fact]
    public void Lexical_forms_parse_by_the_engines_rules()
    {
        Assert.True(Authzen.LexicallyValid(Authzen.DateTime, "2026-01-02T03:04:05Z"));
        Assert.False(Authzen.LexicallyValid(Authzen.DateTime, "2026-13-02T03:04:05Z"));
        Assert.True(Authzen.LexicallyValid(Authzen.DayTimeDuration, "P1DT2H"));
        Assert.False(Authzen.LexicallyValid(Authzen.DayTimeDuration, "P1DT"));
        Assert.True(Authzen.LexicallyValid(Authzen.YearMonthDuration, "-P1Y2M"));
        Assert.False(Authzen.LexicallyValid(Authzen.YearMonthDuration, "P"));
        Assert.True(Authzen.LexicallyValid(Authzen.Base64Binary, "AAA="));
        Assert.False(Authzen.LexicallyValid(Authzen.Base64Binary, "A==="));
        Assert.True(Authzen.LexicallyValid(Authzen.IpAddress, "[::1]:443"));
        Assert.False(Authzen.LexicallyValid(Authzen.IpAddress, "[::1"));
        Assert.True(Authzen.LexicallyValid(Authzen.X500Name, "cn=a\\,b,o=x"));
        Assert.False(Authzen.LexicallyValid(Authzen.X500Name, "=a"));
        Assert.True(Authzen.LexicallyValid(Authzen.Rfc822Name, "a@example.com"));
        Assert.False(Authzen.LexicallyValid(Authzen.Rfc822Name, "a@"));
    }
}

public class LocalPipTests
{
    [Fact]
    public void The_pip_query_escapes_and_names_each_designator()
    {
        var designator = new Designator(Names.AccessSubject, "dept", Names.String, null);
        string query = Local.PipQuery("a<b", true, new List<Designator> { designator });
        Assert.Contains("a&lt;b", query);
        Assert.Contains("subject-kind", query);
        Assert.Contains("AttributeId=\"dept\"", query);
        System.Xml.Linq.XElement.Parse(query);
    }

    [Fact]
    public void A_pip_answer_is_read_by_designator_and_garbage_is_nothing()
    {
        string text =
            "<PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\"><Attributes xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" Category=\""
            + Names.AccessSubject
            + "\"><Attribute AttributeId=\"dept\" IncludeInResult=\"false\">"
            + "<AttributeValue DataType=\"" + Names.String + "\">eng</AttributeValue>"
            + "<AttributeValue DataType=\"" + Names.String + "\">ops</AttributeValue>"
            + "</Attribute></Attributes></PIPResponse>";
        var designator = new Designator(Names.AccessSubject, "dept", Names.String, null);
        Assert.Equal(2, Local.ReadPipAnswer(text).Resolve(designator)!.Count);
        Assert.Null(Local.ReadPipAnswer("<nope").Resolve(designator));
    }
}

public class EnforcementTests
{
    [Fact]
    public void Every_row_of_the_table_is_enforced_deny_biased()
    {
        JNode table = JNode.Parse(File.ReadAllText(Path.Combine(Support.RepoRoot(), "src", "test", "resources", "corpus", "enforcement.json")))!;
        JNode cases = table.Get("cases")!;
        Assert.Equal(7, cases.Items.Count);
        var wrong = new List<string>();
        for (int index = 0; index < cases.Items.Count; index++)
        {
            JNode one = cases.Items[index];
            string decision = one.Get("decision")!.Text;
            string status = decision == "Indeterminate"
                ? "urn:oasis:names:tc:xacml:1.0:status:missing-attribute"
                : Names.StatusOk;
            var response = new EngineResponse(DecisionOf(decision), Obligations(one.Get("obligations")), new List<EngineObligation>(), status);
            Outcome got = Authzen.DecideOutcome(response, null, false);
            if (got.Decision != one.Get("deny-biased")!.Bool)
            {
                wrong.Add("case " + index + ": allowed " + got.Decision);
            }
        }
        Assert.Empty(wrong);
    }

    [Fact]
    public void Only_a_processing_or_syntax_error_is_a_fault()
    {
        Outcome missing = Authzen.DecideOutcome(Indeterminate("urn:oasis:names:tc:xacml:1.0:status:missing-attribute"), null, false);
        Assert.False(missing.Decision);
        Assert.False(missing.Fault);
        foreach (string status in new[]
        {
            "urn:oasis:names:tc:xacml:1.0:status:processing-error",
            "urn:oasis:names:tc:xacml:1.0:status:syntax-error",
        })
        {
            Outcome got = Authzen.DecideOutcome(Indeterminate(status), null, false);
            Assert.False(got.Decision);
            Assert.True(got.Fault);
        }
    }

    static EngineResponse Indeterminate(string status) =>
        new(EngineDecision.Indeterminate, new List<EngineObligation>(), new List<EngineObligation>(), status);

    static EngineDecision DecisionOf(string name) => name switch
    {
        "Permit" => EngineDecision.Permit,
        "Deny" => EngineDecision.Deny,
        "NotApplicable" => EngineDecision.NotApplicable,
        _ => EngineDecision.Indeterminate,
    };

    static List<EngineObligation> Obligations(JNode? listed)
    {
        if (listed is not { IsArray: true })
        {
            return new List<EngineObligation>();
        }
        return listed.Items.Select(item => new EngineObligation(item.Text, new List<Assignment>())).ToList();
    }
}

public class TlsTests
{
    [Fact]
    public void A_real_trust_anchor_is_taken_and_two_are_too()
    {
        string root = File.ReadAllText(Data("isrg-root-x1.pem"));
        string other = File.ReadAllText(Data("isrg-root-x2.pem"));
        Pep.Create(Config(root)).Close();
        Pep.Create(Config(root + "\n" + other)).Close();
        Pep.Create(Config(root + "\n" + root)).Close();
        Pep.Create(Config("")).Close();
    }

    [Fact]
    public void What_is_not_a_certificate_is_refused_before_anything_is_dialled()
    {
        PepException plain = Assert.Throws<PepException>(() => Pep.Create(Config("not a certificate")));
        Assert.Contains("tlsCa", plain.Message);
        string broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        PepException pem = Assert.Throws<PepException>(() => Pep.Create(Config(broken)));
        Assert.Contains("tlsCa", pem.Message);
    }

    static string Data(string name) => Path.Combine(Support.RepoRoot(), "tests", "data", name);

    static PepConfig Config(string ca)
    {
        var config = new PepConfig("pep-tls", Mode.Central, Support.KeyFile("tls"), "https://pdp.invalid", "app")
        {
            TlsCa = ca,
        };
        return config;
    }

}

public class FunctionTests
{
    [Fact]
    public void Identifiers_resolve_with_their_versions()
    {
        Func? equal = Functions.Lookup("urn:oasis:names:tc:xacml:1.0:function:string-equal");
        Assert.NotNull(equal);
        Assert.Equal(FuncKind.Equal, equal!.Kind);
        Assert.Equal(DataType.String, equal.Type);
        Func? duration = Functions.Lookup("urn:oasis:names:tc:xacml:3.0:function:dayTimeDuration-equal");
        Assert.NotNull(duration);
        Assert.Equal(FuncKind.Equal, duration!.Kind);
        Assert.Null(Functions.Lookup("urn:oasis:names:tc:xacml:1.0:function:dayTimeDuration-equal"));
        Assert.Null(Functions.Lookup("urn:oasis:names:tc:xacml:1.0:function:boolean-greater-than"));
        Func? fromTime = Functions.Lookup("urn:oasis:names:tc:xacml:3.0:function:string-from-dateTime");
        Assert.Equal(FuncKind.StringFrom, fromTime!.Kind);
        Assert.Equal(DataType.DateTime, fromTime.Type);
        Func? toTime = Functions.Lookup("urn:oasis:names:tc:xacml:3.0:function:dateTime-from-string");
        Assert.Equal(FuncKind.FromString, toTime!.Kind);
        Assert.Equal(DataType.DateTime, toTime.Type);
        Assert.Equal(FuncKind.RegexpMatch, Functions.Lookup("urn:oasis:names:tc:xacml:2.0:function:ipAddress-regexp-match")!.Kind);
        Assert.Null(Functions.Lookup("urn:oasis:names:tc:xacml:1.0:function:no-such-thing"));
    }

    [Fact]
    public void Primitives_insist_on_one_value()
    {
        Bag two = Bag.FromList(DataType.Integer, new List<Value> { new IntVal(1), new IntVal(2) });
        Bag one = Bag.One(DataType.Integer, new IntVal(1));
        Assert.Throws<Indet>(() => Functions.Call(new Func(FuncKind.Equal, DataType.Integer), new List<Bag> { one, two }));
        Assert.Throws<Indet>(() => Functions.Call(new Func(FuncKind.IntegerDivide), new List<Bag> { one, Bag.One(DataType.Integer, new IntVal(0)) }));
        Bag max = Bag.One(DataType.Integer, new IntVal(Values.I128Max));
        Assert.Throws<Indet>(() => Functions.Call(new Func(FuncKind.IntegerArith, arith: Arith.Add), new List<Bag> { max, one }));
    }
}

public class ValueTests
{
    [Fact]
    public void Canonical_forms()
    {
        Assert.Equal("1.0", RoundTrip(DataType.Double, "1"));
        Assert.Equal("-INF", RoundTrip(DataType.Double, "-INF"));
        Assert.Equal("1.5e-7", RoundTrip(DataType.Double, "1.5e-7"));
        Assert.Equal("P1DT2H0M0S", RoundTrip(DataType.DayTimeDuration, "P1DT2H"));
        Assert.Equal("-P1Y2M", RoundTrip(DataType.YearMonthDuration, "-P14M"));
        Assert.Equal("2002-03-22T08:23:47-05:00", RoundTrip(DataType.DateTime, "2002-03-22T08:23:47-05:00"));
        Assert.Equal("08:23:47.5Z", RoundTrip(DataType.Time, "08:23:47.5Z"));
        Assert.Equal("0FB7", RoundTrip(DataType.HexBinary, "0fb7"));
        Assert.Equal("Zm9vYmE=", RoundTrip(DataType.Base64Binary, "Zm9v\nYmE="));
        Assert.Equal("CN=Bob,O=Acme", RoundTrip(DataType.X500Name, "cn=Bob, o=Acme"));
        Assert.Equal("Bob@example.com", RoundTrip(DataType.Rfc822Name, "Bob@EXAMPLE.com"));
    }

    [Fact]
    public void Rejects_bad_lexical_forms()
    {
        Assert.Null(Values.Parse(DataType.Integer, "1.0"));
        Assert.Null(Values.Parse(DataType.Double, "1e"));
        Assert.Null(Values.Parse(DataType.Date, "2002-13-01"));
        Assert.Null(Values.Parse(DataType.DayTimeDuration, "P1DT"));
        Assert.Null(Values.Parse(DataType.DayTimeDuration, "PT"));
        Assert.Null(Values.Parse(DataType.YearMonthDuration, "P"));
        Assert.Null(Values.Parse(DataType.Boolean, "yes"));
        Assert.Null(Values.Parse(DataType.Base64Binary, "abc"));
        Assert.Null(Values.Parse(DataType.HexBinary, "abc"));
        Assert.Null(Values.Parse(DataType.Rfc822Name, "@x"));
    }

    [Fact]
    public void Equality_rules()
    {
        Value nan = Values.Parse(DataType.Double, "NaN")!;
        Assert.True(Values.Equal(nan, nan));
        Value a = Values.Parse(DataType.DateTime, "2002-03-22T08:23:47")!;
        Value b = Values.Parse(DataType.DateTime, "2002-03-22T08:23:47Z")!;
        Assert.Null(Values.Compare(a, b));
        Assert.False(Values.Equal(a, b));
        Value x = Values.Parse(DataType.X500Name, "CN=Bob,O=Acme")!;
        Value y = Values.Parse(DataType.X500Name, "cn=bob, o=ACME")!;
        Assert.True(Values.Equal(x, y));
    }

    [Fact]
    public void Calendar_round_trip_and_month_clamp()
    {
        foreach (int days in new[] { -800_000, -1, 0, 1, 19_000, 2_000_000 })
        {
            (int y, int m, int d) = Values.CivilFromDays(days);
            Assert.Equal(days, Values.DaysFromCivil(y, m, d));
        }
        TemporalVal jan31 = (TemporalVal)Values.Parse(DataType.Date, "2024-01-31")!;
        Temporal feb = Values.AddMonths(jan31.Temporal, 1)!;
        Assert.Equal(2024, feb.Year);
        Assert.Equal(2, feb.Month);
        Assert.Equal(29, feb.Day);
    }

    [Fact]
    public void Js_numbers()
    {
        Assert.Equal("1", Values.JsNumber(1.0));
        Assert.Equal("1e+21", Values.JsNumber(1e21));
        Assert.Equal("100000000000000000000", Values.JsNumber(1e20));
        Assert.Equal("0.000001", Values.JsNumber(0.000001));
        Assert.Equal("-0.25", Values.JsNumber(-0.25));
    }

    static string? RoundTrip(DataType kind, string text)
    {
        Value? parsed = Values.Parse(kind, text);
        return parsed is null ? null : Values.Write(kind, parsed);
    }
}

public class XsdRegexTests
{
    [Fact]
    public void Anchored_and_translated()
    {
        System.Text.RegularExpressions.Regex re = XsdRegex.Compile("bc")!;
        Assert.Matches(re, "bc");
        Assert.DoesNotMatch(re, "abcd");
        Assert.DoesNotMatch(XsdRegex.Compile("a|b")!, "ab");
        Assert.Matches(XsdRegex.Compile(@"\i\c*")!, "x-1");
        Assert.Null(XsdRegex.Compile("[a-z-[aeiou]]"));
    }

    [Fact]
    public void A_trailing_newline_is_not_the_end()
    {
        System.Text.RegularExpressions.Regex re = XsdRegex.Compile("bc")!;
        Assert.DoesNotMatch(re, "bc\n");
        Assert.DoesNotMatch(XsdRegex.Compile("a|bc")!, "bc\n");
    }

    [Fact]
    public void Digit_and_word_classes_are_unicode()
    {
        // ARABIC-INDIC DIGIT THREE and LATIN SMALL LETTER E WITH ACUTE.
        Assert.Matches(XsdRegex.Compile(@"\d+")!, "12\u0663");
        Assert.Matches(XsdRegex.Compile(@"\w+")!, "caf\u00e9");
        Assert.DoesNotMatch(XsdRegex.Compile(@"\w+")!, "a b");
    }

    [Fact]
    public void A_backreference_or_lookaround_is_refused()
    {
        Assert.Null(XsdRegex.Compile(@"(a)\1"));
        Assert.Null(XsdRegex.Compile("a(?=b)"));
        Assert.Null(XsdRegex.Compile("(?<!a)b"));
    }

    [Fact]
    public void A_refused_pattern_is_an_indeterminate_processing_error()
    {
        var func = new Func(FuncKind.RegexpMatch, DataType.String, patternKind: PatternKind.Dynamic);
        var args = new List<Bag>
        {
            Bag.One(DataType.String, new StrVal(@"(a)\1")),
            Bag.One(DataType.String, new StrVal("aa")),
        };
        Indet refused = Assert.Throws<Indet>(() => Functions.Call(func, args));
        Assert.Equal(StatusCode.ProcessingError, refused.Status);
    }
}

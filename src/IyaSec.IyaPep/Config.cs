// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.IyaPep;

/// <summary>The pep section of a library's configuration. JSON members are camelCase.</summary>
public sealed class PepConfig
{
    public const string DefaultClientId = "sts-remote-pep";
    public const long DefaultPollIntervalMs = 15_000;
    public const long DefaultFallbackPollMs = 300_000;
    public const long DefaultHeartbeatIntervalMs = 30_000;
    public const long DefaultTimeoutMs = 10_000;
    public const long MaxPermitCacheMs = 60_000;
    public const long DefaultPermitCacheMaxEntries = 10_000;
    public const long MaxPermitCacheMaxEntries = 1_000_000;

    static readonly HashSet<string> Known = new(StringComparer.Ordinal)
    {
        "name", "mode", "assertionKey", "clientId", "pdpUrl", "application",
        "pollIntervalMs", "fallbackPollMs", "heartbeatIntervalMs", "decisionRecords",
        "permitCacheMs", "permitCacheMaxEntries", "signals", "supportedObligations", "tlsCa", "timeoutMs",
    };

    public string Name { get; set; }
    public Mode Mode { get; set; }
    public string AssertionKey { get; set; }
    public string ClientId { get; set; } = DefaultClientId;
    public string PdpUrl { get; set; }
    public string Application { get; set; }
    public long PollIntervalMs { get; set; } = DefaultPollIntervalMs;
    public long FallbackPollMs { get; set; } = DefaultFallbackPollMs;
    public long HeartbeatIntervalMs { get; set; } = DefaultHeartbeatIntervalMs;
    public bool DecisionRecords { get; set; } = true;
    public long PermitCacheMs { get; set; }
    /// <summary>The most Permits the central-mode cache holds; the least recently used goes first.</summary>
    public long PermitCacheMaxEntries { get; set; } = DefaultPermitCacheMaxEntries;
    public bool Signals { get; set; }
    public List<string> SupportedObligations { get; set; } = new();
    public string TlsCa { get; set; } = "";
    public long TimeoutMs { get; set; } = DefaultTimeoutMs;

    public PepConfig(string? name, Mode? mode, string? assertionKey, string? pdpUrl, string? application)
    {
        Name = name ?? "";
        Mode = mode ?? Mode.Local;
        AssertionKey = assertionKey ?? "";
        PdpUrl = pdpUrl ?? "";
        Application = application ?? "";
    }

    public static PepConfig FromJson(string json, string? defaultPdpUrl = "", string? defaultApplication = "")
    {
        JNode? node = JNode.Parse(json);
        if (node is null || !node.IsObject)
        {
            throw new PepException("config", "pep must be an object");
        }
        return FromJson(node, defaultPdpUrl, defaultApplication);
    }

    public static PepConfig FromJson(System.Text.Json.JsonElement section, string? defaultPdpUrl = "", string? defaultApplication = "") =>
        FromJson(JNode.FromElement(section), defaultPdpUrl, defaultApplication);

    public static PepConfig FromJson(JNode section, string? defaultPdpUrl = "", string? defaultApplication = "")
    {
        if (!section.IsObject)
        {
            throw new PepException("config", "pep must be an object");
        }
        foreach (string key in section.Keys)
        {
            if (!Known.Contains(key))
            {
                throw new PepException("config", "pep." + key + " is not a setting");
            }
        }
        Mode mode = Modes.Parse(Text(section, "mode", "local"));
        var config = new PepConfig(
            Text(section, "name", ""),
            mode,
            Text(section, "assertionKey", ""),
            Text(section, "pdpUrl", defaultPdpUrl ?? ""),
            Text(section, "application", defaultApplication ?? ""));
        config.ClientId = Text(section, "clientId", DefaultClientId);
        config.PollIntervalMs = Number(section, "pollIntervalMs", DefaultPollIntervalMs);
        config.FallbackPollMs = Number(section, "fallbackPollMs", DefaultFallbackPollMs);
        config.HeartbeatIntervalMs = Number(section, "heartbeatIntervalMs", DefaultHeartbeatIntervalMs);
        config.DecisionRecords = Flag(section, "decisionRecords", true);
        config.PermitCacheMs = Number(section, "permitCacheMs", 0);
        config.PermitCacheMaxEntries = Number(section, "permitCacheMaxEntries", DefaultPermitCacheMaxEntries);
        config.Signals = Flag(section, "signals", false);
        config.SupportedObligations = Obligations(section.Get("supportedObligations"));
        config.TlsCa = Text(section, "tlsCa", "");
        config.TimeoutMs = Number(section, "timeoutMs", DefaultTimeoutMs);
        config.Validate();
        return config;
    }

    public void Validate()
    {
        if (string.IsNullOrEmpty(Name) || Name.Length > 128 || !NameChars(Name))
        {
            throw new PepException("config", "pep.name must be 1 to 128 characters of [A-Za-z0-9._-]");
        }
        if (string.IsNullOrEmpty(AssertionKey))
        {
            throw new PepException("config", "pep.assertionKey must name the PEP's private key file");
        }
        if (string.IsNullOrEmpty(ClientId))
        {
            throw new PepException("config", "pep.clientId must not be empty");
        }
        if (!HttpUrl(PdpUrl))
        {
            throw new PepException("config", "pep.pdpUrl \"" + PdpUrl + "\" is not an http(s) URL without a query");
        }
        if (string.IsNullOrEmpty(Application))
        {
            throw new PepException("config", "pep.application must name the application the PEP is bound to");
        }
        CheckInterval("pollIntervalMs", PollIntervalMs, 1000);
        CheckInterval("fallbackPollMs", FallbackPollMs, 1000);
        CheckInterval("heartbeatIntervalMs", HeartbeatIntervalMs, 1000);
        CheckInterval("timeoutMs", TimeoutMs, 100);
        if (PermitCacheMs > MaxPermitCacheMs)
        {
            throw new PepException("config", "pep.permitCacheMs must be at most " + MaxPermitCacheMs);
        }
        if (PermitCacheMaxEntries < 1 || PermitCacheMaxEntries > MaxPermitCacheMaxEntries)
        {
            throw new PepException("config", "pep.permitCacheMaxEntries must be from 1 to " + MaxPermitCacheMaxEntries);
        }
        if (PermitCacheMs > 0 && Mode == Mode.Local)
        {
            throw new PepException("config", "pep.permitCacheMs is for central mode; a local PEP decides in process");
        }
    }

    public string Base()
    {
        string url = PdpUrl ?? "";
        while (url.EndsWith('/'))
        {
            url = url[..^1];
        }
        return url;
    }

    public string Realm()
    {
        try
        {
            var uri = new Uri(PdpUrl);
            string[] parts = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length; i++)
            {
                if (parts[i] == "realm")
                {
                    return i + 1 < parts.Length ? parts[i + 1] : "";
                }
            }
            return "";
        }
        catch (Exception)
        {
            return "";
        }
    }

    static void CheckInterval(string key, long value, long minimum)
    {
        if (value < minimum || value > 86_400_000)
        {
            throw new PepException("config", "pep." + key + " must be from " + minimum + " to 86400000");
        }
    }

    static bool NameChars(string name)
    {
        foreach (char c in name)
        {
            bool ok = c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '.' or '_' or '-';
            if (!ok)
            {
                return false;
            }
        }
        return true;
    }

    static bool HttpUrl(string? url)
    {
        if (string.IsNullOrEmpty(url))
        {
            return false;
        }
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? parsed))
        {
            return false;
        }
        if (parsed.Scheme != Uri.UriSchemeHttps && parsed.Scheme != Uri.UriSchemeHttp)
        {
            return false;
        }
        if (string.IsNullOrEmpty(parsed.Host))
        {
            return false;
        }
        if (!string.IsNullOrEmpty(parsed.Query) || !string.IsNullOrEmpty(parsed.Fragment))
        {
            return false;
        }
        return true;
    }

    static string Text(JNode section, string key, string fallback)
    {
        JNode? value = section.Get(key);
        if (value is null || value.IsNull)
        {
            return fallback;
        }
        if (!value.IsText)
        {
            throw new PepException("config", "pep." + key + " must be a string");
        }
        return value.Text;
    }

    static long Number(JNode section, string key, long fallback)
    {
        JNode? value = section.Get(key);
        if (value is null || value.IsNull)
        {
            return fallback;
        }
        // As Rust's as_u64: an integer literal only. 15000.0 and 1.5e4 are
        // refused even where their value is whole, as are negatives and
        // anything past the range.
        if (!value.IsNumber || !value.IsIntegral || value.Int < 0 || value.Int > long.MaxValue)
        {
            throw new PepException("config", "pep." + key + " must be a non-negative integer");
        }
        return (long)value.Int;
    }

    static bool Flag(JNode section, string key, bool fallback)
    {
        JNode? value = section.Get(key);
        if (value is null || value.IsNull)
        {
            return fallback;
        }
        if (!value.IsBool)
        {
            throw new PepException("config", "pep." + key + " must be true or false");
        }
        return value.Bool;
    }

    static List<string> Obligations(JNode? value)
    {
        if (value is null || value.IsNull)
        {
            return new List<string>();
        }
        if (!value.IsArray)
        {
            throw new PepException("config", "pep.supportedObligations must be an array");
        }
        var output = new List<string>();
        foreach (JNode item in value.Items)
        {
            if (!item.IsText)
            {
                throw new PepException("config", "pep.supportedObligations must be strings");
            }
            output.Add(item.Text);
        }
        return output;
    }
}

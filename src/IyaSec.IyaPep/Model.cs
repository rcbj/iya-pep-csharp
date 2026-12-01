// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.IyaPep;

public sealed class PepException : Exception
{
    public string Code { get; }
    public string Detail { get; }

    public PepException(string code, string detail) : base(code + ": " + detail)
    {
        Code = code;
        Detail = detail;
    }
}

public enum Mode
{
    Central,
    Local,
}

public static class Modes
{
    public static string AsString(this Mode mode) => mode == Mode.Central ? "central" : "local";

    public static Mode Parse(string text)
    {
        if (text == "central")
        {
            return Mode.Central;
        }
        if (text == "local")
        {
            return Mode.Local;
        }
        throw new PepException("config", "pep.mode is \"" + text + "\"; it must be central or local");
    }
}

public enum EventStream
{
    None,
    Requested,
    Excluded,
    Down,
}

public static class EventStreams
{
    public static string AsString(this EventStream state) => state switch
    {
        EventStream.Requested => "requested",
        EventStream.Excluded => "excluded",
        EventStream.Down => "down",
        _ => "none",
    };
}

public sealed class Subject
{
    public string Kind { get; set; } = "";
    public string Id { get; set; } = "";
    public JNode Properties { get; set; } = JNode.Object();

    public static Subject User(string? subjectId, JNode? properties = null)
    {
        var subject = new Subject
        {
            Kind = "user",
            Id = subjectId ?? "",
        };
        if (properties is not null)
        {
            subject.Properties = properties;
        }
        return subject;
    }
}

public sealed class Access
{
    public string Action { get; set; }
    public string ResourceType { get; set; }
    public string ResourceId { get; set; }
    public JNode ActionProperties { get; set; } = JNode.Object();
    public JNode ResourceProperties { get; set; } = JNode.Object();
    public JNode Context { get; set; } = JNode.Object();

    public Access(string? action = "", string? resourceType = "", string? resourceId = "")
    {
        Action = action ?? "";
        ResourceType = resourceType ?? "";
        ResourceId = resourceId ?? "";
    }

    public static Access Of(string? action, string? resourceType, string? resourceId) =>
        new(action, resourceType, resourceId);
}

public sealed class Obligation
{
    public string Id { get; }
    public string Kind { get; }
    public JNode Properties { get; }

    public Obligation(string? id, string? kind, JNode? properties)
    {
        Id = id ?? "";
        Kind = kind ?? "";
        Properties = properties ?? JNode.Object();
    }

    public override bool Equals(object? obj) =>
        obj is Obligation other && Id == other.Id && Kind == other.Kind && Properties.Dump() == other.Properties.Dump();

    public override int GetHashCode() => HashCode.Combine(Id, Kind, Properties.Dump());

    public override string ToString() =>
        "Obligation{id=" + Id + ", kind=" + Kind + ", properties=" + Properties.Dump() + "}";

    public Obligation Copy() => new(Id, Kind, Properties.Copy());
}

public enum DecisionKind
{
    Permit,
    Deny,
    Unavailable,
}

public sealed class Decision
{
    public DecisionKind Kind { get; }
    public string Why { get; }
    readonly List<Obligation> _obligations;
    readonly List<Obligation> _advice;

    Decision(DecisionKind kind, string? why, List<Obligation> obligations, List<Obligation> advice)
    {
        Kind = kind;
        Why = why ?? "";
        _obligations = obligations;
        _advice = advice;
    }

    public static Decision Permit(IEnumerable<Obligation>? obligations, IEnumerable<Obligation>? advice) =>
        new(DecisionKind.Permit, "", obligations?.ToList() ?? new List<Obligation>(), advice?.ToList() ?? new List<Obligation>());

    public static Decision Deny(string why) => new(DecisionKind.Deny, why, new List<Obligation>(), new List<Obligation>());

    public static Decision Unavailable(string why) =>
        new(DecisionKind.Unavailable, why, new List<Obligation>(), new List<Obligation>());

    public IReadOnlyList<Obligation> Obligations => _obligations;

    public IReadOnlyList<Obligation> Advice => _advice;

    public bool IsPermit => Kind == DecisionKind.Permit;

    public int HttpStatus => IsPermit ? 200 : 403;

    public Decision Copy()
    {
        if (Kind != DecisionKind.Permit)
        {
            return this;
        }
        return Permit(_obligations.Select(item => item.Copy()), _advice.Select(item => item.Copy()));
    }

    public override int GetHashCode() =>
        HashCode.Combine(Kind, Why, string.Join("|", _obligations), string.Join("|", _advice));

    public override bool Equals(object? obj) =>
        obj is Decision other
        && Kind == other.Kind
        && Why == other.Why
        && _obligations.SequenceEqual(other._obligations)
        && _advice.SequenceEqual(other._advice);

    public override string ToString()
    {
        if (Kind == DecisionKind.Permit)
        {
            return "Permit{obligations=" + string.Join(", ", _obligations) + ", advice=" + string.Join(", ", _advice) + "}";
        }
        return Kind.ToString().ToUpperInvariant() + "{why=" + Why + "}";
    }
}

public sealed class Status
{
    public string Name { get; set; } = "";
    public Mode Mode { get; set; } = Mode.Local;
    public string Application { get; set; } = "";
    public bool Registered { get; set; }
    public bool Running { get; set; }
    public bool HoldsPolicy { get; set; }
    public int PolicyCount { get; set; }
    public string SyncToken { get; set; } = "";
    /// <summary>
    /// <c>local</c>: the highest policy revision held (iya-sts #2352), the
    /// revision of the last set installed or told on a 304. Null while none is
    /// held or the service sends no revisions.
    /// </summary>
    public long? PolicyRevision { get; set; }
    public long Decisions { get; set; }
    public long Allowed { get; set; }
    public long Refused { get; set; }
    public long Unavailable { get; set; }
    public long Undischargeable { get; set; }
    public int RecordsQueued { get; set; }
    public string KeyThumbprint { get; set; } = "";
    public string LastError { get; set; } = "";
    public string PdpUrl { get; set; } = "";
    public int ProtocolVersion { get; set; }
    public EventStream EventStream { get; set; } = EventStream.None;
    public long? Uptime { get; set; }
    public long? SincePolicyUpdate { get; set; }
    public long? SinceLastPull { get; set; }
    public long? UntilNextPull { get; set; }
    public long? SinceLastHeartbeat { get; set; }
    public long? UntilNextHeartbeat { get; set; }
    public long? SinceLastEvent { get; set; }
    public string CatalogueToken { get; set; } = "";
    public int CatalogueSubjectProperties { get; set; }
    public long Pulls { get; set; }
    public long PullsChanged { get; set; }
    public long PullFailures { get; set; }
    /// <summary>
    /// <c>local</c>: pulls the service deferred with 503
    /// <c>temporarily_unavailable</c> while it numbered a change. Not
    /// failures: the held set is kept and the pull is retried after
    /// <c>Retry-After</c>, never later than the next poll.
    /// </summary>
    public long PullsDeferred { get; set; }
    /// <summary>
    /// <c>local</c>: pulled policy sets not installed because they were older
    /// than the one held (a lower revision, the same revision under another
    /// sync token, or a document at a lower revision).
    /// </summary>
    public long PolicySetsRefused { get; set; }
    public long Heartbeats { get; set; }
    public long HeartbeatFailures { get; set; }
    public long Registrations { get; set; }
    public long EventsReceived { get; set; }
    public long EventsIgnored { get; set; }
    public long RecordsShipped { get; set; }
    public long RecordsDropped { get; set; }
    public int PermitCacheEntries { get; set; }
    public long PermitCacheHits { get; set; }
    public long MeanDecisionMicros { get; set; }
    public long MaxDecisionMicros { get; set; }
}

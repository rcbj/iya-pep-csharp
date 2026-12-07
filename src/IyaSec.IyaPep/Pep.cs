// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Text.Json;
using IyaSec.IyaPep.Engine;

namespace IyaSec.IyaPep;

/// <summary>The embedded PEP: its lifecycle, the control plane, and decide.</summary>
public sealed class Pep
{
    public const int ProtocolVersion = 1;
    public const string PoliciesChangedEvent = "urn:iya:sts:secevent:event-type:pep-policies-changed";

    const long RecordsNs = 5_000_000_000;
    const long KeyCheckNs = 30_000_000_000;
    const long TickNs = 1_000_000_000;
    const long RegisterFirstNs = 2_000_000_000;

    readonly PepConfig _config;
    readonly Credential _credential;
    readonly Records _records;
    readonly Counters _counters = new();
    readonly object _flags = new();
    readonly object _timingLock = new();
    readonly Timing _timing = new();
    readonly object _problemsLock = new();
    readonly SortedDictionary<string, string> _problems = new(StringComparer.Ordinal);
    readonly object _streamLock = new();
    readonly object _wake = new();
    readonly PermitCache _permits;
    readonly object _rootsLock = new();
    readonly object _identityLock = new();
    readonly object _heldLock = new();
    readonly object _workerLock = new();
    // Serialises every pull (the worker's and PullNow's), so that a slower,
    // older answer can never replace a newer policy.
    readonly object _pullLock = new();
    // When a pull was deferred by a 503 with Retry-After: the MonoNs() of the
    // retry, which the worker takes if it is sooner than its next poll. Zero
    // when none is asked for. Read and cleared with Interlocked.
    long _retryAt;

    bool _registered;
    bool _serviceFailing;
    EventStream _eventStream;
    bool _wakePull;
    string _catalogueToken = "";
    HashSet<string> _subjectRoots = new(StringComparer.Ordinal);
    string _identity = "";
    Held? _held;
    Worker? _worker;

    Pep(PepConfig config, Credential credential)
    {
        _config = config;
        _credential = credential;
        _records = new Records(SigningKey.RandomId());
        _permits = new PermitCache(config.PermitCacheMaxEntries, config.PermitCacheMs);
        _eventStream = config.Signals ? EventStream.Down : EventStream.None;
    }

    public static Pep Create(PepConfig? config)
    {
        if (config is null)
        {
            throw new PepException("config", "pep must be an object");
        }
        config.Validate();
        Http client = Http.Create(config.TlsCa, config.TimeoutMs / 1000.0);
        return new Pep(config, Credential.Create(config, client));
    }

    public PepConfig Config() => _config;

    public string KeyThumbprint() => _credential.Thumbprint();

    public bool ReloadKey() => _credential.ReloadKey();

    public void Start()
    {
        lock (_workerLock)
        {
            if (_worker is not null)
            {
                return;
            }
            lock (_timingLock)
            {
                _timing.Started = MonoNs();
            }
            Register();
            Pull();
            var worker = new Worker();
            var thread = new Thread(() => Run(worker))
            {
                IsBackground = true,
                Name = "iya-pep " + _config.Name,
            };
            try
            {
                thread.Start();
            }
            catch (Exception error)
            {
                throw new PepException("config", "the PEP's thread could not start: " + error.Message);
            }
            worker.Thread = thread;
            _worker = worker;
        }
    }

    public void Stop()
    {
        // The stop is sent to THIS worker's own flag, never to a shared one:
        // a Start that runs between the hand-over below and the signal starts
        // a new worker with a flag of its own, and cannot un-stop this one.
        Worker? worker;
        lock (_workerLock)
        {
            worker = _worker;
            _worker = null;
        }
        if (worker is null)
        {
            return;
        }
        lock (_wake)
        {
            worker.StopAsked = true;
            Monitor.PulseAll(_wake);
        }
        if (worker.Thread is not null && worker.Thread != Thread.CurrentThread)
        {
            worker.Thread.Join();
        }
    }

    public void Close() => Stop();

    /// <summary>
    /// <see cref="Start"/>, off the caller's thread: registration and the
    /// first pull are network calls. A token cancelled before the work begins
    /// throws <see cref="OperationCanceledException"/> and starts nothing.
    /// </summary>
    public Task StartAsync(CancellationToken cancel = default)
    {
        if (cancel.IsCancellationRequested)
        {
            return Task.FromCanceled(cancel);
        }
        return Task.Run(Start, cancel);
    }

    /// <summary>
    /// <see cref="Stop"/>, off the caller's thread: the PEP's thread ships its
    /// last decision records before it ends. Cancelling stops the WAIT, not
    /// the stop: the thread is told to end either way and finishes on its own.
    /// </summary>
    public Task StopAsync(CancellationToken cancel = default)
    {
        Task stopping = Task.Run(Stop);
        return cancel.CanBeCanceled ? stopping.WaitAsync(cancel) : stopping;
    }

    public Decision Decide(Subject subject, Access access)
    {
        long began = MonoNs();
        Decision decision = Guarded(
            () => _config.Mode == Mode.Central ? DecideCentral(subject, access) : DecideLocal(subject, access),
            why => Note("decide", why));
        return Counted(began, decision);
    }

    /// <summary>
    /// <see cref="Decide"/> without blocking the caller: in <c>central</c>
    /// mode the token request and the evaluation are awaited HTTP calls, and
    /// in <c>local</c> mode (which may ask the PIP) the decision runs on the
    /// thread pool. It never fails: every failure is Unavailable, as for
    /// <see cref="Decide"/>. The one exception is <paramref name="cancel"/>:
    /// a cancelled caller gets <see cref="OperationCanceledException"/>, and
    /// nothing is counted.
    /// </summary>
    public async Task<Decision> DecideAsync(Subject subject, Access access, CancellationToken cancel = default)
    {
        cancel.ThrowIfCancellationRequested();
        long began = MonoNs();
        Decision decision = await GuardedAsync(
            () => _config.Mode == Mode.Central
                ? DecideCentralAsync(subject, access, cancel)
                : Task.Run(() => DecideLocal(subject, access), cancel),
            why => Note("decide", why),
            cancel).ConfigureAwait(false);
        return Counted(began, decision);
    }

    Decision Counted(long began, Decision decision)
    {
        long micros = (MonoNs() - began) / 1_000;
        if (micros < 0)
        {
            micros = long.MaxValue;
        }
        _counters.AddMicros(micros);
        _counters.Inc("decisions");
        if (decision.Kind == DecisionKind.Permit)
        {
            _counters.Inc("allowed");
        }
        else if (decision.Kind == DecisionKind.Deny)
        {
            _counters.Inc("refused");
        }
        else
        {
            _counters.Inc("unavailable");
        }
        return decision;
    }

    public bool OnPolicyEvent(JsonElement payload) => OnPolicyEvent(JNode.FromElement(payload));

    public bool OnPolicyEvent(JNode? payload)
    {
        if (payload is { IsObject: true })
        {
            JNode? pep = payload.Get("pep");
            if (pep is { IsText: true } && pep.Text != _config.Name)
            {
                _counters.Inc("events_ignored");
                return false;
            }
        }
        _counters.Inc("events_received");
        lock (_timingLock)
        {
            _timing.LastEvent = MonoNs();
        }
        ClearPermits();
        lock (_wake)
        {
            _wakePull = true;
            Monitor.PulseAll(_wake);
        }
        return true;
    }

    public void SetEventStream(EventStream? state)
    {
        lock (_streamLock)
        {
            _eventStream = state ?? EventStream.None;
        }
    }

    public void PullNow() => PullCounted();

    public Status Status()
    {
        bool running;
        lock (_workerLock)
        {
            running = _worker is not null;
        }
        Held? current;
        lock (_heldLock)
        {
            current = _held;
        }
        bool holdsPolicy = current is not null;
        int policyCount = current is null ? 0 : current.Policies.Size;
        string syncToken = current is null ? "" : current.PolicyToken;
        long? policyRevision = current?.Revision;
        string catalogue;
        int catalogueProperties;
        if (current is not null)
        {
            catalogue = current.CatalogueToken;
            var roots = new HashSet<string>(StringComparer.Ordinal);
            foreach (Row row in current.Catalogue.Rows)
            {
                if (row.Object == "subject")
                {
                    roots.Add(Bodies.RootOf(row.Property));
                }
            }
            catalogueProperties = roots.Count;
        }
        else
        {
            lock (_rootsLock)
            {
                catalogue = _catalogueToken;
                catalogueProperties = _subjectRoots.Count;
            }
        }
        long decisions = _counters.Get("decisions");
        (int shipped, int dropped) = _records.Counts();
        var status = new Status
        {
            Name = _config.Name,
            Mode = _config.Mode,
            Application = _config.Application,
        };
        lock (_flags)
        {
            status.Registered = _registered;
        }
        status.Running = running;
        status.HoldsPolicy = holdsPolicy;
        status.PolicyCount = policyCount;
        status.SyncToken = syncToken;
        status.PolicyRevision = policyRevision;
        status.Decisions = decisions;
        status.Allowed = _counters.Get("allowed");
        status.Refused = _counters.Get("refused");
        status.Unavailable = _counters.Get("unavailable");
        status.Undischargeable = _counters.Get("undischargeable");
        status.RecordsQueued = _records.Queued();
        status.KeyThumbprint = _credential.Thumbprint();
        lock (_problemsLock)
        {
            status.LastError = string.Join("; ", _problems.Values);
        }
        status.PdpUrl = _config.Base();
        status.ProtocolVersion = ProtocolVersion;
        lock (_streamLock)
        {
            status.EventStream = _eventStream;
        }
        long now = MonoNs();
        lock (_timingLock)
        {
            status.Uptime = Since(_timing.Started, now);
            status.SincePolicyUpdate = Since(_timing.LastChange, now);
            status.SinceLastPull = Since(_timing.LastPull, now);
            status.UntilNextPull = running ? Until(_timing.NextPull, now) : null;
            status.SinceLastHeartbeat = Since(_timing.LastHeartbeat, now);
            status.UntilNextHeartbeat = running ? Until(_timing.NextHeartbeat, now) : null;
            status.SinceLastEvent = Since(_timing.LastEvent, now);
        }
        status.CatalogueToken = catalogue;
        status.CatalogueSubjectProperties = catalogueProperties;
        status.Pulls = _counters.Get("pulls");
        status.PullsChanged = _counters.Get("pulls_changed");
        status.PullFailures = _counters.Get("pull_failures");
        status.PullsDeferred = _counters.Get("pulls_deferred");
        status.PolicySetsRefused = _counters.Get("policy_sets_refused");
        status.Heartbeats = _counters.Get("heartbeats");
        status.HeartbeatFailures = _counters.Get("heartbeat_failures");
        status.Registrations = _counters.Get("registrations");
        status.EventsReceived = _counters.Get("events_received");
        status.EventsIgnored = _counters.Get("events_ignored");
        status.RecordsShipped = shipped;
        status.RecordsDropped = dropped;
        status.PermitCacheEntries = _permits.Count;
        status.PermitCacheHits = _counters.Get("permit_cache_hits");
        long total = _counters.Get("decision_micros_total");
        status.MeanDecisionMicros = decisions == 0 ? 0 : total / decisions;
        status.MaxDecisionMicros = _counters.Get("decision_micros_max");
        return status;
    }

    public static Decision Guarded(Func<Decision> decide, Action<string> note)
    {
        try
        {
            return decide();
        }
        catch (Exception thrown)
        {
            string what = thrown.Message;
            if (string.IsNullOrEmpty(what))
            {
                what = "a panic";
            }
            string why = "the PEP failed while deciding: " + what;
            note(why);
            return Decision.Unavailable(why);
        }
    }

    /// <summary>
    /// <see cref="Guarded"/> for an awaited decision. Anything thrown, on
    /// either side of an await, is Unavailable; only the caller's own
    /// cancellation propagates.
    /// </summary>
    public static async Task<Decision> GuardedAsync(Func<Task<Decision>> decide, Action<string> note,
        CancellationToken cancel = default)
    {
        try
        {
            return await decide().ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception thrown)
        {
            string what = thrown.Message;
            if (string.IsNullOrEmpty(what))
            {
                what = "a panic";
            }
            string why = "the PEP failed while deciding: " + what;
            note(why);
            return Decision.Unavailable(why);
        }
    }

    void Run(Worker me)
    {
        long now = MonoNs();
        long nextHeartbeat = now;
        long nextRecords = now + RecordsNs;
        long nextKey = now + KeyCheckNs;
        long nextRegister = now;
        long registerRetry = RegisterFirstNs;
        long registerRetryMax = Math.Max(_config.HeartbeatIntervalMs * 1_000_000, RegisterFirstNs);
        long nextPull = now + PollPeriodNs();
        while (true)
        {
            bool pullAsked;
            lock (_wake)
            {
                long deadline = MonoNs() + TickNs;
                while (!me.StopAsked && !_wakePull && MonoNs() < deadline)
                {
                    long remain = deadline - MonoNs();
                    if (remain <= 0)
                    {
                        break;
                    }
                    Monitor.Wait(_wake, TimeSpan.FromMilliseconds(remain / 1_000_000.0));
                }
                if (me.StopAsked)
                {
                    break;
                }
                pullAsked = _wakePull;
                _wakePull = false;
            }
            now = MonoNs();
            _permits.Sweep(now);
            if (now >= nextKey)
            {
                nextKey = now + KeyCheckNs;
                try
                {
                    _credential.ReloadKey();
                    Note("key", "");
                }
                catch (PepException error)
                {
                    Note("key", "the assertion key: " + error.Message);
                }
            }
            bool registered;
            lock (_flags)
            {
                registered = _registered;
            }
            if (!registered && now >= nextRegister)
            {
                Register();
                lock (_flags)
                {
                    registered = _registered;
                }
                if (registered)
                {
                    registerRetry = RegisterFirstNs;
                }
                else
                {
                    nextRegister = now + registerRetry;
                    registerRetry = Math.Min(registerRetry * 2, registerRetryMax);
                }
            }
            long period = PollPeriodNs();
            if (nextPull > now + period)
            {
                nextPull = now + period;
            }
            long retry = Interlocked.Exchange(ref _retryAt, 0);
            if (retry != 0 && retry - nextPull < 0)
            {
                nextPull = retry;
            }
            bool pullDue = pullAsked || now >= nextPull;
            if (now >= nextHeartbeat)
            {
                nextHeartbeat = now + _config.HeartbeatIntervalMs * 1_000_000;
                pullDue = Heartbeat() || pullDue;
            }
            if (pullDue)
            {
                nextPull = MonoNs() + PollPeriodNs();
                Pull();
            }
            if (now >= nextRecords)
            {
                nextRecords = now + RecordsNs;
                ShipRecords();
            }
            lock (_timingLock)
            {
                _timing.NextPull = nextPull;
                _timing.NextHeartbeat = nextHeartbeat;
            }
        }
        ShipRecords();
    }

    long PollPeriodNs()
    {
        EventStream state;
        lock (_streamLock)
        {
            state = _eventStream;
        }
        long millis = state == EventStream.Requested ? _config.FallbackPollMs : _config.PollIntervalMs;
        return millis * 1_000_000;
    }

    string Caller()
    {
        lock (_identityLock)
        {
            return string.IsNullOrEmpty(_identity) ? _config.Name : _identity;
        }
    }

    void Note(string area, string problem)
    {
        lock (_problemsLock)
        {
            if (string.IsNullOrEmpty(problem))
            {
                _problems.Remove(area);
            }
            else
            {
                _problems[area] = problem;
            }
        }
    }

    JNode IdentityBody()
    {
        JNode body = JNode.Object();
        body.Set("name", JNode.FromString(_config.Name));
        body.Set("kind", JNode.FromString("embedded"));
        body.Set("application", JNode.FromString(_config.Application));
        body.Set("mode", JNode.FromString(_config.Mode.AsString()));
        body.Set("protocolVersion", JNode.FromInt(ProtocolVersion));
        body.Set("version", JNode.FromString(Http.UserAgent));
        return body;
    }

    void Register()
    {
        string url = _config.Base() + "/xacml/pep/register";
        Answer answer;
        try
        {
            answer = _credential.Call(Audience.Pep, "POST", url, "application/json", new List<Field>(), Body.JsonBody(IdentityBody()));
        }
        catch (PepException error)
        {
            Note("register", "registration: " + error.Message);
            return;
        }
        if (answer.Status == 200 || answer.Status == 201)
        {
            JNode? json = answer.Json();
            if (json is { IsObject: true })
            {
                JNode? identity = json.Get("identity");
                if (identity is { IsText: true } && identity.Text.Length > 0)
                {
                    lock (_identityLock)
                    {
                        _identity = identity.Text;
                    }
                }
            }
            _counters.Inc("registrations");
            lock (_flags)
            {
                _registered = true;
            }
            Note("register", "");
        }
        else
        {
            JNode? json = answer.Json();
            string error = "";
            string description = "";
            if (json is { IsObject: true })
            {
                JNode? errorNode = json.Get("error");
                JNode? descriptionNode = json.Get("error_description");
                if (errorNode is { IsText: true })
                {
                    error = errorNode.Text;
                }
                if (descriptionNode is { IsText: true })
                {
                    description = descriptionNode.Text;
                }
            }
            Note("register", "registration answered " + answer.Status + " " + error + " " + description);
        }
    }

    void ServiceFailed()
    {
        if (_config.Mode == Mode.Central && _config.PermitCacheMs > 0)
        {
            lock (_flags)
            {
                _serviceFailing = true;
            }
            ClearPermits();
        }
    }

    void ClearPermits() => _permits.Clear();

    bool Heartbeat()
    {
        string url = _config.Base() + "/xacml/pep/heartbeat";
        JNode body = IdentityBody();
        lock (_heldLock)
        {
            if (_held is not null)
            {
                body.Set("syncToken", JNode.FromString(_held.PolicyToken));
                body.Set("policyCount", JNode.FromInt(_held.Policies.Size));
                if (_held.Revision is long revision)
                {
                    // Only once the service has sent a revision: an older
                    // service never sees the member, and stays current by
                    // the sync token alone.
                    body.Set("policyRevision", JNode.FromInt(revision));
                }
            }
        }
        body.Set("decisions", JNode.FromInt(_counters.Get("decisions")));
        body.Set("allowed", JNode.FromInt(_counters.Get("allowed")));
        body.Set("refused", JNode.FromInt(_counters.Get("refused") + _counters.Get("unavailable")));
        body.Set("undischargeable", JNode.FromInt(_counters.Get("undischargeable")));
        lock (_streamLock)
        {
            body.Set("policyEvents", JNode.FromString(_eventStream.AsString()));
        }
        Answer answer;
        try
        {
            answer = _credential.Call(Audience.Pep, "POST", url, "application/json", new List<Field>(), Body.JsonBody(body));
        }
        catch (PepException error)
        {
            _counters.Inc("heartbeat_failures");
            ServiceFailed();
            Note("heartbeat", "the heartbeat: " + error.Message);
            return false;
        }
        if (answer.Status == 200)
        {
            _counters.Inc("heartbeats");
            lock (_timingLock)
            {
                _timing.LastHeartbeat = MonoNs();
            }
            Note("heartbeat", "");
            JNode? json = answer.Json();
            return json is { IsObject: true }
                && json.Get("current") is { IsBool: true } current
                && current.Bool is false;
        }
        _counters.Inc("heartbeat_failures");
        if (answer.Status == 404)
        {
            lock (_flags)
            {
                _registered = false;
            }
            return false;
        }
        ServiceFailed();
        Note("heartbeat", "the heartbeat answered " + answer.Status);
        return false;
    }

    enum Pulled { Changed, Unchanged, Deferred }

    Pulled PullResult()
    {
        if (_config.Mode == Mode.Local)
        {
            Held? current;
            lock (_heldLock)
            {
                current = _held;
            }
            IyaSec.IyaPep.PullResult fresh = Local.Pull(_credential, _config.Base(), _config.Name, current);
            if (fresh.Deferred)
            {
                long period = PollPeriodNs();
                long delay = fresh.RetryAfterMs is long ms
                    ? Math.Min(period, Math.Max(TickNs, Math.Min(ms, period / 1_000_000) * 1_000_000))
                    : period;
                Interlocked.Exchange(ref _retryAt, MonoNs() + delay);
                return Pulled.Deferred;
            }
            if (fresh.Refused is not null)
            {
                // Not an error: an older answer (another node a moment
                // behind) is discarded and the held set kept.
                _counters.Inc("policy_sets_refused");
            }
            if (fresh.Held is not null)
            {
                // The revision compare (in Local.Pull, against current) and
                // this install are one step: the set is installed only over
                // the very set it was compared with. _pullLock makes that
                // always so; the check keeps it so if anything else installs.
                // The count of agreeing answers that went back is part of
                // what is held, so it is counted, and a lower floor adopted,
                // in this same step.
                lock (_heldLock)
                {
                    if (!ReferenceEquals(_held, current))
                    {
                        return Pulled.Unchanged;
                    }
                    _held = fresh.Held;
                }
            }
            // Once per state change, not on every poll: when answers start
            // going back to a given revision and token, and when a lower floor
            // is adopted. System.Diagnostics.Trace adds no dependency; a host
            // routes it with a TraceListener.
            if (fresh.RegressionStarted is not null)
            {
                System.Diagnostics.Trace.TraceWarning("iya-pep " + _config.Name + ": " + fresh.RegressionStarted
                    + "; kept until " + Local.RegressionAgreements + " answers in a row agree");
            }
            if (fresh.Adopted is not null)
            {
                System.Diagnostics.Trace.TraceWarning("iya-pep " + _config.Name + ": " + fresh.Adopted);
            }
            return fresh.Changed ? Pulled.Changed : Pulled.Unchanged;
        }
        string token;
        lock (_rootsLock)
        {
            token = _catalogueToken;
        }
        Fresh? freshRoots = Bodies.PullSubjectRoots(_credential, _config.Base(), token);
        if (freshRoots is not null)
        {
            lock (_rootsLock)
            {
                _catalogueToken = freshRoots.Token;
                _subjectRoots = freshRoots.Roots;
            }
        }
        return freshRoots is not null ? Pulled.Changed : Pulled.Unchanged;
    }

    bool PullCounted()
    {
        lock (_pullLock)
        {
            return PullCountedLocked();
        }
    }

    bool PullCountedLocked()
    {
        Pulled pulled;
        try
        {
            pulled = PullResult();
        }
        catch (PepException)
        {
            _counters.Inc("pull_failures");
            throw;
        }
        if (pulled == Pulled.Deferred)
        {
            _counters.Inc("pulls_deferred");
            return false;
        }
        bool changed = pulled == Pulled.Changed;
        long now = MonoNs();
        _counters.Inc("pulls");
        lock (_timingLock)
        {
            _timing.LastPull = now;
            if (changed)
            {
                _counters.Inc("pulls_changed");
                _timing.LastChange = now;
            }
        }
        return changed;
    }

    void Pull()
    {
        try
        {
            PullCounted();
            Note("pull", "");
        }
        catch (PepException error)
        {
            Note("pull", "the pull: " + error.Message);
        }
    }

    void ShipRecords()
    {
        if (_records.Queued() == 0)
        {
            return;
        }
        string url = _config.Base() + "/admin-api/pep-audit";
        try
        {
            _records.Ship(_credential, url);
            Note("records", "");
        }
        catch (PepException error)
        {
            Note("records", "the decision records: " + error.Message);
        }
    }

    Decision DecideCentral(Subject subject, Access access)
    {
        Central asked = PrepareCentral(subject, access);
        if (asked.Cached is not null)
        {
            return asked.Cached;
        }
        Answer answer;
        try
        {
            answer = _credential.Call(Audience.Access, "POST", asked.Url, "application/json", new List<Field>(), Body.JsonBody(asked.Body));
        }
        catch (PepException error)
        {
            ServiceFailed();
            return Decision.Unavailable("the service could not be asked: " + error.Message);
        }
        return AnsweredCentral(asked, answer);
    }

    /// <summary>The same evaluation as <see cref="DecideCentral"/>, with every HTTP call awaited.</summary>
    async Task<Decision> DecideCentralAsync(Subject subject, Access access, CancellationToken cancel)
    {
        Central asked = PrepareCentral(subject, access);
        if (asked.Cached is not null)
        {
            return asked.Cached;
        }
        Answer answer;
        try
        {
            answer = await _credential
                .CallAsync(Audience.Access, "POST", asked.Url, "application/json", new List<Field>(), Body.JsonBody(asked.Body), cancel)
                .ConfigureAwait(false);
        }
        catch (PepException error)
        {
            ServiceFailed();
            return Decision.Unavailable("the service could not be asked: " + error.Message);
        }
        return AnsweredCentral(asked, answer);
    }

    /// <summary>The evaluation body, or a cached Permit that answers it.</summary>
    Central PrepareCentral(Subject subject, Access access)
    {
        HashSet<string> roots;
        lock (_rootsLock)
        {
            roots = new HashSet<string>(_subjectRoots, StringComparer.Ordinal);
        }
        JNode body = Bodies.EvaluationBody(DeclaredOnly(subject, roots), access, _config.Application, _config.SupportedObligations);
        long cacheFor = _config.PermitCacheMs;
        string cacheKey = body.Dump();
        var asked = new Central(body, cacheKey, cacheFor, _config.Base() + "/access/v1/evaluation");
        asked.Generation = _permits.Generation;
        bool failing;
        lock (_flags)
        {
            failing = _serviceFailing;
        }
        if (cacheFor > 0 && !failing)
        {
            Decision? cached = _permits.Get(cacheKey, MonoNs());
            if (cached is not null)
            {
                _counters.Inc("permit_cache_hits");
                asked.Cached = cached;
                return asked;
            }
        }
        return asked;
    }

    /// <summary>The service's answer to an evaluation, as a decision.</summary>
    Decision AnsweredCentral(Central asked, Answer answer)
    {
        long cacheFor = asked.CacheFor;
        string cacheKey = asked.CacheKey;
        JNode? json = answer.Json();
        if (json is not { IsObject: true })
        {
            json = JNode.Object();
        }
        JNode? said = json.Get("decision");
        Decision decision;
        if (answer.Status == 200 && said is { IsBool: true, Bool: true })
        {
            var obligations = new List<Obligation>();
            JNode? context = json.Get("context");
            if (context is { IsObject: true } && context.Get("obligations") is { IsArray: true } listed)
            {
                foreach (JNode item in listed.Items)
                {
                    Obligation? obligation = Bodies.ObligationFrom(item);
                    if (obligation is not null)
                    {
                        obligations.Add(obligation);
                    }
                }
            }
            var advice = new List<Obligation>();
            if (context is { IsObject: true } && context.Get("advice") is { IsArray: true } adviceList)
            {
                foreach (JNode item in adviceList.Items)
                {
                    Obligation? obligation = Bodies.AdviceFrom(item);
                    if (obligation is not null)
                    {
                        advice.Add(obligation);
                    }
                }
            }
            decision = Decision.Permit(obligations, advice);
        }
        else if (answer.Status == 200 && said is { IsBool: true })
        {
            JNode? context = json.Get("context");
            if (context is { IsObject: true } && context.Get("undischargeable_obligations") is { IsArray: true } undischargeable
                && undischargeable.Items.Count > 0)
            {
                _counters.Inc("undischargeable");
            }
            string? why = Reason(json);
            decision = Decision.Deny(why ?? "the service denied the access");
        }
        else if (answer.Status == 400)
        {
            string error = Textual(json, "error");
            if (error.Length == 0)
            {
                error = Textual(json, "code");
            }
            string description = Textual(json, "error_description");
            if (description.Length == 0)
            {
                description = Textual(json, "message");
            }
            decision = Decision.Deny(("the service refused the evaluation: " + error + " " + description).TrimEnd());
        }
        else
        {
            ServiceFailed();
            decision = Decision.Unavailable("the service answered " + answer.Status + " to the evaluation");
        }
        if (decision.Kind != DecisionKind.Unavailable)
        {
            lock (_flags)
            {
                _serviceFailing = false;
            }
        }
        if (cacheFor > 0 && decision.IsPermit)
        {
            // A clear (a policy event, a failing service) while this
            // evaluation was in flight means its Permit may already be stale:
            // it answers this caller, and is not remembered.
            _permits.Put(cacheKey, decision, MonoNs(), asked.Generation);
        }
        return decision;
    }

    Decision DecideLocal(Subject subject, Access access)
    {
        Held? current;
        lock (_heldLock)
        {
            current = _held;
        }
        if (current is null)
        {
            return Decision.Unavailable("no policy is held yet");
        }
        var roots = new HashSet<string>(StringComparer.Ordinal);
        foreach (Row row in current.Catalogue.Rows)
        {
            if (row.Object == "subject")
            {
                roots.Add(Bodies.RootOf(row.Property));
            }
        }
        JNode body = Bodies.EvaluationBody(DeclaredOnly(subject, roots), access, _config.Application, _config.SupportedObligations);
        bool fga = current.Catalogue.FgaApplications.Contains(_config.Application);
        var trusted = new Trusted(_config.Realm(), Caller(), _config.Application, fga);
        Made made = Local.Decide(
            _credential, _config.Base(), current, body, trusted,
            subject.Id, subject.Kind == "application", DateTimeOffset.UtcNow);
        if (made.Result is not null)
        {
            if (made.Result.Undischargeable.Count > 0)
            {
                _counters.Inc("undischargeable");
            }
            if (_config.DecisionRecords)
            {
                JNode record = JNode.Object();
                record.Set("kind", JNode.FromString("authzen"));
                record.Set("endpoint", JNode.FromString("evaluation"));
                record.Set("decision", JNode.FromString(made.Result.XacmlDecision.AsString()));
                record.Set("allowed", JNode.FromBool(made.Decision.IsPermit));
                record.Set("fault", JNode.FromBool(made.Result.Fault));
                record.Set("subject", JNode.FromString(subject.Id));
                record.Set("subjectType", JNode.FromString(subject.Kind));
                record.Set("resource", JNode.FromString(access.ResourceType + ":" + access.ResourceId));
                record.Set("action", JNode.FromString(access.Action));
                record.Set("application", JNode.FromString(_config.Application));
                record.Set("caller", JNode.FromString(_config.Name));
                record.Set("bias", JNode.FromString("deny-biased"));
                record.Set("why", JNode.FromString(made.Result.Why));
                record.Set("discharged", StringList(made.Result.Discharged));
                record.Set("undischargeable", StringList(made.Result.Undischargeable));
                _records.Push(record);
            }
        }
        return made.Decision;
    }

    static Subject DeclaredOnly(Subject? subject, HashSet<string>? roots)
    {
        var output = new Subject
        {
            Kind = subject is null ? "" : subject.Kind,
            Id = subject is null ? "" : subject.Id,
            Properties = JNode.Object(),
        };
        if (subject is not null && subject.Properties.IsObject && subject.Properties.Props.Count > 0 && roots is not null)
        {
            foreach (KeyValuePair<string, JNode> pair in subject.Properties.Props)
            {
                if (roots.Contains(pair.Key))
                {
                    output.Properties.Set(pair.Key, pair.Value.Copy());
                }
            }
        }
        return output;
    }

    static string? Reason(JNode json)
    {
        JNode? context = json.Get("context");
        if (context is not { IsObject: true })
        {
            return null;
        }
        foreach (string key in new[] { "reason_admin", "reason_user" })
        {
            JNode? value = context.Get(key);
            if (value is null || value.IsNull)
            {
                continue;
            }
            if (value.IsText)
            {
                if (value.Text.Length > 0)
                {
                    return value.Text;
                }
            }
            else if (value.IsObject)
            {
                foreach (KeyValuePair<string, JNode> pair in value.Props)
                {
                    if (pair.Value.IsText)
                    {
                        return pair.Value.Text;
                    }
                }
            }
        }
        return null;
    }

    static string Textual(JNode json, string field)
    {
        JNode? value = json.Get(field);
        return value is { IsText: true } ? value.Text : "";
    }

    static JNode StringList(List<string> values)
    {
        JNode list = JNode.Array();
        foreach (string item in values)
        {
            list.Items.Add(JNode.FromString(item));
        }
        return list;
    }

    static long? Since(long? at, long now)
    {
        if (at is null)
        {
            return null;
        }
        long delta = now - at.Value;
        if (delta < 0)
        {
            delta = 0;
        }
        return delta / 1_000_000;
    }

    static long? Until(long? at, long now)
    {
        if (at is null)
        {
            return null;
        }
        long delta = at.Value - now;
        if (delta < 0)
        {
            delta = 0;
        }
        return delta / 1_000_000;
    }

    static long MonoNs()
    {
        long ticks = Stopwatch.GetTimestamp();
        return (long)((decimal)ticks * 1_000_000_000m / Stopwatch.Frequency);
    }

    sealed class Timing
    {
        public long? Started;
        public long? LastChange;
        public long? LastPull;
        public long? NextPull;
        public long? LastHeartbeat;
        public long? NextHeartbeat;
        public long? LastEvent;
    }

    sealed class Central
    {
        public JNode Body { get; }
        public string CacheKey { get; }
        public long CacheFor { get; }
        public string Url { get; }
        public Decision? Cached { get; set; }
        public long Generation { get; set; }

        public Central(JNode body, string cacheKey, long cacheFor, string url)
        {
            Body = body;
            CacheKey = cacheKey;
            CacheFor = cacheFor;
            Url = url;
        }
    }

    /// <summary>One worker thread and the stop flag that is its alone.</summary>
    sealed class Worker
    {
        public Thread? Thread;
        public bool StopAsked; // guarded by _wake
    }

    sealed class Counters
    {
        readonly object _lock = new();
        readonly Dictionary<string, long> _values = new(StringComparer.Ordinal)
        {
            ["decisions"] = 0,
            ["allowed"] = 0,
            ["refused"] = 0,
            ["unavailable"] = 0,
            ["undischargeable"] = 0,
            ["pulls"] = 0,
            ["pulls_changed"] = 0,
            ["pull_failures"] = 0,
            ["pulls_deferred"] = 0,
            ["policy_sets_refused"] = 0,
            ["heartbeats"] = 0,
            ["heartbeat_failures"] = 0,
            ["registrations"] = 0,
            ["events_received"] = 0,
            ["events_ignored"] = 0,
            ["permit_cache_hits"] = 0,
            ["decision_micros_total"] = 0,
            ["decision_micros_max"] = 0,
        };

        public void Inc(string name)
        {
            lock (_lock)
            {
                _values[name]++;
            }
        }

        public long Get(string name)
        {
            lock (_lock)
            {
                return _values[name];
            }
        }

        public void AddMicros(long micros)
        {
            lock (_lock)
            {
                _values["decision_micros_total"] += micros;
                if (micros > _values["decision_micros_max"])
                {
                    _values["decision_micros_max"] = micros;
                }
            }
        }
    }
}

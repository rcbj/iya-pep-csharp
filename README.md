# iya-pep

The [iya-sts](https://github.com/rcbj/iya-sts) remote Policy Enforcement Point, embedded in a .NET application.

It registers with iya-sts, pulls policy, and decides either in process or by asking the service. The design is in [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206). The package is not yet published.

## Modes

- **`local`** (the default): a lightweight XACML 3.0 engine decides in process from the bound application's cached policies and the realm's AuthZEN catalogue. It refreshes them on a `pep-policies-changed` Shared Signals event, at `fallbackPollMs` (5 minutes) while a stream is requested, or at `pollIntervalMs` (15 seconds) when the host has no signal stream.
- **`central`:** every decision is an AuthZEN evaluation (`POST /access/v1/evaluation`). An optional Permit cache (`permitCacheMs`, at most 60 seconds) is off by default. A failed evaluation or heartbeat drops every cached Permit until an evaluation succeeds.

Only a Permit is HTTP 200. Deny, Unavailable, a missing policy, an unreachable PDP, a bad answer, an engine fault, and a panic while deciding are HTTP 403. A missing attribute is a Deny. A processing or syntax error is Unavailable. A Permit whose obligation the host did not declare in `supportedObligations` is a Deny.

### Policy revisions (`local`)

iya-sts gives every change to a realm's policy repository a revision: a whole number it assigns, one higher than any before it ([iya-sts #2352](https://github.com/rcbj/iya-sts/issues/2352)). `GET /xacml/pep/policies` carries the repository's revision at the top and each policy's on its row, and the `Policy-Revision` header carries the top-level one on the 200 and on the 304.

- **An older set is never installed.** A set whose revision is lower than the one held, or that would take any policy back to a lower revision than the copy held, is discarded and the held set kept. It is not an error: `Status().PolicySetsRefused` counts it. The catalogue in the same pull is still taken.
- **An equal revision under a new sync token is installed**, and the new token adopted: the service moves the token without a new revision for a change that decides nothing (a description, an orphan mark).
- **A 304 raises the held revision** when its `Policy-Revision` is higher. A lower one is taken only as below.
- **When the service's revision really goes down.** A restore of the service's database from backup rolls its counter back with its policies, and a service on the memory store numbers from 1 again after a restart. Without an escape the PEP would keep the pre-restore policies, or read "not current" on every heartbeat, until the process restarted. There are two:
  - **Three agreeing answers.** After `Local.RegressionAgreements` (3) answers in a row that go back to the same lower revision under the same sync token, that revision becomes the floor: the set is installed and its policy revisions replace the ones held, or, for a 304, the held revision is lowered to its `Policy-Revision` (and any policy revision held above it forgotten). Another node a moment behind, or two pulls racing, give at most one stale answer between newer ones, and any answer that does not agree starts the count again, so a stale answer is still refused. The counting and the adopting are part of the same compare-and-install step as the install. With the default polling that is three polls; `PullNow` is a poll too.
  - **A full pull**, one sent with no sync token, installs whatever the service sends and takes its revisions as held. The PEP sends one on its first pull. There is no public call that forces one later; a new `Pep` (a process restart) starts with one.
  - A refusal is written once, with `System.Diagnostics.Trace.TraceWarning`, when answers start going back to a given revision and token, not on every poll; adopting a lower floor is written once the same way. A host sees them through a `TraceListener`.
- **Two answers at the same revision with different tokens**: the later pull wins, because pulls run one at a time and the second installs over the first. The PEP cannot tell which of the two the service issued later; if it was the first, the next poll sends the token held, the service answers with its current set, and that repairs it.
- **The heartbeat reports it** as `policyRevision`, so the service counts the PEP current only while it holds both the current sync token and the current revision.
- **`503 temporarily_unavailable`** (a change still being numbered on another node) keeps the held set and pulls again after `Retry-After`, at least a second and never later than the next poll. `Status().PullsDeferred` counts it; it is not a pull failure.
- **A service that sends no revisions** is followed by its sync token alone, exactly as before, and the heartbeat carries no `policyRevision`.
- `Status().PolicyRevision` is the highest revision held, or null when none is. The same rule holds whichever API pulls: `Start`, `StartAsync`, `PullNow`, the worker's poll, and the pull a `pep-policies-changed` event asks for.
- **`central` mode pulls no policies**, so none of this applies to it: the service decides with its own current set.

## Use

```csharp
PepConfig config = new("pep-orders", Mode.Local, "/etc/app/pep-key.pem",
    "https://sts.example/realm/shop", "orders");
Pep pep = Pep.Create(config);
pep.Start();

Subject subject = Subject.User("alice", claims);
Decision decision = pep.Decide(subject, Access.Of("read", "order", "42"));
int status = decision.HttpStatus; // 200 for a Permit, 403 for anything else

pep.OnPolicyEvent(payload);
pep.Stop();
```

- **The subject** is a claims map the host library builds from its own sign-in. Only the claims the realm's catalogue declares are sent, because the service refuses an evaluation that names any other.
- **`Decide` never fails, and every failure is a 403.** No policy held yet, a service that can't be reached or answers badly, an engine fault, or an exception while deciding is `Unavailable`, never a Permit; `Decision.HttpStatus` is 403 for it as for a Deny (200 only for a Permit).
- **A cached Permit does not outlive an outage.** In `central` mode with `permitCacheMs`, a failed evaluation or a failed heartbeat drops every cached Permit, and none is served until the service answers an evaluation again.
- **Obligations:** a Permit carries only obligations of the types named in `supportedObligations`. Anything else turns the Permit into a Deny.

### The async API

For a host on ASP.NET Core or any other `async` code, as Rust's `start_async`, `decide_async` and `stop_async`:

```csharp
await pep.StartAsync(cancellationToken);
Decision decision = await pep.DecideAsync(subject, access, cancellationToken);
await pep.StopAsync(cancellationToken);
```

- **`DecideAsync`** holds no thread while it waits. In `central` mode the token request and the evaluation are awaited `HttpClient` calls, not the blocking ones run elsewhere. In `local` mode the decision is in process, and may ask the service's PIP, so it runs on the thread pool. Like `Decide` it never fails: every failure is `Unavailable`, the client's own `timeoutMs` included. The one exception is the caller's token. A cancelled caller gets `OperationCanceledException`, the request in flight is abandoned, and nothing is counted.
- **`StartAsync`** registers and makes the first pull off the caller's thread. A token already cancelled starts nothing.
- **`StopAsync`** tells the PEP's thread to end and waits, off the caller's thread, while it ships the last decision records. Cancelling stops the wait, not the stop.

### Thread safety

**Create one `Pep` per PEP identity and share it across the whole process.** Every public member of `Pep` is safe to call from any number of threads at once, and the async members may be awaited concurrently:

- **`Decide` and `DecideAsync`** may run in parallel for any subjects. Each call answers its own subject; the Permit cache is keyed by the whole evaluation body, so one subject's Permit is never served to another.
- **`OnPolicyEvent`** may arrive while decisions are in flight. A Permit that an evaluation brings back after the event (or after a failed evaluation or heartbeat cleared the cache) answers its own caller but is not cached, so no Permit from before a policy change outlives it.
- **`PullNow`** and the PEP's own pull are serialised, so a slow, older answer never replaces a newer policy.
- **The revision compare and the install are one step**, under the pull lock and against the very set compared with, so two pulls finishing in either order (a poll and a `pep-policies-changed` refresh, or `StartAsync` and `PullNow`) always end on the higher revision.
- **`Start` and `Stop`** (and their async forms) may race: each worker thread has its own stop signal, so a `Stop` always ends the worker it took, and at most one worker runs.
- **The Permit cache is a bounded LRU** (`permitCacheMaxEntries`, 10000 by default) with O(1) reads and inserts under one lock.
- **The back channel** is one `HttpClient` per `Pep`, whose pooled connections are recycled every 2 minutes so a DNS change of the service is seen.

Do not create a `Pep` per request: each one holds a worker thread, a connection pool and its own registration with the service.
`PepConfig` is read at `Create`; don't change it from another thread afterwards.

## The PEP's credential

The PEP has a key of its own: EC P-256, or RSA of 2048 bits or more. With it, the PEP:
- signs an RFC 7523 self-assertion through the `sts-remote-pep` client;
- gets a DPoP-bound token for each audience: `xacml:pep`, `xacml:pep-audit` and `authzen:evaluate`.

The key is certified, and the PEP bound to its application, with iya-sts's `issue-pep-credential`. `KeyThumbprint()` is the RFC 7638 thumbprint, so the host library can refuse a configuration where the PEP's key is one of its own. `ReloadKey()` reads a rotated key at once; otherwise the file is checked every 30 s.

### Signatures it makes and verifies

The PEP signs its self-assertion and its DPoP proofs with ES256 or RS256, by the kind of key. It has no post-quantum algorithm: an ML-DSA or composite key is refused as a configuration error.

It verifies no signature itself. The service answers it over TLS, whose server certificate is checked, and it treats its access token as opaque. The host library verifies the signal stream before it calls the PEP. So the realm may sign its tokens in any algorithm, post-quantum ones included, without a change here.

## Configuration

`PepConfig.FromJson` reads a library's `pep` section. JSON keys stay camelCase. Unknown members are refused. A zero that is a legal value stays zero. A number must be written as an integer: `15000.0` and `1.5e4` are refused, as Rust's `as_u64` refuses them.

| Member | Default | |
|---|---|---|
| `name` | (required) | The PEP's service account. |
| `mode` | `local` | `local` (pull the bound application's policies and decide in process) or `central` (ask the service for every decision). |
| `assertionKey` | (required) | The path of the PEP's private key, in PEM. |
| `clientId` | `sts-remote-pep` | |
| `pdpUrl` | the library's issuer | The service, with `/realm/<id>`. |
| `application` | the library's client | The application the PEP is bound to. |
| `pollIntervalMs` | 15000 | `local` without a signal stream. |
| `fallbackPollMs` | 300000 | `local` with one. |
| `heartbeatIntervalMs` | 30000 | |
| `decisionRecords` | true | `local`: each decision is sent to the service's audit log. |
| `permitCacheMs` | 0 | `central` only; at most 60000. |
| `permitCacheMaxEntries` | 10000 | The most Permits the `central` cache holds, from 1 to 1000000. Over the cap the least recently used Permit is evicted; expired Permits are dropped when read and swept on an insert and on the PEP's tick. |
| `signals` | false | The host hands over `pep-policies-changed` events. |
| `supportedObligations` | [] | Obligation types the application discharges. |
| `tlsCa` | | PEM trust anchors for the service, added to the platform's roots. |
| `timeoutMs` | 10000 | |

## Tests

```sh
docker build --target test .
```

The image is `mcr.microsoft.com/dotnet/sdk:8.0`. The suite includes the 449 OASIS conformance cases.

## License

MIT, in `LICENSE`. `src/test/resources/corpus/oasis/` is Apache-2.0 (`LICENSES/Apache-2.0.txt`). `src/test/resources/corpus/PROVENANCE.md` says why.

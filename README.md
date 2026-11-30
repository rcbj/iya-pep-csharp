# iya-pep

The [iya-sts](https://github.com/rcbj/iya-sts) remote Policy Enforcement Point, embedded in a .NET application.

It registers with iya-sts, pulls policy, and decides either in process or by asking the service. The design is in [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206). The package is not yet published.

## Modes

- **`local`** (the default): a lightweight XACML 3.0 engine decides in process from the bound application's cached policies and the realm's AuthZEN catalogue. It refreshes them on a `pep-policies-changed` Shared Signals event, at `fallbackPollMs` (5 minutes) while a stream is requested, or at `pollIntervalMs` (15 seconds) when the host has no signal stream.
- **`central`:** every decision is an AuthZEN evaluation (`POST /access/v1/evaluation`). An optional Permit cache (`permitCacheMs`, at most 60 seconds) is off by default. A failed evaluation or heartbeat drops every cached Permit until an evaluation succeeds.

Only a Permit is HTTP 200. Deny, Unavailable, a missing policy, an unreachable PDP, a bad answer, an engine fault, and a panic while deciding are HTTP 403. A missing attribute is a Deny. A processing or syntax error is Unavailable. A Permit whose obligation the host did not declare in `supportedObligations` is a Deny.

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

`PepConfig.FromJson` reads a library's `pep` section. JSON keys stay camelCase. `name` and `assertionKey` are required. Unknown members are refused. A zero that is a legal value stays zero.

The PEP signs an RFC 7523 assertion with an EC P-256 or RSA (>= 2048) key and uses DPoP-bound tokens for `xacml:pep`, `xacml:pep-audit`, and `authzen:evaluate`. `KeyThumbprint()` is the RFC 7638 thumbprint so a host can refuse a key it already uses.

## Tests

```sh
docker build --target test .
```

The image is `mcr.microsoft.com/dotnet/sdk:8.0`. The suite includes the 449 OASIS conformance cases.

## License

MIT, in `LICENSE`. `src/test/resources/corpus/oasis/` is Apache-2.0 (`LICENSES/Apache-2.0.txt`). `src/test/resources/corpus/PROVENANCE.md` says why.

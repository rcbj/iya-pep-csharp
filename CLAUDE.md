# iya-pep-csharp

The embedded PEP for a .NET application (`IyaSec.IyaPep`, namespace `IyaSec.IyaPep`). The design is on rcbj/iya-sts#1206. Rust (`iya-pep-rust`) is the authority; this tree follows it, with the Python package as the readable port of the integration tests.

- **It knows no sign-in protocol.** A host maps its own identity into `Subject`, verifies its SET stream, and checks that `KeyThumbprint()` is not one of its own keys.
- **`local` is the default.** The engine must match the pinned OASIS corpus under `src/test/resources/corpus/` (449 cases). Do not edit those JSON files or `authzen_cases.json`.
- **Fail closed.** No policy, an unreachable or bad PDP, an engine fault, or a panic while deciding is `Unavailable`, never a Permit. `Decision.HttpStatus` is 200 only for a Permit. A missing attribute is Deny. A processing or syntax error is Unavailable. An undeclared obligation turns a Permit into a Deny. Central mode drops cached Permits when an evaluation or a heartbeat fails.
- **Tests:** `docker build --target test .` (`mcr.microsoft.com/dotnet/sdk:8.0`). There is no NuGet publish workflow.
- **Branches:** work lands on `develop`. Do not create `main`. Do not tag.
- **Commits:** author `rcbjBlueMars <9321971+rcbjBlueMars@users.noreply.github.com>`. No Co-Authored-By trailer.

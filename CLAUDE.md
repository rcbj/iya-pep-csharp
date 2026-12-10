# iya-pep-csharp

The embedded PEP for a .NET application (`IyaSec.IyaPep`, namespace `IyaSec.IyaPep`). The design is on rcbj/iya-sts#1206. Rust (`iya-pep-rust`) is the authority; this tree follows it, with the Python package as the readable port of the integration tests.

- **It knows no sign-in protocol.** A host maps its own identity into `Subject`, verifies its SET stream, and checks that `KeyThumbprint()` is not one of its own keys.
- **`local` is the default.** The engine must match the pinned OASIS corpus under `src/test/resources/corpus/` (449 cases). Do not edit those JSON files or `authzen_cases.json`.
- **Fail closed.** No policy, an unreachable or bad PDP, an engine fault, or a panic while deciding is `Unavailable`, never a Permit. `Decision.HttpStatus` is 200 only for a Permit. A missing attribute is Deny. A processing or syntax error is Unavailable. An undeclared obligation turns a Permit into a Deny. Central mode drops cached Permits when an evaluation or a heartbeat fails.
- **Tests:** `docker build --target test .` (`mcr.microsoft.com/dotnet/sdk:8.0`).
- **Branches:** work lands on `develop` through pull requests. `main` is the release branch.
- **Releasing:** a pull request merged into `main` publishes. When `Tests` passes on the merge commit, `.github/workflows/publish.yml` runs `.github/scripts/release_decision.py`: the version is `VERSION` when that is ahead of nuget.org, otherwise one patch above the highest published version if `src/IyaSec.IyaPep` or `VERSION` changed since the last tag, otherwise nothing is released. It packs `IyaSec.IyaPep`, pushes it to nuget.org (trusted publishing through `NuGet/login`), and creates the `vX.Y.Z` tag and GitHub Release. A direct push to `main` publishes nothing. `0.1.0` was published on 2026-12-02.
- **Commits:** author `rcbjBlueMars <9321971+rcbjBlueMars@users.noreply.github.com>`. No Co-Authored-By trailer.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.

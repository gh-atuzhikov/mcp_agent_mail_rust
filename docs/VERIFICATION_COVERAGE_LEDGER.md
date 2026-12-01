# Verification Coverage Ledger

## Fork security migration

The 2026-11-30 audit findings S01 through S11 track the fork hardening stack.
The dispositions below describe implemented source changes awaiting integration
and native evidence. None is closed by this table. Read the final integrated
revision and its checks before deployment; an individual branch need not contain
every control listed here.

| Finding | Source disposition | Evidence still required |
|---|---|---|
| S01 cross-origin mailbox reads | Implemented: Origin rejection before routing, explicit CORS origins, no wildcard authority | Real HTTP/browser origin matrix, preflight and denied-route coverage |
| S02 identity takeover | Implemented: session identity and fail-closed defaults, existing-agent ownership checks; operator web actions require a separate credential | Native HTTP/stdio session, takeover, token lifecycle and cross-surface mutation-denial acceptance; existing held proofs require session termination during compromise recovery |
| S03 caller-chosen attachment root | Implemented: explicit operator `PROJECT_ALLOWED_ROOTS`, canonical tool/resource resolution and filtered project catalogs; operator-only absolute attachment opt-in remains capped by approved roots for explicit files and Markdown images | Native project/resource/attachment symlink, dotenv and denied-admission matrix; canonical-check races still assume private filesystem ancestry; this is not per-project mailbox access control |
| S04 resource/browser role bypass | Implemented: configured reader/writer membership for resources and `/mail` reads; web mutations require separate operator authority that ordinary agent credentials and JWT writer roles cannot grant | Native role/operator matrix with real mailbox state and evidence that denied requests do not mutate or admit the mailbox |
| S05 unbounded JWT | Implemented: required matching issuer/audience, issue/expiry claims and maximum one-hour lifetime | Native signed-token tests for missing/malformed/wrong claims, algorithms, expiry and future issue time |
| S06 plaintext JWKS | Implemented: remote HTTPS required, redirects refused, cached signing-key trust capped at five minutes after a successful fetch; explicit development loopback HTTP exception | Native TLS/certificate and key-rotation validation; actual-client redirect-refusal and bounded-outage signed-token regressions must pass |
| S07 URL bearer disclosure | Implemented: clean generated URLs, query auth removed, `/mail` cookie login/logout with separate MCP authority | Real browser/proxy session flow, cookie attributes, Origin/TLS refusal, logout/restart/expiry; trusted-local cross-port and bounded JWKS-revocation assumptions remain |
| S08 archive permissions | Implemented on Unix creation paths and existing-file doctor diagnostics/repair | Native isolated umask `022`, Git/content/tempfile and symlink tests; existing directories detect-only; Windows ACL isolation unclosed |
| S09 vulnerable dependency inventory | Dependency/runtime-family remediation implemented in the dependency stack; qualification pending | Native locked production and test feature graphs, cargo audit/deny, target crypto-backend containment, DB recovery/import and release-platform regression coverage |
| S10 upstream installation/update trust | Implemented: reviewed tag plus full source commit required, unpinned local helper, binary installation and self-update refused | Installer/update refusal and pinned-build acceptance on supported platforms; internal signing/release authority remains unestablished |
| S11 audit not gated on PRs | Implemented: every-PR qualification with explicit prerequisite failure; main requires both native checks and the qualification check, with administrator enforcement and GitHub Actions app provenance verified by API readback | Successful eligible PR checks on the final head; the integrated candidate remains a draft while qualification is pending |

Source owners are
[`server/src/lib.rs`](../crates/mcp-agent-mail-server/src/lib.rs)
(`validate_http_security`, request authentication/Origin/role gates),
[`http_sessions.rs`](../crates/mcp-agent-mail-server/src/http_sessions.rs),
[`core/src/config.rs`](../crates/mcp-agent-mail-core/src/config.rs),
[`tools`](../crates/mcp-agent-mail-tools/src),
[`CLI`](../crates/mcp-agent-mail-cli/src/lib.rs)
(`OwnedAgentHttpSession`, local actor proof and managed-service preflight),
[`storage/src/lib.rs`](../crates/mcp-agent-mail-storage/src/lib.rs),
the [archive permission doctor](../crates/mcp-agent-mail-cli/src/doctor/fixers/world_readable_storage_db.rs),
[`Cargo.toml`](../Cargo.toml), [`Cargo.lock`](../Cargo.lock),
[`install.sh`](../install.sh), and the
[supply-chain workflow](../.github/workflows/supply-chain-audit.yml).
Tests added or migrated alongside these controls are acceptance targets, not
proof they have run.

Main-branch protection was configured and read back on 2026-11-30: strict
freshness, both native platform checks and the qualified advisory check are
required, including for administrators. Force pushes and branch deletion are
disabled. This verifies configuration, not successful execution of those
checks. PR #10 targets main with the complete candidate; drafts #1 through #9
remain focused review slices. Qualification applies to the complete candidate
head, not an intermediate review slice.

Native evidence update, 2026-12-01: at `ebaea3e7`, both Linux and macOS passed
locked production, portable and all-target compilation, strict clippy,
formatting, installer-boundary acceptance and the isolated real-process
stdio/HTTP security probe. The probe covers real registration/self-send,
takeover denial, retained ownership proof, startup refusal before mailbox
admission, separate operator authority, reader/writer roles, browser-cookie
isolation, Origin/query-credential rejection and logout. These are synthetic
private mailboxes over actual binaries, not browser-engine or TLS-proxy proof.
Run `46589878464` repeated those gates successfully on both platforms at
`87c9605e`; neither revision qualifies subsequent source changes.

The Linux full-suite job in run `46581023970` received a runner shutdown signal
after 3,656 of 22,154 tests: 3,606 passed, 49 failed and one timed out; 18,498
were not run because of the signal. This is neither a full pass nor an
infrastructure explanation for the preceding test failures. Corrections cover
real CLI ownership proof, pre-write service authentication, health-error
privacy, Windows checkpoint replacement, guarded diagnostic fallback and
unique recovery counts, alongside fixtures migrated to the actual security
contract. Their full native validation remains pending. The original per-test
watchdogs and performance thresholds remain enforced.

Two pre-existing test-oracle corrections are deliberately narrow. The doctor
round-trip permits exactly one mandatory retained original inode, checking its
device/inode, bytes, full mode and link count before and after undo; unrelated
additions and original-path drift still fail. The CLI JSON snapshot permits
only zsh/bash label variation after exact successful private-binary resolution;
wrong paths, failure statuses and unknown shells remain failures. Neither
correction changes production authority or regenerates a golden corpus.

Separate checkpoint testing in run `46589886129` passed 192 selected Linux
tests. Windows passed 185 of 193, with eight real replacement failures that
motivated the source fix and require rerunning on NTFS. Filesystem batch-p95
gates failed on tmpfs, XFS and both ext4 modes; Btrfs passed. No matched baseline
establishes attribution. APFS stopped during compilation without a verdict.
These results remain visible and do not establish durability/performance
closure or Windows ACL isolation. The follow-up run `46605717436` at `6aeac38e`
passed all 193 selected Windows tests and all 192 selected Linux tests. Windows
covered real file identity, checkpoint prefixes, message/agent reconciliation,
active pointers and terminal checkpoints. Btrfs and ext4 ordered passed their
batch-p95 gates; tmpfs, XFS and ext4 journal failed, and APFS was cancelled
without a verdict. This qualifies the selected checkpoint paths at that source
revision, not the full application or later changes.

The follow-up live CLI client uses the actual caller context and native HTTP
codec with one overall deadline, no redirect/cookie/replay policy, validated
session headers and fresh canonical profiles. All required actor proofs and
privately retained rotations precede the requested mutation; auto-accepted
contact handshakes require both actors. Missing-row credentials cannot create
an identity. Real-daemon regression cases are added but still await execution.
Sender identity saves now add Unix no-follow directory syncs after file sync
and atomic rename, including newly created links through their existing anchor;
barrier errors propagate before the following requested mutation. Focused real
filesystem tests await native execution and do not establish power-loss
recovery. Non-Unix directory-entry retention remains unqualified. Explicit
credentials retain precedence over the private cache and become stale after a
live bootstrap rotates them; the cookbook documents one-use environment proofs
and independent proofs for two-actor auto-accept.
Managed service definitions retain their admitted roots and XDG config scope;
they support a primary bearer file and reject JWT/operator modes before writes.
Renderer and mock-manager checks do not establish real systemd/launchd rollout.

Resource read-view fixtures retain real database queries. Where registration
would disturb a capacity, outage or historical-epoch oracle, narrowly labeled
R1 fixtures bind the actual seeded current row as an already-owned reader.
They do not test proof issuance. The real stdio/HTTP acceptance probe and new
CLI daemon cases provide that separate authorization path; the latter remain
pending. No pool limit, body-decoding failure, receipt or negative-context
assertion is removed.

The original `ebaea3e7` macOS run subsequently completed with 22,000 tests run:
20,639 passed (eight slow, three flaky), 1,360 failed, one timed out and
54 were skipped. This is a completed failing run. Grouping its actual failures
identified `/var` versus `/private/var` temporary-directory aliases rejected by
the unchanged private-ancestry checks, intentional temporary projects lacking
their isolated fixture opt-in, and independent authentication, runtime and
recovery defects. macOS CI now resolves its existing temporary directory before
any fixture runs; explicit malicious-symlink tests and production rejection
remain unchanged. Temporary-project opt-in is confined to harnesses with their
own database, archive and approved root; explicit denial overrides still win.

Further production corrections preserve exact owned receipt triggers across
the legacy v15 message-table rebuild, verify actual generation artifact spelling
on case-insensitive filesystems, retain relative export entries through parent
aliases and stage the TOML creation heredoc privately on Apple Bash. Targeted
checks on the local Mac exercised the actual artifact-finder source, the
verbatim Bash 3.2 writer over eight umask/mode combinations, and real Git
admission fixtures. These do not replace the pinned-toolchain workspace run.
The subsequent `115b4c4a` Linux run passed production, portable and all-target
compilation but failed strict clippy on one documentation paragraph; its blank
paragraph separator is corrected without a lint allowance. Later changes still
require native compilation, strict linting and execution.
At `b4ff519d`, Linux production, portable and all-target compilation passed;
strict clippy rejected one missing semicolon in the new cost-cancellation
assertion. That punctuation is corrected without changing the assertion or
allowing the lint. Neither run qualifies the subsequent fixture changes.

At `d350da3d`, Linux passed locked production, portable and all-target checks,
strict clippy, formatting, real binary builds, installer boundaries and all
nine actual-process stdio/HTTP security acceptance groups in run `46617526378`.
Its full regression run completed with 22,168 tests: 21,961 passed (12 slow,
two flaky), 207 failed and 57 were skipped. It remains unqualified.
GitHub cancelled macOS before acquiring a runner, citing hosted arm64 capacity;
no macOS test executed in that run. The service probes used isolated synthetic
mailboxes and do not establish browser-engine or TLS-proxy behavior.

The first follow-up batch `7e53dc07` in run `46635203900` passed Linux
production, portable and all-target compilation. Strict clippy rejected the
new macro test's `stale` binding as too similar to `state`; it is renamed without
a lint allowance or assertion change. That run did not reach binary builds,
installer or transport acceptance, or full regression execution. Its passes
do not qualify subsequent corrections.

The follow-up corrections preserve request-local ownership through a stateless
macro's nested operations without granting it to later requests. The owned HTTP
client still requires a valid initialize session ID; later responses may omit
the echo, but any supplied echo must be valid, unique and match exactly. It also
binds the returned project roster to the original request before credential
lookup or rotation. A real-daemon negative case uses two separately approved
projects with ambiguous encoded separators and requires refusal with both
database credentials, private credential files and reservation counts unchanged.
Exact remote paths and actual project slugs remain supported; differing absolute
aliases require positive local canonical directory identity.

Narrow fixture repairs checkpoint actual cursor authority before corruption,
retain one authoritative setup credential, supply current shared-reservation
proof, use a valid conflict-holder name, relocate the identity resource input
to the already-approved private project and select HTTP proofs by canonical
actor plus exact project. Expected security rejections and DB parity assertions
remain. These changes require native execution; no corpus was regenerated.
Compound registration macros can still commit a rotation before a later nested
failure or lost response prevents the CLI from retaining it. The cookbook
records that recovery limit; request-local ownership does not make them atomic.

Retention failures on that Linux host include an opaque `/proc/1131/fd/0`
permission denial. The real reader scanner correctly refuses strict deletion
and empty-directory reclamation without complete visibility; an unlink with
unobserved readers must not claim reclaimed capacity. No process metadata was
captured to identify that process. These failures remain open rather than
replacing the scanner, assuming isolation or weakening accounting assertions.
The bounded-memory gate also failed at both unread-body scales: measured RSS
growth was 54,604 and 59,792 KiB against the unchanged 32-MiB ceiling. Neither
loss is attributed to infrastructure or waived. Lexical continuation after an
entire candidate page moves out of scope also still misses expected remaining
rows; its assertions remain unchanged. The writer storm timed out on its first
attempt and passed the retry; that is flaky evidence, not a timeout fix.

Empty project allowlists now produce the existing typed empty SQL projection
without irrelevant text/LIMIT bindings, including on the legacy message path.
The previous constant-false parameterized query failed with `datatype mismatch`
instead of returning its required empty result. Real-DB positive membership and
empty-scope assertions remain. Readiness observation preserves the actual
generation minted by mailbox admission. Foreign-index fixtures retain separate
recovery roots and copy the actual owner's index into the other private root,
requiring both original and copied marker/metadata bytes to remain unchanged.
Native validation of these corrections is pending.

Registration now resolves the current canonical project/name row before the
existing fresh-ID, token, incarnation and CAS checks, avoiding a stale cached
numeric ID without permitting name-only reissue. Notification-directory
creation retains the private symlink checks outside the archive publication
fence; archive mutations keep their fence. Private Git indexes preserve
`core.filemode=false` and `core.symlinks=false` using libgit2's exact mode-merge
precedence, without reading the shared index or following a materialized link's
target. Real-Git regression cases cover three publication routes, ignored
executable bits and non-import of an outside file. Native execution is pending.

Further fixture migrations retain actual current actor rows, canonical private
project roots, explicit failed-write drain outcomes and secure receipt redaction
with actual DB payload witnesses. The ACK receipt-outage test holds the real
read connection throughout, exhausting the writer only after canonical actor
authorization; unresolved-actor denial remains separately asserted. Cleanup
recovery uses a healthy independent source's real checkpoint and cursor witness,
with matching archived identities and timestamps. No state-loss override is used.
Startup fixtures now retain the runtime their workers require; synchronous
dispatch fixtures retain an independent driver and probe real blocking-worker
progress. Production HTTP dispatch instead yields while dedicated native
dispatch threads run; this source distinction is not native concurrency proof.
All original deadlines, lease barriers and performance assertions remain.

The partial journal-scan test still expects completion in exactly two bounded
polls. The scanner source is unchanged from the fork baseline; source inspection
finds multiple scan phases before admission. That unresolved oracle remains
unchanged, without claiming a matched baseline execution. The ATC grant and
calibration failures also remain open without baseline attribution.

The fixture corrections retain precise rejection evidence: malformed tool
arguments require typed root-validation errors, real registration precedes
owned build-slot mutations, empty search scope returns no rows, and product
membership still intersects an explicit project. Current-schema NOT NULL
timestamps have an actual query-order equivalence witness. Historical corrupt
receipt/contact rows are staged only in private test databases, with the exact
live trigger restored and new invalid writes rejected before privacy readers
run. A damaged upgraded mailbox is no longer mislabeled as a successful legacy
write: its DB-first receipt commit must report publication failure and leave
the recovery revision unsealed. No recovery error is suppressed. Cookie-era
navigation and deny-by-default CORS assertions replace obsolete token-carrier
and wildcard expectations; no browser engine execution is claimed.

The product-search budget fixture previously requested zero native cost while
expecting successful SQL. The corrected negative phase retains zero cost and
requires exact cost-budget cancellation before acquisition, with every actual
pool connection held and unchanged primary/WAL bytes. The positive phase uses
25 fresh owned contexts at the existing critical-tier ceiling of 120, requiring
positive remaining cost after each successful search. Corpus, page/facet
assertions and the one-second p95 gate are unchanged. This admits successful
bounded critical requests and rejects exhausted requests; it is an oracle
correction, not a performance win. Its native execution remains pending.

Foreign semantic and lexical mailbox fixtures now retain independent archive
roots instead of asking a new database to adopt another mailbox's recovery
checkpoint. A live-reader fixture materializes its private archive before
retaining the filesystem-authority cache key. Foreign-source rejection,
lexical syntax, privacy, freshness and exact engine-identity assertions remain.
The pinned engine's PASSIVE checkpoint can report zero busy while publishing
zero frames; its fixture now requires that precise incomplete result and still
checks drain latency, backoff, held rows and no reset before commit. Production
reset gates are unchanged. The unresolved writer-storm timeout retains its
240-second watchdog; CI enables its existing phase trace to distinguish slow
contention from a blocked phase, without changing the workload or retry policy.

The shared-inbox 10,000-delivery gate now admits either `USING INDEX` or
`USING COVERING INDEX` only for the queried receipt table's exact primary-key
autoindex. The pinned FrankenSQLite 0.5.1 EQP formatter emits the covering form
when its program needs no table lookup; the previous substring assertion
rejected that form before inspecting bytecode. This correction admits covering
seeks but still rejects the wrong index, a missing seek for any of the one-to-eight
literal keys, `Rewind`/`Last` history walks, excess result rows, and extra historical
message pages. The existing message-page index and no-sort assertions remain.
Native execution through all those gates is still required; this source review
does not establish a performance result.

The Linux `d350da3d` nextest run `46617526378` reported 19 server TUI golden
mismatches. Those snapshot files are byte-identical between fork baseline
`c1744975` and `d350da3d`. Upstream commit `62d5b58d9ad4e0853e557406b88e9eb061fb4319`
(stop decorative search-bar animation, `br-drvoq`) had already removed the
spinner and decorative wave bars from the baseline renderer. The observed diffs
are two header/telemetry lines in nine message snapshots and one title line in
ten search snapshots, including resulting width truncation. This is verified
pre-existing snapshot drift, not an observed security-rendering change. The
19 baselines remain unchanged and failing; this classification neither repairs
that separate corpus nor qualifies native server rendering.

Legacy optional console/TUI, archive and API-parity shell adapters still contain
startup fixtures that the hardened server rejects. Their non-strict adapter
results or missing terminal-tool skips cannot qualify those live surfaces.
The required HTTP and share lanes need their actual authenticated fixtures to
pass; unrelated legacy adapters remain a disclosed migration gap rather than
evidence of an authentication bypass or successful UI execution.

The Linux native job for `c87cd21c` passed locked production, portable and
all-target compilation, strict clippy, formatting, real binary builds and the
required installer boundary suite. Its real-process stdio acceptance passed
approved-root rejection, registration, self-send, takeover denial and retained
ownership proof. HTTP startup refused missing authentication and invalid operator
credentials before mailbox admission. HTTP readiness then timed out; the other
HTTP assertions and full nextest suite did not execute. This is partial evidence,
not closure. The subsequent `7b20da40` all-target check exposed a missed native
listener fixture argument after the readiness-context change; that call is now
updated. The corrected candidate still requires native execution. Local stock
Bash 3.2 acceptance after the empty-array fixture correction passed 408 boundary
cases, ten source-policy cases and six local-helper refusal cases; unavailable
timeout and native-kernel adapters remain coverage limits.

At the local documentation pass, the required Rust 1.100 nightly toolchain and
pinned dependencies were unavailable; the installed compiler was 1.96.1.
Offline Cargo checking stopped during dependency resolution before compilation.
Targeted changed-file Rust formatting, diff checks, source inspection and
isolated low-dependency checks cannot substitute for native transport,
persistence, installer or crypto validation. CI results, when available, must
identify the exact integrated commit, command, platform and production/test
feature graph. The Asupersync/FastMCP/SQLModel family migration is a release
qualification requirement even if the dependency advisory inventory improves.

The security contract retains these explicit limits: private-instance operation,
trusted filesystem ancestry, plaintext mailbox/Git history at rest, Windows ACL
qualification outstanding, loopback cookies vulnerable to same-host cross-port
delivery, and issuer-side key revocation bounded by the original JWT expiry for
existing browser sessions. See [SECURITY.md](../SECURITY.md) for operator actions.

The migrated installer regression passed locally on macOS with stock Bash 3.2:
408 exit/lock/identity/kernel/capture/config/native cases, ten source-policy
refusal cases and six file/stdin local-helper refusals. The unavailable
bounded-timeout runner remains an explicit coverage limit. The lock probes
retain real destination contention and cleanup assertions; synthetic retrieval
never qualifies a successful source installation. The suite no longer installs
upstream release binaries: successful reviewed-tag source build, exact revision,
lockfile and binary receipts, configuration completion and final exit zero still
require separate supported-platform acceptance.

Canonical inventory for [br-aazao.1](br-aazao.1) / `br-aazao.1.1` / `br-aazao.1.2` / `br-aazao.1.3` / `br-aazao.2.1`.

## Scope

This document inventories the current verification surface by workspace crate and major internal cluster. It is meant to stop the repo-wide verification program from repeatedly rediscovering the same test topology.

This pass is intentionally concrete about:

- where inline `#[cfg(test)]` coverage already exists
- which crates have dedicated `tests/*.rs` integration harnesses
- where conformance and parity coverage lives
- how the shell E2E surface is split between direct suites, thin wrappers, and specialized harness lanes
- where the current surface is mostly behavioral vs mostly contract/snapshot oriented
- which obvious low-coverage or realism-risk areas should feed later beads

This pass does **not** try to finish the remaining substitute-compensation policy from `br-aazao.2.2` or the closure/sign-off policy from `br-aazao.2.3`. It does, however, include the crate-cluster inventory from `br-aazao.1.1`, the shell-suite inventory slice from `br-aazao.1.2`, the realism/ownership ledger from `br-aazao.1.3`, and the reusable evidence-grade taxonomy from `br-aazao.2.1`.

## Evidence Sources

- [Cargo.toml](/data/projects/mcp_agent_mail_rust/Cargo.toml)
- [README.md](/data/projects/mcp_agent_mail_rust/README.md)
- [AGENTS.md](/data/projects/mcp_agent_mail_rust/AGENTS.md)
- `rg -n '#[cfg(test)]' crates/*/src`
- `find crates -maxdepth 3 -path '*/tests/*.rs' -type f`
- `find tests/e2e -maxdepth 1 -name 'test_*.sh'`
- `find scripts -maxdepth 1 -name 'e2e*.sh'`
- `rg -n 'source .*e2e_lib\.sh|source .*e2e_search_v3_lib\.sh|exec .*scripts/e2e_.*\.sh|bash .*scripts/e2e_.*\.sh' tests/e2e scripts`
- representative test reads from:
  - [toon_integration.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/tests/toon_integration.rs)
  - [scope_policy_property.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/scope_policy_property.rs)
  - [fixture_matrix.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/tests/fixture_matrix.rs)
  - [semantic_conformance.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/tests/semantic_conformance.rs)
  - [validation_error_parity.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-tools/tests/validation_error_parity.rs)
  - [stress_pipeline.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-storage/tests/stress_pipeline.rs)
  - [guard_env_tests.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-guard/tests/guard_env_tests.rs)
  - [conformance.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-conformance/tests/conformance.rs)

## Current Workspace and Historical Inventory

The September 15, 2026 workspace has 12 members (including test helpers).
`crates/mcp-agent-mail-dashboard-wasm` is excluded and built standalone;
`experimental/mcp-agent-mail-wasm` is a deferred prototype. Agent detection
uses the external `franken-agent-detection` crate. `Cargo.toml` is authoritative.

The numeric tables and per-crate inventory below preserve the original
`br-aazao.1` survey. They include a since-removed agent-detect crate and are
historical evidence, not current counts or release completion claims.

- Cargo workspace crates: `11`
- Additional in-tree, non-workspace surfaces: `2` (`mcp-agent-mail-agent-detect` under `crates/`, `mcp-agent-mail-wasm` under `experimental/`)
- Crates with dedicated `tests/*.rs` integration harnesses: `9`
- Shell E2E suites under [tests/e2e](/data/projects/mcp_agent_mail_rust/tests/e2e): `129`
- In-tree conformance fixture files under [tests/conformance](/data/projects/mcp_agent_mail_rust/tests/conformance): `1`

Inline `#[cfg(test)]` density by crate:

| Crate | Inline test blocks |
|---|---:|
| `mcp-agent-mail-server` | 123 |
| `mcp-agent-mail-core` | 58 |
| `mcp-agent-mail-db` | 52 |
| `mcp-agent-mail-search-core` | 29 |
| `mcp-agent-mail-cli` | 22 |
| `mcp-agent-mail-tools` | 19 |
| `mcp-agent-mail-share` | 19 |
| `mcp-agent-mail` | 3 |
| `mcp-agent-mail-storage` | 2 |
| `mcp-agent-mail-wasm` | 1 |
| `mcp-agent-mail-guard` | 1 |
| `mcp-agent-mail-conformance` | 1 |
| `mcp-agent-mail-agent-detect` | 1 |

Dedicated `tests/*.rs` harness count by crate:

| Crate | Integration/conformance test files |
|---|---:|
| `mcp-agent-mail-db` | 32 |
| `mcp-agent-mail-cli` | 16 |
| `mcp-agent-mail-server` | 15 |
| `mcp-agent-mail-tools` | 6 |
| `mcp-agent-mail-conformance` | 6 |
| `mcp-agent-mail-core` | 5 |
| `mcp-agent-mail-search-core` | 3 |
| `mcp-agent-mail-storage` | 1 |
| `mcp-agent-mail-guard` | 1 |
| `mcp-agent-mail-share` | 0 |
| `mcp-agent-mail` | 0 |
| `mcp-agent-mail-wasm` | 0 |
| `mcp-agent-mail-agent-detect` | 0 |

## Coverage Legend

- `Behavioral`: exercises state transitions, algorithms, or multi-step workflows.
- `Contract`: checks output shapes, parity envelopes, validation payloads, or schema contracts.
- `Snapshot`: golden output, markdown, or UI/text render stability.
- `Stress/Perf`: concurrency, load, or latency envelopes.
- `Substitute lane`: coverage exists, but a stub/fake/mock/fixture stands in for a real dependency or user path.

## Inventory By Crate Cluster

### `mcp-agent-mail-core`

**Cluster: config, identity, models, metrics, setup, diagnostics**

- Strong inline coverage in [config.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/src/config.rs), [identity.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/src/identity.rs), [models.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/src/models.rs), [metrics.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/src/metrics.rs), [setup.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/src/setup.rs), [evidence_ledger.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/src/evidence_ledger.rs), and related support modules.
- Dedicated tests exist in [config_env_otel.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/tests/config_env_otel.rs), [agent_detect_integration.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/tests/agent_detect_integration.rs), [loom_update_max.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/tests/loom_update_max.rs), and [repro_overlap.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/tests/repro_overlap.rs).
- Coverage profile: mostly `Behavioral` + invariant testing, with some concurrency/repro-focused harnesses.
- Obvious note: core already contains a lot of serious local correctness testing; the main gap is not zero coverage, it is that many guarantees are module-local rather than exercised through cross-crate workflows.

**Cluster: ATC policy, labeling, fairness, adaptation, contamination, user surfaces**

- ATC coverage is heavily inline across many `atc_*` modules, including [atc_labeling.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/src/atc_labeling.rs), [atc_effect_semantics.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/src/atc_effect_semantics.rs), [atc_fairness.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/src/atc_fairness.rs), [atc_adaptation.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/src/atc_adaptation.rs), [atc_user_surfaces.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/src/atc_user_surfaces.rs), and nearby files.
- No dedicated `tests/` harness is scoped specifically to ATC end-to-end behavior inside this crate.
- Coverage profile: strong `Behavioral` and invariant coverage at module level.
- Obvious note: this is one of the highest-density logic areas in the repo, but the repo still lacks a single integration-style harness that proves the ATC state machine across core + DB + server boundaries from one place.

**Cluster: TOON / output formatting**

- Inline coverage exists in [toon.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/src/toon.rs).
- Dedicated integration harness exists in [toon_integration.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/tests/toon_integration.rs).
- Coverage profile: mix of `Behavioral` and `Contract`.
- Realism note: this is explicitly a `Substitute lane`; the integration tests use deterministic stub encoders from `scripts/` rather than a real live encoder install.

### `mcp-agent-mail-db`

**Cluster: schema, migrations, pool, cache, queries, explorer**

- Heavy inline coverage in [queries.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/src/queries.rs), [pool.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/src/pool.rs), [cache.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/src/cache.rs), [migrate.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/src/migrate.rs), [schema.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/src/schema.rs), [mail_explorer.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/src/mail_explorer.rs), and related files.
- Dedicated harnesses include [query_integration.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/query_integration.rs), [migration_tests.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/migration_tests.rs), [schema_migration.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/schema_migration.rs), [schema_invariants.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/schema_invariants.rs), [pool_exhaustion.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/pool_exhaustion.rs), [cache_golden.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/cache_golden.rs), [mail_explorer.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/mail_explorer.rs), and [atc_experience_lifecycle.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/atc_experience_lifecycle.rs).
- Coverage profile: strong mix of `Behavioral`, `Contract`, and some `Stress/Perf`, plus R0/R1 real-SQLite stateful invariant coverage for relational drift.
- Obvious note: DB coverage is one of the deepest in the workspace and already exercises migrations, lifecycle transitions, and failure handling, not just SQL shape. [schema_invariants.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/schema_invariants.rs) covers orphan recipients, message/thread consistency via `messages.thread_id`, ack/read ordering, reservation TTL/release drift, contact endpoints, and product links through one reusable invariant source. Build-slot expiry is explicitly marked as `build_slots:file_backed_external` because build slots are file-backed in `mcp-agent-mail-tools`, not relational rows in the DB schema.

**Cluster: search scope, ranking, filter/pagination, planner, quality**

- Inline search-related test blocks are distributed across many `search_*` modules.
- Dedicated harnesses include [scope_policy_property.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/scope_policy_property.rs), [filter_pagination.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/filter_pagination.rs), [diversity_dedup.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/diversity_dedup.rs), [query_assistance_explain.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/query_assistance_explain.rs), [golden_ranking.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/golden_ranking.rs), [search_quality.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/search_quality.rs), [search_v3_conformance.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/search_v3_conformance.rs), and [search_conformance_fuzz.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/search_conformance_fuzz.rs).
- Coverage profile: broad mix of `Behavioral`, `Contract`, property testing, and `Stress/Perf`.
- Realism note: the broader verification epic already calls out stub embedder/search lanes elsewhere; those realism exceptions should be catalogued precisely in `br-aazao.1.3`.

**Cluster: fault injection, load, soak**

- Dedicated harnesses include [fault_injection.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/fault_injection.rs), [load_bench.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/load_bench.rs), [load_concurrency.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/load_concurrency.rs), [stress.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/stress.rs), and [sustained_load.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/sustained_load.rs).
- Coverage profile: meaningful `Stress/Perf` presence instead of pure happy-path testing.
- Obvious note: the DB crate already owns much of the repo’s serious operational verification burden.

### `mcp-agent-mail-server`

**Cluster: server dispatch, MCP routing, resources, HTTP endpoints**

- Heavy inline coverage in [lib.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/src/lib.rs), [startup_checks.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/src/startup_checks.rs), [integrity_guard.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/src/integrity_guard.rs), [cleanup.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/src/cleanup.rs), and adjacent runtime files.
- Dedicated harnesses include [health_endpoints.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/tests/health_endpoints.rs), [workers.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/tests/workers.rs), [startup_compat.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/tests/startup_compat.rs), and [http_logging.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/tests/http_logging.rs).
- Coverage profile: mostly `Behavioral`, with some operational-contract checks.

**Cluster: ATC orchestration and execution capture**

- Major inline coverage in [atc.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/src/atc.rs) and ATC handling inside [lib.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/src/lib.rs).
- No dedicated `tests/` file focused only on ATC orchestration; coverage is mainly inline or indirect through broader server suites.
- Coverage profile: substantial `Behavioral` coverage, but integration-style proof remains fragmented.
- Obvious note: this is a high-risk boundary because it connects core policy, DB persistence, and outward operator surfaces.

**Cluster: TUI, mail UI, markdown, web/dashboard parity**

- Extremely dense inline test surface across `tui_*`, [mail_ui.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/src/mail_ui.rs), and [tui_screens/*](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/src/tui_screens).
- Dedicated harnesses include [golden_markdown_snapshots.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/tests/golden_markdown_snapshots.rs), [golden_snapshots.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/tests/golden_snapshots.rs), [ui_markdown_templates.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/tests/ui_markdown_templates.rs), [web_ui_parity_contract_guard.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/tests/web_ui_parity_contract_guard.rs), [tui_perf_baselines.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/tests/tui_perf_baselines.rs), [tui_soak_replay.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/tests/tui_soak_replay.rs), and [pty_e2e_search.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/tests/pty_e2e_search.rs).
- Coverage profile: a lot of `Snapshot` and parity coverage plus some `Behavioral`/PTY interaction testing.
- Obvious note: the UI surface is not untested; the remaining question is whether the current mix overweights snapshot contracts relative to real operator workflows.

**Cluster: fixture-rich scenario seeding**

- [fixture_matrix.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/tests/fixture_matrix.rs) seeds realistic multi-project datasets and emits artifact-rich reports.
- Coverage profile: `Behavioral` plus forensic artifact generation.
- Obvious note: this is a good building block for later realism and E2E closure work because it creates reusable non-trivial state.

### `mcp-agent-mail-cli`

**Cluster: command dispatch, mode gating, context, output, robot**

- Inline coverage is spread through [lib.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/src/lib.rs), [robot.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/src/robot.rs), [context.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/src/context.rs), [ci.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/src/ci.rs), [output.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/src/output.rs), [legacy.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/src/legacy.rs), and related files.
- Dedicated harnesses include [semantic_conformance.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/tests/semantic_conformance.rs), [mode_matrix_harness.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/tests/mode_matrix_harness.rs), [http_transport_harness.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/tests/http_transport_harness.rs), [integration_runs.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/tests/integration_runs.rs), [ci_integration.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/tests/ci_integration.rs), [security_privacy_harness.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/tests/security_privacy_harness.rs), and [tui_transport_harness.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/tests/tui_transport_harness.rs).
- Coverage profile: healthy `Behavioral` and parity coverage with explicit CLI-vs-MCP state comparisons.

**Cluster: JSON/help/golden/output stability**

- Dedicated harnesses include [cli_json_snapshots.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/tests/cli_json_snapshots.rs), [help_snapshots.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/tests/help_snapshots.rs), and [golden_integration.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/tests/golden_integration.rs).
- Coverage profile: mostly `Contract` and `Snapshot`.
- Obvious note: these tests are valuable, but they should not be mistaken for proof that the underlying workflow semantics are correct.

**Cluster: performance/security/share-specific harnesses**

- Dedicated harnesses include [perf_guardrails.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/tests/perf_guardrails.rs), [perf_security_regressions.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/tests/perf_security_regressions.rs), [share_archive_harness.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/tests/share_archive_harness.rs), [share_verify_decrypt.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/tests/share_verify_decrypt.rs), and [tui_accessibility_harness.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-cli/tests/tui_accessibility_harness.rs).
- Coverage profile: mixed `Behavioral`, `Contract`, and some `Stress/Perf`.

### `mcp-agent-mail-tools`

**Cluster: identity, messaging, contacts, reservations, products, search, macros**

- Inline coverage exists in [identity.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-tools/src/identity.rs), [messaging.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-tools/src/messaging.rs), [contacts.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-tools/src/contacts.rs), [reservations.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-tools/src/reservations.rs), [products.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-tools/src/products.rs), [search.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-tools/src/search.rs), [resources.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-tools/src/resources.rs), and [macros.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-tools/src/macros.rs).
- Dedicated harnesses include [agent_name_parity.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-tools/tests/agent_name_parity.rs), [contact_policy_parity.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-tools/tests/contact_policy_parity.rs), [messaging_error_parity.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-tools/tests/messaging_error_parity.rs), [reservation_error_parity.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-tools/tests/reservation_error_parity.rs), [system_error_parity.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-tools/tests/system_error_parity.rs), and [validation_error_parity.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-tools/tests/validation_error_parity.rs).
- Coverage profile: strong on `Contract` and supported-compatibility validation behavior; weaker on full multi-tool behavioral workflows inside the crate itself.
- Obvious note: higher-level behavior for tool composition appears to be validated mostly through server/CLI/E2E layers rather than rich direct tool integration tests.

### `mcp-agent-mail-share`

**Cluster: snapshot, scrub, bundle, crypto, deploy, wizard, probe, executor**

- Broad inline coverage exists in [snapshot.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-share/src/snapshot.rs), [scrub.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-share/src/scrub.rs), [bundle.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-share/src/bundle.rs), [crypto.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-share/src/crypto.rs), [deploy.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-share/src/deploy.rs), [wizard.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-share/src/wizard.rs), and neighboring modules.
- The crate has a `tests/` directory but no dedicated `tests/*.rs` harness files right now.
- Coverage profile: primarily module-local `Behavioral` testing.
- Obvious note: share is an obvious candidate for later cross-module integration coverage because the feature surface is broad but the dedicated integration harness count is currently zero.

### `mcp-agent-mail-search-core`

**Cluster: parsing, filtering, ranking, fusion, diversity, updater, cache, embedding jobs**

- Inline coverage is broad across [query.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-search-core/src/query.rs), [filter_compiler.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-search-core/src/filter_compiler.rs), [fusion.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-search-core/src/fusion.rs), [diversity.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-search-core/src/diversity.rs), [engine.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-search-core/src/engine.rs), [embedder.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-search-core/src/embedder.rs), and other search modules.
- Dedicated harnesses include [fault_injection.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-search-core/tests/fault_injection.rs), [parser_filter_fusion_rerank.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-search-core/tests/parser_filter_fusion_rerank.rs), and [query_assistance_explain.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-search-core/tests/query_assistance_explain.rs).
- Coverage profile: mixed `Behavioral` and fault-injection testing.
- Realism note: this cluster is one of the most likely places to rely on sanctioned substitutes for embedders or local model behavior; that needs explicit grading in `br-aazao.1.3`.

### `mcp-agent-mail-storage`

**Cluster: archive writing, commit coalescer, WBQ, archive root setup**

- Inline coverage lives in [lib.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-storage/src/lib.rs).
- Dedicated integration harness exists in [stress_pipeline.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-storage/tests/stress_pipeline.rs).
- Coverage profile: meaningful `Behavioral` and `Stress/Perf`.
- Obvious note: storage has fewer files, but its single dedicated harness is high-value because it targets the combined DB + Git pipeline under concurrency rather than just isolated helpers.

### `mcp-agent-mail-guard`

**Cluster: reservation enforcement, guard mode, env-driven gating**

- Inline coverage exists in [lib.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-guard/src/lib.rs).
- Dedicated harness exists in [guard_env_tests.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-guard/tests/guard_env_tests.rs).
- Coverage profile: `Behavioral`, with environment mutation serialized under test.
- Realism note: some scenarios necessarily fabricate archive/reservation files, which is appropriate, but should still be tagged as local-fixture rather than full real-path.

### `mcp-agent-mail-conformance`

**Cluster: supported Python compatibility plus Rust-native tools/resources/descriptions/error codes**

- Inline coverage in [main.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-conformance/src/main.rs) is minimal.
- Dedicated harnesses include [conformance.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-conformance/tests/conformance.rs), [conformance_debug.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-conformance/tests/conformance_debug.rs), [contact_enforcement_outage.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-conformance/tests/contact_enforcement_outage.rs), [error_code_parity.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-conformance/tests/error_code_parity.rs), [resource_description_parity.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-conformance/tests/resource_description_parity.rs), and [tool_description_parity.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-conformance/tests/tool_description_parity.rs).
- Coverage profile: overwhelmingly `Contract`.
- Authority note: the Rust implementation is the product authority. Legacy
  fixtures protect intentionally supported client-visible contracts; they do
  not require preserving legacy defects or architecture when a Rust-native
  invariant improves reliability, security, bounded work, or structured
  concurrency.
- Obvious note: the conformance layer is important but should not be confused with behavioral realism; it proves compatibility of envelopes and error surfaces more than end-user workflow truth. Real SQLite/archive/restart and mounted-transport evidence is decisive for workflow closure.
- Audit flag: the visible in-tree conformance fixture corpus is surprisingly small at the filesystem level and deserves a follow-up sanity check.

### `mcp-agent-mail`

**Cluster: server binary entrypoint / mode plumbing**

- Inline coverage exists in [main.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail/src/main.rs).
- No dedicated `tests/*.rs` harnesses.
- Coverage profile: light entrypoint coverage.
- Obvious note: this binary relies heavily on lower-layer verification; if CLI/server launch semantics drift, there is little crate-local integration protection.

### `mcp-agent-mail-wasm` (experimental, non-workspace)

**Cluster: WASM surface**

- Minimal inline coverage exists in [lib.rs](/data/projects/mcp_agent_mail_rust/experimental/mcp-agent-mail-wasm/src/lib.rs).
- No dedicated `tests/*.rs` harnesses.
- Coverage profile: thin.
- Obvious note: this is an explicit under-covered surface and already has a follow-on bead in the verification tree.

### `mcp-agent-mail-agent-detect`

**Cluster: agent detection helpers**

- Minimal inline coverage exists in [lib.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-agent-detect/src/lib.rs).
- No dedicated `tests/*.rs` harnesses.
- Coverage profile: thin.
- Obvious note: coverage exists, but this surface is still substantially lighter than the mainline crates.

## Cross-Crate Observations

- The repo is **not** short on tests in the aggregate. The real issue is uneven confidence quality.
- `db`, `server`, `cli`, and `core` already have substantial real verification mass.
- `tools` and `conformance` are strong on parity/validation contracts but lighter on deep behavioral flows at their own layer.
- `share`, `wasm`, `agent-detect`, and the `mcp-agent-mail` binary are the clearest coverage-depth laggards by crate.
- ATC logic has a lot of local correctness testing, but its cross-crate orchestration proof is still fragmented.
- Snapshot/golden/parity coverage is abundant in server/CLI surfaces; later beads should be careful not to mistake output stability for true workflow realism.

## Shell E2E Suite Inventory (`br-aazao.1.2`)

### Entry Surface

- The authoritative runner is `am e2e run --project <repo> [suite...]`, with suite discovery documented in [AGENTS.md](/data/projects/mcp_agent_mail_rust/AGENTS.md) and implemented via the CLI.
- [scripts/e2e_test.sh](/data/projects/mcp_agent_mail_rust/scripts/e2e_test.sh) is now a compatibility shim. By default it delegates to `am e2e run`; only `AM_E2E_FORCE_LEGACY=1` keeps the old in-script execution path alive.
- The common shell artifact contract is rooted in [scripts/e2e_lib.sh](/data/projects/mcp_agent_mail_rust/scripts/e2e_lib.sh): `e2e_init_artifacts()` creates `diagnostics/`, `trace/`, `transcript/`, `logs/`, and `screenshots/`, while `e2e_summary()` writes `summary.json`, `meta.json`, `metrics.json`, repro files, forensic indexes, and a validated `bundle.json`.

### Suite Topology

| Lane | Count | Shape | Representative files | Artifact richness |
|---|---:|---|---|---|
| Thin wrapper suites | 22 | `tests/e2e/test_*.sh` delegates directly to a sibling `scripts/e2e_*.sh` implementation | [test_http.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_http.sh), [test_cli.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_cli.sh), [test_tui_a11y.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_tui_a11y.sh), [test_share.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_share.sh) | Wrapper itself is thin; all useful logging comes from the delegated script |
| Direct common-harness suites | 102 | Suite sources [e2e_lib.sh](/data/projects/mcp_agent_mail_rust/scripts/e2e_lib.sh) and owns its assertions inline | [test_stdio.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_stdio.sh), [test_macros.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_macros.sh), [test_workflow_happy_path.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_workflow_happy_path.sh), [test_robot.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_robot.sh) | Rich default artifact set: trace, transcript, diagnostics, repro breadcrumbs, summary/meta/metrics, validated bundle manifest |
| Search V3 specialized harness suites | 4 | Suite sources [e2e_search_v3_lib.sh](/data/projects/mcp_agent_mail_rust/scripts/e2e_search_v3_lib.sh), which extends the base harness | [test_search_v3_http.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_search_v3_http.sh), [test_search_v3_stdio.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_search_v3_stdio.sh), [test_search_v3_shadow_parity.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_search_v3_shadow_parity.sh) | Richer-than-base: adds per-case request/response capture, ranking diffs, index metadata, and Search V3 run manifests |
| Optional-harness soak/stress wrapper | 1 | Suite can source `e2e_lib.sh` when present but still carries a standalone fallback | [test_soak_harness.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_soak_harness.sh) | Variable; richer when `e2e_lib.sh` is present, less uniform than the main harness lanes |

### Wrapper vs Direct Notes

- The wrapper lane is concentrated in legacy/compatibility-oriented suites where the canonical logic already lives under `scripts/`: archive, CLI, CI, console, dual-mode, HTTP, share, serve, and the heavier TUI flows.
- The direct lane is now the dominant path. Most suites under [tests/e2e](/data/projects/mcp_agent_mail_rust/tests/e2e) are not thin wrappers; they are full suites that source the common harness and own their assertions inline.
- The Search V3 lane is intentionally separate. It still inherits the base harness, but it layers additional ranking/index diagnostics under `test_logs/search_v3/...`, so it should not be treated as just another generic `e2e_lib.sh` consumer.
- The soak harness is the clearest outlier: it tries to reuse the common harness, but it is still designed to degrade gracefully if that harness is unavailable. That makes it useful operationally, but less uniform as a verification artifact producer.

### Harness Richness and Artifact Gaps

- The common harness is already materially richer than a “stdout + exit code” shell runner. It captures structured traces, environment snapshots with redaction, transcript summaries, repro breadcrumbs, fixture IDs, a machine-readable per-suite `manifest.json`, and a validated `bundle.json`.
- The remaining artifact-contract gaps are now mostly about consistency rather than missing structure. Case-level evidence is machine-readable after [br-aazao.8.1](br-aazao.8.1), but some suites still weaken enforcement with `e2e_summary || true`, and thin wrappers still add little observability of their own.
- Thin wrappers inherit richness from their delegated scripts, but the wrapper files themselves add almost no observability beyond the delegation comment and fallback invocation hints. That is acceptable for compatibility, but not a substitute for auditing the underlying script.
- Several suites explicitly weaken artifact enforcement by tolerating summary failure on some paths with `e2e_summary || true`. Representative examples live in [scripts/e2e_http.sh](/data/projects/mcp_agent_mail_rust/scripts/e2e_http.sh), [scripts/e2e_console.sh](/data/projects/mcp_agent_mail_rust/scripts/e2e_console.sh), [scripts/e2e_share.sh](/data/projects/mcp_agent_mail_rust/scripts/e2e_share.sh), [scripts/e2e_tui_full_traversal.sh](/data/projects/mcp_agent_mail_rust/scripts/e2e_tui_full_traversal.sh), and [tests/e2e/test_http_streamable.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_http_streamable.sh).
- One suite calls out a known harness weakness directly: [test_check_inbox.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_check_inbox.sh) documents that `e2e_summary` may fail because of a pre-existing bug in `e2e_write_server_log_stats`, then suppresses the failure. That is a real artifact-confidence gap, not just a stylistic nit.
- Compatibility fallback breadcrumbs remain widespread in suite headers. That is helpful operationally, but it means the docs/comments still normalize the deprecated shim path almost everywhere even though `am e2e run` is the authoritative interface now.

## Realism Clues Already Visible

- [toon_integration.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/tests/toon_integration.rs) explicitly uses deterministic stub encoders.
- The verification epic already calls out stub embedder / stub engine lanes in search-related coverage.
- The verification epic also calls out stubbed LLM completions, mock release artifacts, and fake repo/owner-state scenarios that still need explicit realism grading.
- [guard_env_tests.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-guard/tests/guard_env_tests.rs) and similar harnesses correctly use local synthetic fixtures for isolated policy checks; these should be treated as local-fixture confidence, not full real-path workflow proof.

## Realism Grade Rubric (`br-aazao.1.3` / `br-aazao.2.1`)

- `R0 Real-path`: production code paths exercised with the real runtime and durable state machinery. Local tempdirs and ephemeral DB files are fine if the test is still using the real engine rather than a substitute.
- `R1 Deterministic local fixture`: real code over synthetic local files, fixture payloads, or controlled repo/archive layouts. Good for logic and migration confidence, weaker for external integration claims.
- `R2 Sanctioned substitute`: an intentional offline stand-in that preserves a meaningful contract boundary, but is still not the real dependency. Good for repeatability, not enough for sign-off on the replaced dependency.
- `R3 Mock / stub / fake lane`: explicit fake behavior or mocked external surface. Useful for branch coverage and control flow, but should be called out as realism debt when it sits on a critical path.
- `R4 Thin / fragmented / unowned`: little direct coverage, or coverage only exists indirectly through lower layers. These surfaces need explicit ownership before confidence claims mean much.

### Classification Rules

- Classify by the strongest dependency that was replaced, not by the test name. A test called “integration” can still be `R2` or `R3` if it swaps out the critical dependency.
- “Uses the real binary/runtime” is not enough for `R0` if the decisive external truth source is mocked. Real CLI plus mocked release API is still not `R0` for self-update confidence.
- Tempdirs, ephemeral SQLite files, loopback HTTP, and locally created Git repos still count as `R0` or `R1` when the real engine is under test and the substitute is only the environment setup.
- `R1` and `R2` are not interchangeable. `R1` keeps the real subsystem and controls its inputs; `R2` swaps the dependency but keeps a meaningful contract boundary.
- `R3` is for explicit fake behavior, not for “just offline.” If the test would pass with behavior that could never happen in production without the stub, it belongs in `R3`.
- `R4` is not a failure state by itself. It is a bookkeeping signal that the surface still lacks enough direct proof to support strong claims.

### Repo Examples By Grade

| Grade | Meaning in this repo | Representative examples |
|---|---|---|
| `R0 Real-path` | Real engine, real state transitions, real durable stores, no substituted dependency on the claim being made | [atc_experience_lifecycle.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/atc_experience_lifecycle.rs), [query_integration.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/query_integration.rs), most direct shell suites using [e2e_lib.sh](/data/projects/mcp_agent_mail_rust/scripts/e2e_lib.sh) against the real binaries |
| `R1 Deterministic local fixture` | Real subsystem over synthetic local data or controlled archive/repo layout | reconstruct/archive/share tests that synthesize archive trees or lock files; isolated guard/storage/share fixture-driven policy tests |
| `R2 Sanctioned substitute` | Contract-preserving offline stand-in that is intentionally second-best evidence | [toon_integration.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/tests/toon_integration.rs), [test_toon.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_toon.sh) with [toon_stub_encoder.sh](/data/projects/mcp_agent_mail_rust/scripts/toon_stub_encoder.sh) |
| `R3 Mock / stub / fake lane` | Explicitly mocked or fake behavior used to force branches or simulate unavailable services | [test_llm.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_llm.sh), [test_self_update.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_self_update.sh), search `StubEngine` / `StubEmbedder` harnesses in [engine.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-search-core/src/engine.rs) and [fs_bridge.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-search-core/src/fs_bridge.rs) |
| `R4 Thin / fragmented / unowned` | Surface has little direct proof, or only indirect proof through lower layers | [crates/mcp-agent-mail/src/main.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail/src/main.rs), [experimental/mcp-agent-mail-wasm/src/lib.rs](/data/projects/mcp_agent_mail_rust/experimental/mcp-agent-mail-wasm/src/lib.rs), [crates/mcp-agent-mail-agent-detect/src/lib.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-agent-detect/src/lib.rs) |

### How The Taxonomy Applies Across Test Lanes

| Lane | What `R0` means | Common lower-grade patterns | Review implication |
|---|---|---|---|
| Unit / inline `#[cfg(test)]` | Real state machine, parser, DB/query path, or algorithm with no substituted dependency on the claim surface | tempdir/archive fixtures (`R1`), stubbed collaborators (`R2`/`R3`) | Unit tests can absolutely be `R0`; the distinction is realism of the exercised dependency path, not test size |
| Conformance / parity | Real implementation checked against a reference contract, schema, or golden fixture | reference-only snapshots and format fixtures often land in `R1`; stub-backed parity harnesses land in `R2` or `R3` | Passing conformance proves contract shape, not necessarily real operational behavior |
| E2E shell / workflow | Real binaries, real HTTP or stdio transport, real local stores, and no mocked decisive dependency for the claim | wrapper-only observability (`still R0 but weaker evidence quality`), mocked release/LLM endpoints (`R3`), stub encoders (`R2`) | “E2E” is not automatically `R0`; if the critical dependency is mocked, the workflow still needs compensating real-path coverage elsewhere |

### Program-Level Use

- Use this taxonomy in review comments, bead descriptions, and final sign-off instead of vague phrases like “real enough” or “integration-ish.”
- When a test mixes layers, record the highest-confidence claim it can honestly support. Do not let one real component upgrade the whole test if the decisive dependency is still fake.
- Future beads should reuse these grades directly and only add narrower subsystem-specific rules, not invent a parallel vocabulary.

## Prioritized Realism And Ownership Ledger (`br-aazao.1.3`)

| Surface | Current grade | Evidence | Priority | Expected owner / next bead |
|---|---|---|---|---|
| Real DB lifecycle and query orchestration | `R0 Real-path` | [atc_experience_lifecycle.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/atc_experience_lifecycle.rs) and [query_integration.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-db/tests/query_integration.rs) explicitly exercise real SQLite, real migrations, real queries, and real FTS with no mocks | Critical-path confidence already present; preserve it | `br-aazao.5` should extend this style when closing remaining core/DB/storage/guard gaps |
| Direct transport/workflow E2E suites using the common harness | `R0 Real-path` with observability debt | Most `tests/e2e/test_*.sh` suites invoke the real binaries and real local HTTP/stdio paths via [e2e_lib.sh](/data/projects/mcp_agent_mail_rust/scripts/e2e_lib.sh), but artifact structure is still uneven and wrapper suites hide delegated logic | High | `br-aazao.8.1`, `br-aazao.9`, `br-aazao.10`, and `br-aazao.11` own the remaining artifact and matrix closure work |
| TOON encoder integration and golden capture | `R2 Sanctioned substitute` | [toon_integration.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-core/tests/toon_integration.rs) and [test_toon.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_toon.sh) intentionally rely on [toon_stub_encoder.sh](/data/projects/mcp_agent_mail_rust/scripts/toon_stub_encoder.sh) and [toon_stub_encoder_fail.sh](/data/projects/mcp_agent_mail_rust/scripts/toon_stub_encoder_fail.sh) instead of a real encoder install | High: user-visible formatting surface, but current proof is offline-contract only | `br-aazao.3` should replace or explicitly isolate this lane with real-path inputs |
| Search semantic/embedder engine adapter tests | `R3 Mock / stub / fake lane` | Search-core and DB search modules use `StubEngine`, `StubLifecycle`, and `StubEmbedder` in files like [engine.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-search-core/src/engine.rs), [fs_bridge.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-search-core/src/fs_bridge.rs), [two_tier.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-search-core/src/two_tier.rs), and [updater.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-search-core/src/updater.rs) | High: search quality claims are realism-sensitive | `br-aazao.4` owns stub embedder / stub engine isolation or replacement |
| LLM-assisted thread summarization E2E | `R3 Mock / stub / fake lane` | [test_llm.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_llm.sh) declares itself “stubbed, offline” and forces `MCP_AGENT_MAIL_LLM_STUB=1` for deterministic output | High: product surface exists, but current evidence is explicitly synthetic | `br-aazao.4` should separate sanctioned offline smoke from any real-model confidence claims |
| Self-update / installer release-flow E2E | `R3 Mock / stub / fake lane` | [test_self_update.sh](/data/projects/mcp_agent_mail_rust/tests/e2e/test_self_update.sh) uses mocked release endpoints, local HTTP, and tiny synthetic payloads; related install/fresh-install suites also build fake destinations and fake tool installations | High: install/update failures are operator-facing and recent regressions proved this path is fragile | `br-aazao.3` should own real-path release/install inputs and demote the mock lane to explicit substitute coverage |
| Share / reconstruct / archive salvage tests with synthetic repo data | `R1 Deterministic local fixture` | Share, deploy, storage, and reconstruct coverage often uses fake encrypted blobs, fake archive trees, or fake lock ownership to drive recovery logic, which is appropriate for fault isolation but not equivalent to full live archive round-trips | Medium | `br-aazao.5` and `br-aazao.7` should preserve the fixture lanes but add more end-to-end archive/recovery proof where the workflow matters |
| Binary entrypoints, WASM, and agent-detect | `R4 Thin / fragmented / unowned` | [crates/mcp-agent-mail/src/main.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail/src/main.rs), [experimental/mcp-agent-mail-wasm/src/lib.rs](/data/projects/mcp_agent_mail_rust/experimental/mcp-agent-mail-wasm/src/lib.rs), and [crates/mcp-agent-mail-agent-detect/src/lib.rs](/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-agent-detect/src/lib.rs) have notably lighter direct harness coverage than the mainline crates | Medium, but easy to forget | `br-aazao.7` is the obvious home for WASM/agent-detect closure; entrypoint/runtime surface follow-up should also feed `br-aazao.6` where CLI/server behavior is shared |

### Critical-Path Gaps To Treat As Realism Debt, Not “More Tests”

- `TOON`: current coverage proves the envelope contract, not a real encoder deployment. This is a release-confidence gap, not a missing-assertion nit.
- `Search + embedder + LLM`: these lanes already have good algorithm and contract coverage, but the substitutes are sitting on product-critical ranking and summarization paths. They need explicit realism boundaries.
- `Installer + self-update`: the mocked release/test-install lanes are useful, but recent live failures show they cannot be mistaken for production-proof coverage.
- `Shell E2E artifacts`: the harness now has both `manifest.json` and `bundle.json`, but summary-failure suppression and wrapper-level observability still leave forensic blind spots in some suites.

### Secondary Gaps Where Ownership Matters More Than Raw Test Count

- `share`, `wasm`, `agent-detect`, and the binary entrypoint surfaces are the clearest places where coverage depth is still thin enough to warrant dedicated closure beads.
- Local-fixture tests in guard/storage/share are doing the right job for narrow policy/fault logic. The missing piece is not deleting those tests; it is pairing them with a few higher-level real-path proofs where they currently stand alone.

## Sanctioned Substitute Policy (`br-aazao.2.2`)

- Default rule: if the decisive dependency can be exercised locally with the real binary, real transport, real storage, or real protocol boundary, prefer `R0` or `R1`. `R2` and `R3` are exceptions, not the default lane.
- Allowed substitute classes:
  - `R1 Deterministic local fixture` for synthetic local inputs that still drive the real engine, parser, DB, archive, Git, transport, or rendering stack.
  - `R2 Sanctioned substitute` only when the stand-in preserves a meaningful contract boundary and exists to make the lane deterministic, offline, or affordable enough to run regularly.
  - `R3 Mock / stub / fake lane` only for narrow branch forcing, fault injection, or explicit contract smoke where the test clearly does not claim full operational realism.
- Disallowed substitute classes:
  - any fake binary, mocked service, stub encoder, stub embedder, or stub LLM path presented as the only proof for a production-facing claim;
  - any substitute that can produce behavior impossible in production but is not labeled as `R3`;
  - any substitute lane that lacks a compensating real-path reference and still claims the feature is “covered.”

### Compensation Rules By Dependency Class

| Dependency class | Can a substitute exist? | Minimum compensating real-path evidence |
|---|---|---|
| SQLite / archive / filesystem / Git durability | `R1` yes, `R2/R3` only for narrow fault forcing | At least one `R0` or strong `R1` lane must prove the real DB/archive/Git path that the user or operator depends on |
| MCP stdio / HTTP transport | `R1` yes for payload shaping, `R3` only for isolated failure injection | Real stdio and/or real loopback HTTP E2E must exist somewhere in the stack before the transport claim is considered closed |
| CLI binaries, installer, self-update artifacts | `R3` allowed for offline smoke and hostile-edge forcing only | Real binary invocation plus at least one real install/update artifact lane must exist before release confidence is claimed |
| TUI / robot / dashboard surfaces | fixture-driven rendering tests are fine | At least one live operator-facing path must exercise navigation, input, and output on the real surface before sign-off |
| Search / embedder / LLM paths | substitutes may exist for offline determinism | Stub rankers, embedders, or LLMs do not prove quality; real engine/model evidence or a narrowly scoped contract-only claim is required |
| Share / export crypto and hosting flows | synthetic bundles are fine for narrow corruption cases | Closure requires at least one real bundle/export/verify path over real crypto and filesystem state; hosted verification claims need a real deploy/verify lane |

### Annotation Rules For `R2` And `R3`

- Every substitute-based test or suite must name the replaced dependency in a nearby comment, module docstring, or suite banner.
- Every substitute-based lane must state its realism grade (`R2` or `R3`) and what claim it does and does not support.
- Every substitute-based lane must cite the compensating real-path evidence or the owning bead for that missing evidence.
- Reviews should reject substitute-based additions that do not meet those annotation rules, even if the test itself is technically useful.

## Coverage Closure And Sign-Off Criteria (`br-aazao.2.3`)

- A surface is only “closed” when the highest-value user or operator claim has a non-fragile `R0` or explicitly adequate `R1` lane, not just because total test count is high.
- Remaining `R2` and `R3` lanes must be enumerated, justified, and linked to compensating real-path evidence or an open owner bead.
- Closure is per surface, not per repository. Search quality, installer reliability, and DB durability can be at different closure states at the same time.

### Closure Criteria

- `Closed`: decisive path has real-path evidence at the layer where failure matters, substitute lanes are disclosed, and repro/artifact evidence is good enough for later review.
- `Conditionally closed`: primary real-path evidence exists, but there is still a tracked realism or observability debt that does not invalidate the core claim.
- `Open`: decisive path is still carried mainly by `R2`, `R3`, or `R4`, or the real-path lane is missing for the claim being made.

### Blocking Severity

| Severity | Meaning |
|---|---|
| Release-blocking | missing real-path proof for installer/update, transport, persistence, crypto/share, search quality, LLM quality, or other operator/user-critical claims |
| Merge-blocking | new substitute lane without annotation/compensation, a regression that downgrades an existing surface’s realism grade, or a new feature with no stated verification plan |
| Documentation-only debt | known non-critical realism debt that is already disclosed, graded honestly, and owned by a concrete follow-on bead |

### Sign-Off Template For Later Beads

- `Surface`: subsystem, command, or workflow being signed off.
- `Claim`: the specific behavior being asserted as covered.
- `Primary evidence`: the strongest `R0`/`R1` lane supporting the claim.
- `Residual substitute lanes`: any `R2`/`R3` lanes that remain relevant.
- `Compensating real-path coverage`: where the substitute debt is paid down elsewhere.
- `Blocking status`: `release-blocking`, `merge-blocking`, or `documentation-only debt`.
- `Owner bead`: the bead that owns any remaining closure work.
- `Decision`: `closed`, `conditionally closed`, or `open`.

## Obvious Follow-On Targets

- `br-aazao.3`: replace the biggest fake-binary, stub-encoder, and mock-release lanes with real-path inputs where that confidence claim matters.
- `br-aazao.4`: isolate or replace the search/embedder/LLM substitute lanes so ranking and summarization realism claims stay honest.
- `br-aazao.8.4`: standardize transcript capture, server logs, and state snapshots so the richer manifest/bundle contract stays consistently useful across suites.
- `br-aazao.5` / `6` / `7`: use the per-crate laggards above to drive concrete closure work instead of broad “add more tests” efforts.

## Completion Bar For `br-aazao.1`

This ledger satisfies the `br-aazao.1` audit parent if future beads can now point to one file for:

- which crates already have inline test density
- which crates already have dedicated integration/conformance harnesses
- where coverage is primarily behavioral vs contract/snapshot
- how the shell E2E surface is actually partitioned between wrappers, direct suites, and specialized harnesses
- which major surfaces are presently `R0` / `R1` / `R2` / `R3` / `R4`
- which downstream beads own the most important realism and coverage gaps

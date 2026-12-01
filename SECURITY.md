# Security Policy

Thanks for helping keep MCP Agent Mail safe. This file explains how to report a
vulnerability and summarizes the project's security posture and hardening knobs.

## Reporting a vulnerability

**Please report security issues privately — do not open a public issue for an
unpatched vulnerability.**

- Preferred: use GitHub's **[Private Vulnerability Reporting](https://github.com/Dicklesworthstone/mcp_agent_mail_rust/security/advisories/new)**
  ("Report a vulnerability" under the repository's *Security* tab). This opens a
  confidential advisory thread between you and the maintainer.
- Alternative: email the maintainer (see the GitHub profile for
  [@Dicklesworthstone](https://github.com/Dicklesworthstone)) with `SECURITY
  [mcp_agent_mail_rust]` in the subject.

When reporting, include where possible: affected version/commit, the deployment
shape (loopback-only vs exposed, auth configured or not), a `file:line`
reference or minimal reproduction, and the impact you believe it has. Static
review notes are welcome too — see [#149](https://github.com/Dicklesworthstone/mcp_agent_mail_rust/issues/149)
for the kind of report that is genuinely useful.

There is no formal SLA (this is a solo-maintained project), but credible reports
are taken seriously and acknowledged as bandwidth allows. Please give a
reasonable window to ship a fix before public disclosure.

## Supported versions

Upstream supports its latest released version on `main`. This fork is an
evaluation security stack requiring a reviewed pinned source revision and native
qualification before adoption; upstream releases do not include these changes.

## Threat model (read this first)

This fork targets a private instance controlled by one operator, coordinating
that operator's agents. It does not provide multi-tenancy or isolation from a
hostile process sharing the OS account. Keep the mailbox, configuration and
approved project directories on a private filesystem.

Set `PROJECT_ALLOWED_ROOTS` to existing absolute project directories in the
process environment or operator configuration. An empty list grants no project
authority; filesystem roots are rejected. Project-local `.env` files cannot
expand these roots, change HTTP authority or disable messaging security defaults.
MCP resource project lookups and project catalogs apply the same approved-root
policy. Attachment sources inside the current project may use relative or
absolute paths. An absolute source outside that project requires the operator's
`ALLOW_ABSOLUTE_ATTACHMENT_PATHS=true` and must still resolve inside another
approved root. A project-local `.env` cannot enable this option; relative path
escapes and sources outside every approved root are refused.

Approved roots constrain MCP project resolution and attachment filesystem
admission. They do not create per-project mailbox access control: authenticated
reader/writer roles and human mailbox views are instance-wide, and product
aggregates can read existing mailbox records. Use separate instances and OS
accounts when that separation is required.

Web commands require a separate server-only `HTTP_OPERATOR_BEARER_TOKEN` of at
least 32 bytes, distinct from `HTTP_BEARER_TOKEN`. Ordinary bearer credentials
and JWT writer roles can read the web UI but cannot mutate it. Without an
operator credential, web commands are disabled. Keep this credential out of
agent client configuration; it does not replace MCP authentication and cannot
authenticate MCP calls. A browser session issued from it can send HumanOverseer
interventions and mark agents' mail read without their MCP ownership proofs.
Give that authority only to trusted operators. Local CLI/TUI operator actions
remain subject to the private OS-account trust boundary.

Session identity and fail-closed sending are enabled by default. Authenticate
each HTTP request, initialize the MCP session, retain `Mcp-Session-Id`, and
establish the agent identities that session may use. A name alone grants no
ownership of an existing agent.

Agent registration tokens authorize reconnecting; an established MCP session
holds a separate ownership proof. Rotating or revoking a registration token does
not revoke that existing proof. Active HTTP MCP sessions can refresh their
24-hour idle timeout indefinitely, and stdio proofs last for the process.
Compromise recovery must terminate affected sessions and rotate compromised
credentials, keeping compromised clients disconnected throughout. Restarting
the server clears HTTP session proofs; stopping the stdio process clears its
proofs. Token rotation alone is insufficient.

Canonical path checks constrain projects and attachment sources, but they do
not eliminate races with a process that can replace directories or symlinks
between validation and use. Private, operator-controlled filesystem ancestry
remains part of the security contract.

The full, living threat model — assets, adversaries, attack surfaces, and
mitigations — lives in [`docs/SPEC-threat-model.md`](docs/SPEC-threat-model.md).

## Security posture

- `#![forbid(unsafe_code)]` across all workspace crates — no `unsafe` in
  production code.
- Fully parameterized SQL (`?` binds) throughout the DB crate; no string-built
  query values.
- Git is invoked via libgit2 / argv arrays, never a shell — no command
  injection via message subjects, bodies, or branch names.
- Path inputs are slugified and component-validated against traversal
  (`..`, absolute paths, `.git`) and symlink escape from `STORAGE_ROOT`.
- Markdown → HTML is sanitized with `ammonia` (tag/scheme/attribute allowlists);
  templates use autoescaping.
- HTTP handlers run under a panic firewall (`catch_unwind` + admission control)
  so a malformed request cannot crash the daemon.
- Mutating web-UI (`/mail/`) routes are CSRF-guarded (require
  `Content-Type: application/json` and a same-origin/allowlisted
  `Origin`/`Referer`).
- Baseline security response headers (`X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`) ride on every
  response.
- Bearer-token comparison is constant-time.
- Dependency policy lives in
  [`.github/workflows/supply-chain-audit.yml`](.github/workflows/supply-chain-audit.yml).
  Workflow source and dependency updates require native validation and required
  status checks before they can support a release claim. See the
  [security evidence ledger](docs/VERIFICATION_COVERAGE_LEDGER.md#fork-security-migration).

## Release trust model

This fork permits installation only from a reviewed, full 40-character source
commit using the source installer with
`--from-source --version <reviewed-tag> --source-revision <full-commit>`.
The reviewed commit must contain the same source-build policy. Retain its locked
dependency graph and build receipts; review and qualify a new revision before
upgrading. Fork self-update and downloaded-release installation are disabled,
including the PowerShell installer. Do not use upstream install commands or
replace these binaries with upstream releases: upstream signatures authenticate
upstream code, not this fork's security changes. An internal release/signing
authority has not been established.

Publishable share bundles clear registration tokens and rebuild the database.
Private restoration archives intentionally retain credentials and remain
sensitive backups, with Unix mode `0600`. Support-bundle redaction is best effort;
it cannot prove arbitrary unlabeled secrets are absent from free text.

The following describes inherited upstream release verification, not permission
to install those binaries into the hardened fork deployment:

- **Releases v0.3.31 and later** are built and published by the maintainer's
  own release infrastructure, not GitHub Actions. Each release ships a
  `SHA256SUMS` manifest and a detached **minisign** signature
  (`SHA256SUMS.minisig`) made with the maintainer-held release key
  (id `1BBD79B28BF718D0`; the public key is pinned inside `install.sh` and
  `install.ps1`). The installers verify the signature over the exact manifest
  bytes, then verify each archive's SHA-256 against the authenticated
  manifest, before extraction. A missing `minisign` binary, manifest,
  signature, or checksum entry aborts the install.
- Upstream `am self-update` enforces the same model with a built-in pure-Rust
  minisign verifier (no `minisign` executable needed): it downloads
  `SHA256SUMS` and `SHA256SUMS.minisig`, verifies the signature over the exact
  manifest bytes against the release keys embedded in the binary, and only
  then trusts the archive digest. The signature's key id selects the trusted
  key, so rotating the release key means shipping a release that trusts both
  keys before signing with the new one. An unsigned, tampered, or
  unknown-key manifest aborts the update before any binary is replaced; the
  updater cannot install pre-v0.3.31 releases (use the installer for those).
- **Releases before v0.3.31** were built by GitHub Actions and are verified
  with the original Sigstore/cosign keyless path: a per-archive
  `.sigstore.json` bundle validated against the literal
  `dist.yml@refs/tags/<tag>` workflow identity and the GitHub Actions OIDC
  issuer. The installers keep this path intact for installing old versions.
- **Why the change**: releases are no longer produced by GitHub Actions, so
  no new release can carry a certificate for the Actions workflow identity —
  the old requirement had become unsatisfiable (v0.3.30 shipped without
  bundles and the installer failed closed everywhere). The trust anchor moved
  from "GitHub's CI identity for this repository" to "a signing key the
  maintainer controls", the same model used across the maintainer's other
  released tools. Verification remains fail-closed in both models.

## HTTP and browser migration

HTTP startup requires a bearer token of at least 32 bytes, supplied through
`HTTP_BEARER_TOKEN` or a private `HTTP_BEARER_TOKEN_FILE`, or configured JWT
authentication. JWT mode requires issuer and audience configuration; tokens
must contain matching `iss` and `aud`, current or past `iat`, and future `exp`
with `exp > iat` and a lifetime no longer than one hour. Shared JWT secrets must
also contain at least 32 bytes. Expired, future-issued and incomplete tokens are
rejected. The localhost bypass flag and disabled RBAC are rejected at startup.
Untrusted browser Origins are rejected across routes; CORS requires explicit
origins and cannot use `*`. Configure rate limiting for the expected workload.

Open `/mail` or `/mail/login` without credentials in the URL. Enter the separate
operator credential to enable web commands; ordinary agent credentials provide
web reads only. `POST /mail/auth/session` requires Authorization,
JSON and a trusted Origin; `POST /mail/auth/logout` revokes the presented session.
The resulting cookie is HttpOnly, SameSite=Strict and scoped to `/mail`. Sessions
expire after 30 minutes idle, eight hours absolute, or the authenticating JWT's
expiry, whichever occurs first. Logout, process restart and a changed configured
authentication authority invalidate sessions. Cookie credentials never authorize
MCP calls or override an explicitly invalid Authorization header. `/mail` reads
require a configured reader or writer role; mutations additionally require
operator authority from the separate credential. JWT writer roles alone do not
grant that authority.
The `/web-dashboard` namespace remains deferred.

Rotate credentials previously exposed in query strings and remove those URLs
from bookmarks, browser history and proxy logs. Generated links no longer carry
secrets, and `?token=` does not authenticate. JWT signing-key removal at the
issuer does not immediately revoke an already minted browser session; its JWT
expiry bounds continued access. Restart the instance to revoke all sessions.

Browser sign-in requires a real loopback peer and loopback Host without forwarded
metadata, or a loopback TLS proxy with an explicitly allowed exact public HTTPS
origin and `X-Forwarded-Proto: https`. The proxy must overwrite forwarded metadata
and prevent direct access to its backend. Remote plaintext sign-in is refused.
Set `APP_ENVIRONMENT=production` for deployments behind TLS. Remote JWKS requires
HTTPS and key retrieval refuses redirects; configure the final key URL. The
development HTTP exception is limited to loopback JWKS endpoints.
JWKS keys are fresh for one minute. Refresh failures or an in-progress refresh
may reuse them only until five minutes after the last successful fetch; token
validation does not renew that deadline. After that, authentication fails closed
until a successful fetch. A browser cookie already issued remains bounded by its
original JWT expiry, which can extend beyond the key-cache deadline by up to one
hour.

Plain HTTP loopback browser sessions trust other local listeners: cookies are
not scoped by port, so another process serving the same hostname and `/mail`
path can receive the cookie if the operator visits its port. HttpOnly and
SameSite do not prevent this. Use a dedicated HTTPS origin and trusted TLS proxy
when hostile local listeners are in scope. This exception does not establish a
secure shared-machine or multi-tenant deployment.

New Unix archive directories are created with mode `0700`, and sensitive content
and temporary files use `0600`; Git initialization is restricted as well. Existing
installation directories are not silently chmodded. Preview
`am doctor fix --only fm-archive-state-files-insecure-permissions --dry-run`:
regular-file permission repairs use the reversible doctor framework, while
permissive directories and scan failures remain operator-remediated findings.
Windows ACL isolation has not been established. SQLite, Git history, backups and
exports remain plaintext at rest; use private storage and volume encryption.

Managed services created by `am service install` keep bearer tokens in an
atomically written `0600` file under the canonical user config directory. The
systemd unit and launchd plist contain its path, never its contents, and are also
written with `0600` permissions. Reinstall an existing service after upgrading to
remove legacy inline credentials. Explicit token-file failures block startup;
they do not select unauthenticated operation. This protects against disclosure
through service definitions and manager metadata, not other processes running
under the same OS account. Previously exposed credentials should be rotated.

See the [Configuration](README.md#configuration) and
[Limitations](README.md#limitations) sections of the README for the full set of
knobs.

## Fork dependency advisory adjudication

The raw `cargo-audit --deny warnings --json` result is preserved, including its
failure exit status, stderr and all advisory entries. The independent raw
cargo-deny advisory result is also retained; its preexisting exceptions remain
visible in `deny.toml`. Neither raw result is described as patched or clean.
The separate qualified policy depends on successful Linux and macOS native
checks and security tests, plus a successful dependency inventory. Runtime bans
remain unconditional. A failed or missing native job prevents qualification.

`.github/security-advisory-policy.json` admits only the exact reviewed lockfile,
15 advisory/package/version tuples and four normal/build graphs: default and
portable on x86_64 Linux and aarch64 macOS. Sorted, deduplicated Cargo tree rows
retain every observed feature context; source checkout paths alone are
normalized. Any new advisory, warning category, version, registry source,
checksum, caller source, feature context or profile requires a fresh review.
The reviewed advisory document hashes are also pinned, so an updated affected
function range or workaround on an existing advisory cannot be silently admitted.
Even removal of a known advisory requires an explicit policy update. These
preconditions do not cover Windows, custom features, dev-only consumers, or
operator overrides of compiler flags.

Each native runner collects its own default and portable graphs using
`cargo --color never tree`; a cross-target graph collected on another host
cannot substitute for either native profile. Collection runs before compiler
checks and preserves both graphs for review even when qualification remains
blocked. It does not qualify advisories. The final job independently requires
both native receipts, exact host/target identities, source witnesses and all
four reviewed graph hashes. ANSI escape sequences are rejected as malformed
evidence. Missing or unreviewed hashes block qualification. The four native
baselines were inspected from [run 46552840529](https://github.com/gh-atuzhikov/mcp_agent_mail_rust/actions/runs/46552840529),
whose receipts identify source `8c820b80c0bacdf6aa5fffcb96e0ec91b6aa8bc1`.
This establishes graph evidence only; final qualification still requires
successful native checks and matching receipts for the final candidate.

The first Linux run exposed host-build differences that the earlier macOS-host
cross-target inventory missed: encoding_rs 0.8.44 selects core_detect 1.0.0 on
x86/x86_64, and curve25519-dalek's target-specific dependency includes its
0.1.1 derive macro. Six macOS Objective-C host-build dependencies disappear.
These packages were already pinned by the same lockfile. Their registry
checksums and the selecting manifests are now source witnesses too. The
reviewed Linux default and portable graphs include these rows; no host rows are discarded
to force the two platforms to match.

The reviewed dispositions are:

- Four maintenance notices: basic-toml 0.1.10, chrono 0.4.45, paste 1.0.15 and
  proc-macro-error2 2.0.1. These are reported as maintenance debt, not
  vulnerability fixes.
- Nine heapless 0.8.0 unsoundness notices (RUSTSEC-2026-0574 through 0582).
  The reviewed production ingress is gix-hash 0.28.1 through faster-hex 0.10.1.
  Its `std` feature enables `alloc`; `src/encode.rs` selects heapless only under
  `cfg(not(feature = "alloc"))`. Every faster-hex context in all four graphs
  must retain `alloc`. The affected function ranges in RUSTSEC-2026-0579
  additionally exclude 0.8.0. The heapless lock entry remains present.
- lru 0.16.4 (RUSTSEC-2026-0253), present in default/hybrid graphs through
  Tantivy 0.26.2. Every production use is in `src/store/reader.rs`:
  `LruCache<usize, Block>` calls `get`, `put` and `len`. The advisory requires
  a key destructor panic during `pop` followed by cache reuse; these call sites
  neither call `pop` nor use a key with a destructor. This disposition does
  not apply to arbitrary lru consumers.
- curve25519-dalek 4.1.3 (RUSTSEC-2026-0620) remains through Ed25519 v2 and
  X25519 v2. The reviewed 4.x family has no compatible published fix.
  `.cargo/config.toml` and release/CI flags select its supported `serial`
  backend on x86_64. Native CI must compile the actual 4.1.3 package with
  ordinary flags and explicit AVX-512 target features and produce only
  `curve25519_dalek_backend="serial"` in both compiler cfg outputs.
  Source-bound artifacts record their hashes, exact commit, policy and lockfile.
  The separate 5.x instance is upgraded to 5.1.0.

The checker verifies registry lock checksums and hashes the actual downloaded
caller manifests, affected call-site files and curve backend selector before
issuing its inventory receipt. The qualified job consumes only artifacts from
the same workflow run and requires identical commit, lockfile and policy
hashes. Parser regression tests reject unknown advisories, changed affected
versions, changed source checksums, feature drift and missing or mixed backend
proof. These tests exercise the policy parser; native jobs supply the compiler
and application evidence. A source review plus parser tests alone cannot close
the crypto containment finding.

The admitted/denied split is deliberate: the qualified result can admit the
four maintenance notices and eleven precisely bounded nonapplicability or
containment dispositions above. The raw audit still fails on those 15 items.
Any evidence mismatch remains a blocking failure; there is no global ignore or
automatic exception generation. The dependency upgrade separately removes the
old affected url, rustix and libsqlite3-sys versions. It does not erase these
residual lockfile findings.

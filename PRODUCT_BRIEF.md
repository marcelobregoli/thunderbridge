> **SUPERSEDED 2026-11-27:** This Proton-specific product direction is frozen as a private engineering reference. The approved product strategy is now the provider-neutral Local Email Connector in `../Local-Email-Connector/`. Do not publish, promote, or further productize the Proton adapter without written provider authorization and qualified legal clearance. The legacy worktree is preserved; reusable components must be reviewed and copied into the fresh provider-neutral repository.

# MailBridge — Product Brief (working title)

Updated: 2026-11-27
Status: Internal product definition; not a public launch announcement.

## Product definition

MailBridge is the working name for an independent, open-source desktop application that runs a private, local IMAP/SMTP bridge for a user's own Proton Mail account. It lets a user connect compatible desktop mail clients without operating a hosted intermediary.

The product is derived from the existing `thunderbridge` fork. Upstream provenance and required attribution must remain visible. The product name is provisional and has not been checked for trademark, domain, package-name, or repository-name availability.

## Target users and job to be done

Users with Proton Mail accounts who want to use desktop email clients that speak IMAP and SMTP, with the bridge running on the same computer and processing/decrypting mail locally.

Primary initial journey:
1. Install the desktop application.
2. Add the user's own Proton account through a guided, local authentication flow.
3. Complete Proton's normal authentication and any user-presented verification challenge; no CAPTCHA/2FA bypass or automated solving.
4. The app creates and protects a local bridge credential.
5. The user selects an installed mail client and receives the exact local IMAP/SMTP settings or a supported client configuration helper.
6. The app runs in the background and exposes only loopback listeners.
7. The user can inspect connection state, sync status, logs with secrets redacted, and remove an account.

## Scope

### MVP
- Proton Mail only; no claim of multi-provider support.
- Free-account compatibility is the primary hypothesis, not a verified guarantee.
- Windows, macOS, and Linux desktop targets.
- Standard IMAP/SMTP client compatibility.
- Thunderbird is the first client-validation target; Evolution on Linux and Outlook/Apple Mail on their supported platforms follow after protocol testing.
- Multiple isolated Proton accounts on one device.
- Local-only processing and loopback-only IMAP/SMTP listeners.
- Guided account setup, lifecycle controls, clear error handling, and safe credential handling.
- No telemetry by default; no central mail storage or hosted relay.

### Explicitly out of scope
- A public hosted bridge or shared remote IMAP/SMTP server.
- Central collection or storage of Proton passwords, session tokens, mailbox content, or bridge credentials.
- Cloud synchronization of session data.
- Automated CAPTCHA solving, 2FA bypass, authentication workarounds, or evasion of provider security controls.
- Bulk mail, scraping, high-frequency polling, or other behavior that deviates from normal user-driven mail-client activity.
- Additional email providers until a separate provider-adapter design and permission review.

## Competitive landscape and positioning (initial desk research)

- **Official Proton Mail Bridge:** established cross-platform local IMAP/SMTP product with supported desktop clients, but Proton's current support documentation says it requires a paid plan. This is the direct incumbent and the standard to match for reliability and usability.
- **Official Proton Mail desktop app:** a native desktop experience exists, but Proton's current documentation describes free-plan access as a 14-day trial; it is not a replacement for connecting a user's existing Outlook/Thunderbird/Evolution workflow over local IMAP/SMTP.
- **proton-cli:** an active, cross-platform community CLI for Mail and other Proton products. Its documentation explicitly distinguishes it from Bridge: it is an invoked CLI, not a continuously running local IMAP/SMTP server. It serves terminal and automation workflows rather than ordinary desktop mail clients.
- **hydroxide:** an older open-source local bridge with IMAP/SMTP/CardDAV. Its README describes IMAP as work in progress and local connections as unencrypted; it demonstrates the use case but is not a modern turnkey desktop product.
- **Thunderbridge upstream:** the existing project on which this codebase is based already provides the core local IMAP/SMTP bridge. Our opportunity is productization and verified improvements, not claiming to have invented the underlying bridge concept.

**Proposed wedge:** a well-packaged, local-only desktop bridge for users who want a standard email client with a Proton account, with guided setup, multiple isolated accounts, safer credential handling, supported installers, and a clearly tested compatibility matrix. Free-plan operation remains a hypothesis until end-to-end verified and assessed against Proton's current terms.

References:
- https://proton.me/support/imap-smtp-and-pop3-setup
- https://proton.me/support/mail-desktop-app
- https://proton-cli.lerchster.dev/about/faq/
- https://github.com/emersion/hydroxide
- https://github.com/zer0bav/thunderbridge

## Product principles

1. Local-first: the user's computer is the trust boundary; no third-party bridge server.
2. Least privilege: bind IMAP, SMTP, and verification callbacks to loopback only.
3. Account isolation: separate per-account sessions, local credentials, cache, and process/task state.
4. Secure defaults: TLS for local client connections; no plaintext listener enabled by default.
5. Explicit user control: users initiate authentication and complete verification themselves.
6. Honest compatibility: publish a tested OS/client matrix; never promise a client or Proton plan that has not passed end-to-end tests.
7. Recoverability: preserve access through Proton web/mobile apps and recommend independent backups; the bridge is not the only mail archive.
8. Transparent provenance: retain upstream licenses, notices, and attribution for all derived and vendored code.

## Proposed architecture

- **Core:** portable Rust library and local bridge runtime, separated from CLI and OS-specific integration.
- **Desktop shell:** evaluate Tauri 2 as the first GUI candidate. Keep the UI thin; authentication, protocol handling, crypto, session management, and policy remain in the Rust core. Validate packaging/runtime costs before committing.
- **Local service:** one supervised local runtime managing multiple account instances, with per-account port allocation or another explicit client-routing design. Do not multiplex accounts ambiguously through a shared IMAP identity.
- **Credential storage:** production code now uses keyring 4.2.0 with native Windows Credential Manager, macOS Keychain, and Linux Secret Service backends. There is no silent plaintext fallback. The session-encryption key is independent of the IMAP/SMTP bridge password; the bridge password is stored only as a SHA-256 hash (constant-time comparison) in the session file. Legacy session records encrypted with the old bridge password are migrated on first successful save. Unit tests use an in-memory credential-store adapter; native keychain runtime behavior still needs validation on each OS.
- **Data paths:** use OS-standard per-user config/data/cache directories; enforce restrictive ACLs/permissions; migrate the current Linux-only Unix file-permission implementation behind a portable storage layer.
- **Protocol security:** loopback binding, TLS, per-account authentication, bounded inputs, rate limits, redacted diagnostics, and tests proving no LAN/public listener.
- **Install/update:** signed and reproducible artifacts; OS-native packages/installers; update verification and rollback.
- **CI:** automated format, lint, unit/integration tests, dependency/security scans, and build matrix for Linux, Windows, and macOS.

This architecture is a proposal. The desktop-shell choice and multi-account listener model require a small proof of concept before implementation is locked.

## Existing implementation and constraints

Repository: `Proton-Free-Bridge-Lab`
GitHub fork: `marcelobregoli/thunderbridge`
Upstream: `zer0bav/thunderbridge`
Current branch: `opti/free-plan-hardening`
Last committed revision at kickoff: `b21e2260cf7faaf9195c874b5a6f4ee23acd8aa2`

Our fork contains two commits beyond upstream at the time of inspection. The working tree also contains pre-existing user changes in `auth-local.sh`, `src/proton/humanverify.rs`, and an untracked `setup-account.sh`. These are preserved and must not be overwritten, staged, or discarded without review.

The base implementation is Linux-specific in several places. The productization worktree has started isolating these assumptions, but no Windows/macOS build has been demonstrated yet:
- `store.rs`, `tls.rs`, and `uidmap.rs` originally imported Unix-only file permission APIs; the product branch now routes these through `platform_fs.rs`. Unix modes are explicit; Windows currently relies on inherited per-user AppData ACLs, which are not yet verified.
- `main.rs` systemd service installation and Thunderbird NSS certificate import are now Linux-target-gated; non-Linux builds return explicit unsupported-command messages until native adapters are implemented.
- `auth-local.sh`, `build.sh`, and `run.sh` remain Linux/Unix convenience scripts; the desktop product must replace these flows with native UI and lifecycle integration.
- The session-store test now accepts a test-only config-directory override so the same encryption test can run independently of Linux's XDG directory convention.
- The base implementation coupled the bridge password to session encryption; the product branch now separates these secrets and stores the session key in the OS credential store, with a tested legacy-record migration path.
- Existing per-account services use separate IMAP/SMTP ports; the product needs a coherent multi-account UX and port-allocation model.

Do not alter the user's existing Thunderbird accounts, local session store, running services, or mail data while productizing the code.

## Upstream and third-party provenance

- The project derives from `zer0bav/thunderbridge`; retain its upstream history, license, and attribution.
- Proton's `gopenpgp-sys` Rust bindings are vendored from `ProtonMail/proton-crypto-rs`, package version 0.3.10, under MIT. Retain the vendored license and source notice.
- The product branch adds `keyring` 4.2.0 (MIT OR Apache-2.0) for native credential storage, plus `sha2` and `subtle` for independent bridge-password hashing and constant-time comparison. Review the full transitive dependency tree and platform backends before packaging.
- Audit every dependency and bundled asset for license, redistribution, notices, and supply-chain requirements before packaging.

Keyring reference: https://docs.rs/keyring/4.2.0/keyring/ and https://github.com/open-source-cooperative/keyring-rs
- Do not describe upstream work as original work by this fork's maintainer.

## Provider and legal release gates

The official Proton documentation currently says Proton Mail Bridge is paid-plan-only and supports IMAP/SMTP desktop clients. The current Proton Terms of Service (last modified 2026-11-05) address automated access, security-control circumvention, credential sharing, and making services available to third parties. The terms allow automated access only within the stated limits and reserve Proton's right to restrict unusual or abusive access.

The independent implementation uses Proton's web API, which is not a documented third-party bridge API in the inspected project. Before a public release or commercial promotion:
- obtain qualified legal review of the current Terms and relevant intellectual-property issues;
- assess whether distribution and intended user-driven access are permitted;
- do not bypass challenges, rate limits, authentication or security controls;
- avoid Proton logos, branding, or any suggestion of official affiliation;
- state clearly that the software is independent and unsupported by Proton;
- define an account-risk disclosure and support/incident policy.

No legal clearance, Proton endorsement, or permission to use undocumented endpoints is established by this brief.

Reference sources:
- https://proton.me/support/imap-smtp-and-pop3-setup
- https://proton.me/support/clients-supported-bridge
- https://proton.me/legal/terms (last modified 2026-11-05)

## Release acceptance criteria

A public beta is blocked until all of the following are evidenced:
- Real free-account authentication succeeds on a controlled test account, including normal 2FA and manual human verification where prompted.
- Inbox, all relevant folders, message bodies, attachments, read/unread state, and stable IMAP UIDs behave correctly.
- Proton-to-Proton and Proton-to-external sending work with correct encryption/signing behavior and no unintended disclosure.
- Session refresh, logout/revocation, wrong-password handling, account removal, and recovery are tested.
- Multi-account isolation is verified, including no cross-account messages, credentials, cache, or port routing.
- Windows, macOS, and Linux builds and install/uninstall/upgrade flows pass on supported versions.
- Client matrix is tested on actual Thunderbird, Evolution, Outlook, and Apple Mail versions before each is called supported.
- Security review covers protocol parsing, local authentication, storage, keychain integration, TLS, updater, logging, and dependency supply chain.
- Legal/provider review and license/attribution audit are complete.
- Release artifacts are signed, checksummed, reproducible where practical, and accompanied by clear limitations and rollback instructions.


## Preliminary security, licensing, and provider review — 2026-11-27

### Account exposure scan
- Reviewed all 155 unique reachable Git blobs across the 10 locally available commits and scanned the current product worktree for private-key markers, common GitHub/AWS/Slack/bearer-token patterns, Proton email literals, local home paths, and likely literal credential assignments. No known owner Proton addresses, passwords, session tokens, private keys, GitHub tokens, AWS keys, Slack tokens, or bearer tokens were detected.
- The only Proton-domain email metadata in Git history belongs to upstream author `zer0bav`; it does not match the owner's known Proton addresses. The owner-authored commits use GitHub's noreply email domain. Vendored cryptography tests contain generic fixture identifiers and dummy password strings, not owner account data.
- The public GitHub repository is already public. Repository owner and commit-author display metadata are visible by design. The productization worktree changes are local and unpushed.
- This was a targeted pattern scan, not a guarantee against every possible secret format. No dedicated Gitleaks/TruffleHog binary was available locally. Run a dedicated secret scanner and GitHub secret-scanning review before any new public release.
- Expanded `.gitignore` for environment files, session/UID-map backups, local databases, logs, credentials, keys, caches, and temporary data. Removed personal absolute home-directory paths from the product Markdown. Ignore rules were tested with representative sensitive paths.

### Open-source ownership and branding
- The existing project license is MIT. It permits commercial modification and redistribution provided the copyright and permission notices are retained. It does not transfer exclusive ownership of upstream code.
- The product may be presented under a distinct product name and as an independently maintained derivative, but must not claim sole authorship of the existing bridge core. Preserve the upstream `thunderbridge contributors` notice, vendored GopenPGP notices, and all third-party license obligations. Add a separate copyright notice only for original contributions actually authored by the product owner/team.
- The product name `MailBridge` remains a working title, not a cleared trademark or domain. Do not use Proton in the product name, logo, icon, domain, or visual identity. Any factual compatibility reference must be clearly nominative, text-only, and accompanied by a non-affiliation disclaimer, subject to counsel review. Proton Terms section 8 expressly reserves Proton trademark rights.

### Proton provider terms
- Proton Terms last modified 2026-11-05: section 2.6 restricts sharing account credentials; section 2.7 restricts reselling, sublicensing, or otherwise making Proton services available to third parties without plan permission or written authorization; section 2.10 restricts automated access distinguishable from standard human-client behavior or that bypasses security controls. Section 8 reserves Proton trademark rights and states that no trademark license is granted.
- A local-only client in which each user authenticates their own account is materially different from a hosted bridge or credential-sharing service. It reduces data custody and service-resale concerns, but does not conclusively resolve whether distributing software that accesses Proton's undocumented web API is permitted. The API is not a documented third-party Bridge API.
- Obtain written Proton clarification and qualified counsel review before public distribution or commercial promotion. Do not bypass CAPTCHA, 2FA, rate limits, authentication, or other security controls. If Proton does not authorize the access pattern, do not distribute the Proton API adapter; evaluate an alternative that uses an officially supported interface.
- Proton's official Bridge remains a paid-plan product. Free-plan compatibility is a product hypothesis, not a provider-approved feature.

### Dependency review
- `cargo metadata --locked` enumerated 321 packages; all packages supplied license metadata. License expressions include MIT, Apache-2.0, BSD, ISC, Unicode, MPL-2.0, CDLA-Permissive-2.0, Zlib, Unlicense, and dual/multi-license alternatives. This is an inventory, not a completed notice/compatibility audit.
- `cargo audit --no-fetch` reported no known vulnerability advisories in the lockfile, but reported three informational unmaintained-package advisories in the Linux Secret Service dependency chain: RUSTSEC-2026-0370 (`zvariant`), RUSTSEC-2026-0371 (`zbus_names`), and RUSTSEC-2026-0372 (`zvariant_derive`). The RustSec entries say these crates were merged into `zbus` 6.0.0 and have no patched standalone versions. Assess the keyring backend/dependency path before release.
- No full legal opinion, trademark clearance, Proton permission, or final third-party notice audit has been obtained.

- Follow-up scope expansion: also scanned the original Proton-Free-Bridge-Lab worktree, including its pre-existing modified `auth-local.sh`, modified `src/proton/humanverify.rs`, and untracked `setup-account.sh`. The only findings were the same generic vendored cryptography test fixtures; no owner Proton addresses, credentials, tokens, private keys, or other account secrets were detected. The original worktree remains unchanged by this review and its uncommitted files remain unpushed.

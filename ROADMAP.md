> **FROZEN 2026-11-27:** This roadmap is superseded by `../Local-Email-Connector/ROADMAP.md`. Keep this worktree as a private reference only. Do not push or publish the Proton adapter.

# MailBridge — Product Roadmap (working title)

Updated: 2026-11-27
Status: Internal plan; no public release or deployment authorized by this document.

## Phase 0 — Preserve, audit, and define
- [x] Locate the existing fork and verify its branch, remotes, commit, and working-tree state.
- [x] Record upstream provenance and inspect the existing license.
- [x] Identify Linux-only code paths and the current single-account/per-account-service model.
- [x] Record the existing uncommitted changes and preserve them.
- [x] Create the product brief and release gates.
- [ ] Complete a file-by-file security and portability audit.
- [ ] Complete dependency/license inventory, including vendored GopenPGP source.
- [ ] Review Proton's current terms and obtain qualified legal review before public release.
- [ ] Confirm the product name and distribution namespace are available before public branding.

## Phase 1 — Reproducible core and test baseline
- [x] Make the build environment reproducible on Opti without installing packages unnecessarily; `build.sh` detects the installed Clang resource headers and libclang.
- [x] Restore and document the current Linux build/test baseline: 7/7 unit tests pass and the production release build succeeds through `build.sh`.
- [ ] Add protocol fixtures and deterministic tests for IMAP, SMTP, Proton API envelopes, crypto, storage, and session refresh.
- [ ] Add integration tests with a mock Proton API; never use production credentials in CI.
- [ ] Define a local test harness that proves loopback-only listeners and rejects remote connections.
- [ ] Verify the current implementation with a controlled free account; record every successful and failed workflow without exposing credentials or mail content.

## Phase 2 — Portable Rust core
- [ ] Split platform-neutral bridge logic from OS-specific filesystem, keychain, service, certificate, and clipboard code.
- [x] Replace direct Unix permission calls with an initial platform filesystem abstraction; Unix modes remain explicit, while Windows currently relies on inherited per-user AppData ACLs that still require verification.
- [x] Implement native secure-store adapters via keyring 4.2.0: Windows Credential Manager, macOS Keychain, and Linux Secret Service. Native runtime validation on each OS remains open.
- [x] Gate Linux-only systemd installation and Thunderbird NSS certificate-import code behind Linux target configuration; non-Linux builds now receive explicit unsupported-command responses. Full per-platform lifecycle adapters remain open.
- [ ] Replace Linux-only browser/clipboard assumptions with explicit platform abstractions.
- [ ] Keep TLS and protocol listeners bound to loopback by construction.
- [x] Draft a GitHub Actions native-runner matrix for Linux, Windows, and macOS in .github/workflows/cross-platform.yml; it has not run because the branch remains local and unpushed.

## Phase 3 — Multi-account runtime and client integration
- [ ] Define a single local supervisor with isolated account contexts and deterministic port assignment.
- [ ] Require per-account authentication and prove cross-account isolation.
- [ ] Support clean account add/remove/re-authentication and session revocation.
- [ ] Implement robust IMAP IDLE/sync behavior, folder mapping, attachments, and message flags.
- [ ] Expand SMTP correctness and error reporting.
- [ ] Validate Thunderbird first; then test Evolution, Outlook, and Apple Mail on their respective platforms.
- [ ] Add safe client-configuration helpers; do not edit client profiles without explicit user consent.

## Phase 4 — Desktop UX and installers
- [ ] Prototype Tauri 2 as a cross-platform shell; compare packaging, accessibility, memory, and maintenance costs before locking the choice.
- [ ] Build an onboarding wizard, account list, connection status, logs with redaction, client setup guidance, and account-removal controls.
- [ ] Add tray/background operation and graceful shutdown.
- [ ] Create signed Linux packages, Windows installer, and macOS app package.
- [ ] Implement signed update checks, staged rollout, and rollback.
- [ ] Test clean install, upgrade, downgrade/rollback, and uninstall on clean OS images.

## Phase 5 — Closed beta
- [ ] Recruit a small opt-in test cohort only after legal/provider review.
- [ ] Provide clear account-risk, compatibility, backup, and support limitations.
- [ ] Collect opt-in diagnostic metadata only; never collect message content, passwords, tokens, or mailbox exports.
- [ ] Track crash-free sessions, successful setup rate, IMAP sync success, SMTP delivery success, and support burden.
- [ ] Fix release-blocking security, data-loss, and compatibility defects before widening access.

## Phase 6 — Public release
- [ ] Obtain explicit owner approval for the exact release, repository visibility/changes, release notes, and distribution channels.
- [ ] Publish source, notices, checksums, signed binaries, supported-client matrix, security policy, and disclosure process.
- [ ] Keep the product local-first; no hosted service is part of this roadmap.
- [ ] Establish maintenance cadence and response process for Proton API changes.

## Current execution state
- Product worktree: `MailBridge-Product`, branch `product/mailbridge-cross-platform`, based on `b21e226`.
- The original `Proton-Free-Bridge-Lab` worktree remains on `opti/free-plan-hardening`; its pre-existing modified `auth-local.sh`, modified `src/proton/humanverify.rs`, and untracked `setup-account.sh` are untouched.
- Added `PRODUCT_BRIEF.md`, `ROADMAP.md`, `src/platform_fs.rs`, and `src/platform_secrets.rs`. The Linux-only service and Thunderbird certificate-import helpers are target-gated. Session encryption now uses an independent random key in the OS credential store; the bridge password is separately hashed, and legacy records migrate on first successful save.
- Added `.github/workflows/cross-platform.yml` as a native Linux/macOS/Windows CI draft; it has not been executed on GitHub runners.
- Product-worktree verification after the keychain and portability changes: `cargo test --locked` passed 7/7 with explicit bindgen Clang-header/libclang environment variables; `./build.sh` completed successfully, including the production keyring backend; `cargo fmt --all -- --check` and `git diff --check` passed.
- A direct `cargo test --locked` without the bindgen include environment initially failed to locate `stddef.h`; `build.sh` detects the required local paths. No packages were installed.

## Current blockers
1. Actual free-account authentication and end-to-end read/send behavior remain unverified.
2. Windows and macOS compilation and installer behavior have not been demonstrated; `rustup` is not available in the current Opti shell, so use native CI runners rather than assuming cross-compilation.
3. Windows per-user AppData ACL inheritance is assumed by the initial filesystem abstraction and must be explicitly verified/hardened.
4. The native keyring adapter compiles on Linux, but runtime was not verified on Opti: the user-bus query did not list an active Secret Service/KWallet service. Windows Credential Manager and macOS Keychain runtime tests remain open.
5. Browser launch, clipboard, background service lifecycle, GUI, multi-account supervisor, and installer integration remain platform-specific work.
6. The use of Proton's undocumented web API and current Terms require legal/provider review before public release.
7. Product name and upstream attribution/notice presentation need review before public branding.
8. The cross-platform CI workflow is a local draft and has not been executed on GitHub runners.


## Operating rules
- Work in small, reviewable changes on a dedicated feature branch or isolated worktree.
- Do not reset, stash, overwrite, stage, commit, push, publish, or deploy the pre-existing user changes without review and explicit approval where externally consequential.
- Do not modify the existing Thunderbird setup, sessions, or mail data during product work.
- No paid dependencies, hosting, domains, subscriptions, or services without separate authorization.
- Distinguish locally implemented, compiled, tested, end-to-end verified, beta, and publicly released states.


## 2026-11-27 — Security and legal review update

- Completed a targeted scan of 155 unique reachable Git blobs across 10 local commits and the current worktree. No known owner Proton account addresses, passwords, session tokens, private keys, GitHub tokens, AWS keys, Slack tokens, or bearer tokens were detected. Upstream author metadata includes a Proton-domain address belonging to `zer0bav`, not matching the owner's known addresses. Generic dummy credentials and example addresses exist only in vendored tests.
- Confirmed the GitHub repository is already public; repository/commit identity metadata is visible. Productization changes remain local and unpushed. A dedicated Gitleaks/TruffleHog scan and GitHub secret-scanning review remain release tasks.
- Expanded `.gitignore` for environment files, session backups, local databases, logs, credentials, keys, caches, and temporary data; removed absolute personal home paths from product docs. Representative ignore patterns and `git diff --check` passed.
- MIT license permits commercial derivatives with preserved copyright and permission notices. This supports a new product brand and independent maintenance, not a claim of sole authorship of upstream code. Keep upstream and vendored notices. Product name remains uncleared.
- Current Proton Terms sections 2.6, 2.7, 2.10, and 8 create unresolved credential-sharing, third-party-service, automated-access, and trademark questions. Local-only architecture mitigates some concerns but does not establish permission for this undocumented API adapter. Written Proton clarification and qualified legal review are mandatory before public distribution.
- Dependency inventory: 321 packages; all have license metadata, but the notice/compatibility audit is incomplete. `cargo audit --no-fetch` found no known vulnerability advisories, but three informational unmaintained dependency warnings: RUSTSEC-2026-0370 (`zvariant`), RUSTSEC-2026-0371 (`zbus_names`), RUSTSEC-2026-0372 (`zvariant_derive`). Review the Linux keyring backend dependency chain.
- Public release remains blocked by provider/legal clearance, final trademark/name clearance, dedicated secret scan, full third-party notice audit, cross-platform runtime tests, and end-to-end free-account tests.

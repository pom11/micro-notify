# Changelog

All notable changes to micro-notify are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Release
tags are `vX.Y.Z` and every release ships a source tarball asset that the Homebrew
tap formula pins by `sha256` (see `packaging/README.md`).

## [Unreleased]

### Fixed

- `docs/SERVICE-INTEGRATION.md` no longer tells a caller that a Teams webhook
  429 `Retry-After` "is honoured as sent". Nothing has honoured one uncapped
  since 0.2.1 capped both Teams paths at the 60 s per-wait ceiling the Graph
  mail path has always applied; the sentence is the last trace of the old
  policy in the caller-facing contract.
- The same section's recommended exec timeouts are recomputed from the shipped
  retry constants. The old 120 s budget predated the cap and was smaller than
  the wait it now has to cover: a caller that sized itself to it would kill
  mnotify mid-retry and own an ambiguous outcome, which is the failure the
  section exists to prevent. Current budgets: 240 s for the Teams webhook path
  (165 s worst case), 300 s for mail and Teams chat (210 s worst case).

### Added

- Anti-drift tests that derive the documented worst-case and exec-timeout
  numbers from `MAX_TRIES` and `RETRY_AFTER_CAP_SECONDS`, refuse the
  uncapped-`Retry-After` wording, and check that the webhook and Graph paths
  still agree on both constants. A future change to either constant now has to
  land in the caller contract in the same commit.

## [0.2.1] - 2026-12-31

### Fixed

- Teams sends now cap a remote `Retry-After` wait at 60 s — the cap the
  Graph mail path has always applied. A webhook or chat endpoint answering
  429 with a huge `Retry-After` (an hour, a day) can no longer park a
  synchronous caller for as long as it likes; the retry still happens, it
  just never waits out more than a minute per wait.
- `limits.max_attach_mb` now counts the base64-encoded attachment size —
  the bytes the Graph request body actually carries — instead of raw file
  bytes. Before, a guard-legal attachment grew ~4/3 under encoding and the
  send died as a remote Graph error near the ~3.75 MB body ceiling; now
  anything that passes the local guardrail fits the wire it will travel on,
  and anything that would not is refused locally with exit 3. Practical
  effect: a raw file fills the default 3 MB cap at 2.25 MB.

## [0.2.0] - 2026-12-30

First release that runs on Linux: the file secret backend from `main` ships
in the tag, so `brew install` and the release tarball work on macOS
(keychain, the default) and on Linux or in a container (file backend, named
explicitly via `MICRO_NOTIFY_SECRETS=file`).

### Added

- Linux / container file secret backend (`MICRO_NOTIFY_SECRETS=file` plus
  `MICRO_NOTIFY_SECRETS_DIR`), fail-closed: one file per account, permission
  checks on every read, atomic `0600` writes, no silent fallback to the
  keychain (keychain remains the macOS default). Delegated mode runs on it
  too; its token cache needs a writable secrets directory.
- CI: `pytest` on Ubuntu and macOS for every pull request and push to `main`.
- Send-path pre-flight check of `[paths] audit` and `[paths] state_dir`:
  a directory that cannot accept a write is an exit-2 refusal before anything
  is sent. Concurrent sends now serialise the daily counter through
  `<state_dir>/counter.json.lock`, so simultaneous finishes never lose an
  increment.

### Fixed

- A message that was already sent can no longer make the command fail: when
  the audit append or the daily-counter write breaks after a successful send,
  `mnotify` prints `WARNING: the message WAS SENT — do not retry it` on
  stderr and exits 0. Before, the uncaught `OSError` exited 1, and callers
  that retry on non-zero sent the message twice.
- `mnotify admin` probes no longer read a failed `az` command that printed
  `[]` as an empty answer: the exit code is checked before stdout, so a
  failed application lookup stops with an error instead of letting
  `bootstrap` register a second application.
- `mnotify setup --force` keeps the previous `[limits]` and
  `[allow] addresses` unless a flag replaces them; `--allow-domain` replaces
  the domains only. Before, `--force` silently reset both.

### Removed

- The Alpine Docker image under `packaging/docker/` and its container-proof CI
  workflow. The file secret backend for Linux is unchanged.

## [0.1.0] - 2026-11-02

First public release.

### Added

- `mnotify mail send` — email from one scoped Microsoft 365 mailbox through
  Microsoft Graph app-only auth (certificate preferred, client secret as
  fallback), with `--dry-run`, `--json`, attachments up to the configured cap.
- `mnotify teams send` — Teams channel posts and 1:1 DMs through Workflows
  webhook targets stored in the macOS keychain.
- Guardrails evaluated before any network call: recipient allowlist, recipient
  count, daily cap, attachment size (design §3.3). A refusal exits 3 and sends
  nothing.
- JSONL audit log with no message bodies and no secrets (`mnotify log`).
- `mnotify setup`, `mnotify doctor`, `mnotify config show` with secret masking
  and locally generated authentication certificates.
- Homebrew tap packaging: `packaging/Formula/micro-notify.rb.tmpl` (a Python
  virtualenv formula with its dependency closure pinned) and
  `scripts/release.py`, which hashes the release tarball, renders the formula
  into a local tap checkout and prints — without running — the tag, release and
  tap-commit commands.
- `docs/ADMIN-SETUP.md`: the one-time tenant steps, including the Exchange
  Online application-RBAC scoping that keeps the app registration able to send
  as exactly one mailbox.

### Known limits in v1

- macOS only for the keychain; no mail reading; no templating engine;
  attachments capped at 3 MB total. See the "What is NOT supported" section of
  the README.

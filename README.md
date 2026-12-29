# micro-notify

`mnotify` is a command-line notifier for **agents and scripts**: it sends email
from a Microsoft 365 mailbox through Microsoft Graph, and posts Teams messages
through Workflows webhooks or a delegated (signed-in-as-a-person) credential.
Set the tenant up once and one machine once, and from then on any script or agent can
notify — no secret ever appears in a config file, a flag, or an environment
variable.

Design contract:
[`docs/design/2026-10-27-micro-notify-design.md`](docs/design/2026-10-27-micro-notify-design.md)
— cited below as §n. Admin-side (one-time, per tenant) setup for **both** modes —
every manual portal step and every `az` / Exchange PowerShell command, plus the
automated `mnotify admin bootstrap` equivalent:
[`docs/ADMIN-SETUP.md`](docs/ADMIN-SETUP.md).

It runs on macOS, with secrets in the login keychain, and on Linux or in a
container with an explicit file secret store. Python ≥ 3.12 if installing from
source. Where secrets go is a choice you make —
[Secret storage](#secret-storage-and-the-environment) is the short version.

## Which setup is for me?

| What you want | Path | Set it up with | Needs a tenant admin? |
| ------------- | ---- | -------------- | --------------------- |
| A bot or shared mailbox that sends on its own; no human sign-in; the safest shape for automation | **App-only certificate** (shared mailbox) | `mnotify admin bootstrap --sender noreply@example.com --allow-domain example.com` — tenant objects, config and doctor in one command | Yes, once |
| Messages that come **from you** — "as me" | **Delegated sign-in** | `mnotify admin bootstrap --mode delegated --sender me@contoso.com --allow-domain contoso.com`, then `mnotify login` on each machine | Once for the tenant; if the registration is already configured, `mnotify login` alone needs no admin |
| Posts into a Teams **channel** | **Workflows webhook** target, `kind = channel` | create the Workflows template in Teams (ADMIN-SETUP step 4.1), then `mnotify teams targets add alerts --kind channel` | No — you need the channel, not the tenant |
| A message to **one person**, or to a **1:1 / group chat** | webhook `kind = dm` (one shared DM workflow per tenant), **or** a `chat` target through your own sign-in | `mnotify teams targets add dm --kind dm`, or (delegated only) `mnotify teams chats add workchat --pick` | No for the webhook; a `chat` target requires you to be signed in (`mnotify login`) |

The honest limits, before you choose:

- **No files in Teams.** Attachments are email-only (`mnotify mail send --attach`,
  total capped by `limits.max_attach_mb`, default 3 MB). `mnotify teams send` has no
  attach flag — put a big file behind a `--link` button instead.
- **A DM needs a webhook** (the one shared DM workflow) **or** a delegated `chat`
  target; there is no bot-DM path that skips both.
- **Send-only.** Nothing reads an inbox, a Teams reply, or chat history (§2).
- **You choose where secrets live** — the macOS keychain or a directory of files.
  On macOS the keychain is the default and needs no setup. On any other OS an
  unset backend is a refusal (exit 2), not a guess. The released tag (`v0.1.0`)
  has the keychain only, so a non-macOS run needs an install from `main`.

## Install

```sh
brew install pom11/micro-notify/micro-notify
```

Homebrew installs the tagged release — currently `v0.1.0`, which has no file
secret backend. On macOS that changes nothing. On Linux or in a container,
install from a checkout of this repo instead:

```sh
git clone https://github.com/pom11/micro-notify.git
cd micro-notify
git checkout main
pip install .            # or: pipx install .
```

Both names are installed: `mnotify` (the short form used everywhere below) and
`micro-notify`. Confirm with `mnotify --version`. It prints the version string
and nothing else — it does **not** tell you which secret backend you are on.
`mnotify doctor` does: its second check is labelled `keychain` or `secret store`.

Dependencies are `msal`, `cryptography` and `httpx`, nothing else (§3).

This repository publishes no container image. The Docker examples in
[`docs/ADMIN-SETUP.md`](docs/ADMIN-SETUP.md#linux--containers-file-secret-backend)
and
[`docs/DELEGATED-SETUP.md`](docs/DELEGATED-SETUP.md#running-delegated-mode-in-a-linux-container)
assume you build an image that contains the CLI.

## Secret storage and the environment

Every secret — a private key, a client secret, the delegated token cache, a
Workflows webhook URL — goes to one of two backends. The account names are the
same on both.

```sh
export MICRO_NOTIFY_SECRETS=keychain          # macOS login keychain via /usr/bin/security
export MICRO_NOTIFY_SECRETS=file              # one file per account, under MICRO_NOTIFY_SECRETS_DIR
export MICRO_NOTIFY_SECRETS_DIR=/var/lib/mnotify/secrets
```

| Variable | Meaning |
| -------- | ------- |
| `MICRO_NOTIFY_CONFIG` | Path to the config file. Default `~/.config/mnotify/config.toml`. |
| `MICRO_NOTIFY_SECRETS` | `keychain` or `file`. Unset means `keychain` on macOS and a refusal (exit 2) on every other OS. Any other value is refused (exit 2). |
| `MICRO_NOTIFY_SECRETS_DIR` | Directory holding the secret files. Required when the backend is `file`; unset is exit 2. |

Those three are the whole environment surface — nothing else in the code reads
the environment. All three carry a **selection or a path, never a secret value**:
there is no environment variable that holds a key, a secret, a token, or a
webhook URL, and no flag that takes one.

The file backend (`src/micro_notify/secrets_file.py`):

- One file per account, named after the account; only the Teams separator
  changes, `teams:alerts` is the file `teams__alerts`. The value is the file's
  bytes, so write it with no trailing newline (`printf '%s'`, not `echo`).
- A file you own must be `0400` or `0600`. A read-only provisioned file — no
  write bit for anyone, world-readable, the usual `root:root 0444` Docker
  secret — is accepted.
- A group- or other-writable file, or a symlink, is **unreadable**, not absent:
  reads exit 4 with the path and the reason. A missing file is absent, also
  exit 4.
- Writes (`mnotify setup`, `mnotify teams targets add`, a delegated refresh) go
  only inside `MICRO_NOTIFY_SECRETS_DIR`, as `0600`, via a temp file plus an
  atomic rename. A directory this uid cannot write to is refused with exit 4,
  naming the path.
- These files are plaintext. Their protection is unix permissions plus the
  container boundary, not a per-app ACL and no prompt before a read. Anything
  with root on the host or in the container can read them.

Full layout, the Docker mounts, and what this backend gives up against the
keychain:
[`docs/ADMIN-SETUP.md`](docs/ADMIN-SETUP.md#linux--containers-file-secret-backend).

On macOS leave all three unset: the keychain is the default, and the
`MICRO_NOTIFY_SECRETS_DIR` check applies only to the file backend. Setting
`MICRO_NOTIFY_SECRETS=file` there is allowed and means what it says — files under
the directory you name, keychain untouched.

Two configs on one machine is normal: point `MICRO_NOTIFY_CONFIG` at a second
file, and give it its own `MICRO_NOTIFY_SECRETS_DIR` if the two setups use
different identities.

## Quickstart 1 — a shared mailbox sends on its own (app-only)

You need: a tenant-admin account that can register an Entra app and belongs to
Exchange Online's **Organization Management** group, the Azure CLI signed in
(`az login`) and PowerShell with the `ExchangeOnlineManagement` module on this
machine. Missing those? `mnotify admin bootstrap` will name them —
`--install-missing` offers to `brew install` the two formulae, but only behind a
`y` at a prompt.

Read the plan first — it prints every `az` / `pwsh` command the real run would
issue and changes nothing, not the secret store, not a file:

```sh
mnotify admin bootstrap --sender noreply@example.com --allow-domain example.com --dry-run
```

Then run it for real. It is idempotent: a re-run reports `exists` everywhere
and exits 0:

```sh
mnotify admin bootstrap --sender noreply@example.com --allow-domain example.com
```

**What you will see.** Steps print one line each in order: `preflight`, `entra-app`,
`certificate`, `exchange-scope`, `config`, `doctor` — each `created`, `exists`, or
`failed`. Halfway through, the Exchange Online step signs *you* in with the
device-code flow and waits. You will see something like this on screen:

```text
mnotify: connecting to Exchange Online (device-code sign-in).
To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code ABCD12345 to authenticate.
```

Open that URL in any browser, type the code it shows you (here `ABCD12345`), sign
in as the admin, and the waiting command continues by itself. The code expires if
you dawdle — re-run the command and you get a fresh one. `mnotify` never runs
`az login` or `Connect-ExchangeOnline` for you, and never prints a secret: what it
prints is names, GUIDs, thumbprints and addresses.

Two portal steps stay yours (`bootstrap` deliberately never grants or removes an
API permission): declaring `Mail.Send` and then **removing the tenant-wide consent**
so the Exchange scoped role is the only grant. They are ADMIN-SETUP steps 1.4 and
3.2 — read them before calling the setup finished.

Finish by proving the pipeline with one real message (this spends one unit of the
daily cap):

```sh
mnotify mail send --to you@example.com --subject "first mail" --body "hello from mnotify" --json
echo "exit=$?"        # 0, and the JSON names the recipients and the Graph request-id
```

Expected steady state afterwards: `mnotify doctor` exits **0** with the `token` line
yellow (`warn`) — on a correctly hardened tenant that is the *correct* end state,
not a fault; see the FAQ.

## Quickstart 2 — send as yourself (delegated)

No Exchange scoping and no certificate: the sender is your own signed-in identity.
One command configures the tenant half (it declares the five delegated Graph scopes
and the public-client switch on the **same** `micro-notify` registration, and skips
the certificate and the Exchange scoped role — a delegated send reads neither):

```sh
mnotify admin bootstrap --sender me@contoso.com --allow-domain contoso.com --mode delegated
```

It writes the config *before* the sign-in (login reads its client ID from that
file), then runs `mnotify login` for you — the same device-code prompt as above,
this time signed in as the person, not the admin. If a tenant rule refuses the
optional tenant-wide consent, the step reports `skipped` and the run continues:
your own `mnotify login` consents the same scopes for you alone. The sender must
be the person who signs in — sign in as somebody else and the run refuses (exit 2)
with both fixes named.

From a machine that is already configured, the only step is:

```sh
mnotify login                      # device-code sign-in; the token cache lands in the secret store
mnotify whoami                     # the signed-in UPN and token expiry — never a token
```

A device-code sign-in needs one human with a browser, on this machine or another.
`nohup`, cron or CI with nobody to visit the URL cannot finish a login. In a
container the cache is written back on every refresh, so its secrets directory
must stay **writable** for the life of the deployment —
[`docs/DELEGATED-SETUP.md`](docs/DELEGATED-SETUP.md#running-delegated-mode-in-a-linux-container).

First mail (it goes out **as you** — the config cannot name another sender), and
first Teams post into a chat you belong to:

```sh
mnotify mail send --to ops@contoso.com --subject "as me" --body "sent as myself" --json
mnotify teams chats list                       # your Teams chats; ids shown masked
mnotify teams chats add workchat --pick        # pick one from the list by number
mnotify teams send workchat --title "Deploy" --text "staging is up"
```

`mnotify doctor` on a delegated config runs the delegated check list — `config`,
`keychain`, `teams`, `token`, `scopes`, `sender`, `allow`, `send-test` — and here
the `token` check **genuinely fails (exit 4) when nobody is signed in**; that is the
opposite of the app-mode `warn`, and the FAQ explains both.

## Quickstart 3 — a Teams channel (Workflows webhook)

No tenant admin, no Entra app for this one: Teams Workflows hands out an HTTPS
webhook URL per channel. In Teams: hover the channel → **···** → **Workflows** →
template **“Post to a channel when a webhook request is received”** → choose the
team and channel → **Add workflow** → copy the **Workflow URL**. (ADMIN-SETUP step
4.1 covers the template choice and the Power Automate fallback.)

That URL contains a signature and **is a secret**: you paste it at one hidden
prompt and it goes straight to the secret store — never into a flag, an env var, a
config file or a ticket.

```sh
mnotify teams targets add alerts --kind channel    # prompts for the URL, input hidden
mnotify teams targets list                         # name, kind, presence — never the URL
mnotify teams send alerts --title "Build 42" --text "nightly run **finished**" --dry-run
mnotify teams send alerts --title "Build 42" --text "nightly run **finished**"
```

The `--dry-run` line prints the exact payload with the URL masked and costs nothing
— no network, no daily-cap unit. Cards are built from `--title`, `--text`
(markdown), repeatable `--fact k=v`, and one `--link URL --link-title T` button.

## Quickstart 4 — a Teams DM to one person

One shared DM workflow serves the whole tenant — not one per person. Build it in
Power Automate (ADMIN-SETUP step 4.2 gives the exact recipe): an *Instant cloud
flow* with trigger **When a Teams webhook request is received**, action **Post card
in a chat or channel** with *Post as* `Flow bot`, *Post in* `Chat with Flow bot`,
*Recipient* `triggerBody()?['recipient']` (raw expression), *Adaptive Card*
`first(triggerBody()?['attachments'])?['content']`. Copy the trigger's HTTP URL.

```sh
mnotify teams targets add dm --kind dm
mnotify teams send dm --to someone@example.com --text "the deploy needs your approval"
```

`dm` targets require `--to <UPN>` — and that UPN must be on the allowlist like any
other recipient. (The delegated alternative with no workflow at all is a `chat`
target — Quickstart 2.)

## Set up by hand — `mnotify setup`

`mnotify setup` writes `~/.config/mnotify/config.toml` (mode 0600) and puts the
credential in the selected secret store. Run it at a terminal once per machine.
Use it when the app registration already exists and you are wiring one machine to
it by hand; the `bootstrap` quickstarts above do the same writes plus the tenant
half. On a non-macOS machine, select the backend first (`MICRO_NOTIFY_SECRETS`
plus `MICRO_NOTIFY_SECRETS_DIR`) — without it the run gets as far as storing the
credential, and exits 2 there:

```sh
mnotify setup
```

It asks for the tenant ID, the app (client) ID, the sender mailbox, the credential
kind and the recipient domains to allow. With `--gen-cert` it also generates a
key pair locally, keeps the **private** half in the secret store, prints the SHA-1
fingerprint and writes the public certificate for you to upload to Entra
(§6 step 1). Every prompt has a flag for non-interactive use
(`--tenant-id`, `--client-id`, `--sender`, `--auth`, `--reply-to`, `--allow-domain`,
`--force`, `--json`), so CI and agents can drive it — but there is deliberately **no
`--client-secret` flag and no secret via environment variable**: a secret on a
command line lands in shell history and in `ps` output, and §3.4 rules env vars out
for v1. `mnotify setup --gen-cert` is the non-interactive path because its
credential is generated, not typed.

Then check the whole chain:

```sh
mnotify doctor                    # app-mode checks: config, keychain, teams, token, allow
mnotify doctor --send-test you@example.com   # plus one real test send
```

`doctor` is **mode-aware**: the list above is the app-mode one, and a
`[mail] mode = "delegated"` config runs a different list — both, in run order, are in
the FAQ. The check stays named `keychain` on both
backends; on the file backend its label says `secret store` and a failure names
the accounts and `MICRO_NOTIFY_SECRETS_DIR`, not a file path — a send is what
names a path.

`doctor` runs its checks in the order you will hit them and stops at the first
failure, printing a `fix:` hint that names the command or admin step that resolves
it. It prints presence only — never a secret.

One thing to expect: `doctor` proves the `Mail.Send` grant by reading the `roles`
claim out of the token Entra issued. The tenant hardening in
[`docs/ADMIN-SETUP.md`](docs/ADMIN-SETUP.md) step 3 removes that Entra consent on
purpose, so that the Exchange scoped role is the only thing limiting the app to one
mailbox. After that step the claim is gone from the token, and `doctor`'s `token` line
turns yellow — `warn`, "not verifiable from the token" — while the run continues and
`mnotify doctor` exits 0. That warn means the hardening worked, not that something
broke; the grant now lives in Exchange app-RBAC, invisible to this token. Prove it
with a real send: `mnotify doctor --send-test <addr>` (one guarded test message) or
plainly with `mnotify mail send`. A `token: fail` (exit 4) after step 3 *is* a real
fault — see the troubleshooting table in ADMIN-SETUP.md.

## Guardrails: read this before your first send

**An empty allowlist means every send is refused until you configure it.** `[allow]
domains` and `[allow] addresses` start empty (§3.3), and empty means *fail closed*:
`mnotify mail send` exits **3** and nothing is sent, no token is requested, no
socket is opened. That is intentional — an agent must not be able to mail strangers
because nobody configured the tool. Add the domains you actually need:

```sh
mnotify setup --force --allow-domain example.com --allow-domain contoso.com
```

Everything else that is enforced, always before any network call (§3.3):

| Guardrail                      | Default | Behaviour when exceeded                     |
| ------------------------------ | ------- | ------------------------------------------- |
| `allow.domains` / `allow.addresses` | empty   | exit **3**, recipient named in the message |
| `limits.max_recipients`        | 20      | exit **3** (to + cc + bcc + DM recipients)   |
| `limits.max_attach_mb`         | 3       | exit **3** (total across all attachments)    |
| `limits.daily_max`             | 200     | exit **6** (counter keyed by UTC date)       |

Each limit is validated as an integer ≥ 1; a zero, a negative, or a non-integer
value is a config error (exit 2), not a disabled guard.

Matching is exact and case-insensitive on both sides: allowing the domain
`example.com` admits `a@example.com` but not an address sitting at a sub-domain
such as `dept.example.com`. There is **no `--allow-external` flag** — widening the
allowlist is a config edit, not a per-send escape hatch. A failed or refused send
does not spend the daily budget; only a send that actually succeeded does.

**The daily cap is not a hard guarantee.** The counter is read, compared, and
written back with no lock across processes. Two sends that run at the same time
against one `[paths] state_dir` can both read the same count, both send, and both
write the same incremented value — so the cap can be exceeded and the recorded
count can under-report. Serialise the whole call behind one lock (one `flock`
around the exec is enough), or give each worker its own `state_dir` and accept a
per-worker cap. Details in
[`docs/SERVICE-INTEGRATION.md`](docs/SERVICE-INTEGRATION.md).

Every attempt — `sent`, `refused`, `failed`, `dry_run` — appends one JSONL line to
`[paths] audit` (`~/Library/Logs/mnotify/sent.jsonl` by default) with timestamp,
channel, sender/target, recipients, subject/title, attachment names + sizes, and
the Graph request-id when there was one. The body itself is never written: the
line carries its **sha256 and size** instead. The subject and title are written
verbatim, so nothing secret belongs in them.

The audit file is opened at the end of every attempt. **Keep the audit directory
writable.** If it is not, the process dies with an uncaught `OSError` — after the
send, on a success. The message was delivered and the exit code is not one of the
documented ones, so check the audit path before concluding anything about that
send.

## One-liners

The body can come from an argument, a file, or stdin — so anything you can pipe
becomes a notification:

```sh
# text body
mnotify mail send --to ops@example.com --subject "nightly build failed" --body "see CI"

# body from a file, HTML, with a reply-to a human will read
mnotify mail send --to ops@example.com --subject "report" \
  --body-file /tmp/report.html --html --reply-to ops@example.com

# body from stdin (this is the shape an agent wants: no TTY needed)
git log -1 --format='%h %s' | mnotify mail send --to ops@example.com --subject "deployed"

# several recipients and an attachment (total attachments must fit limits.max_attach_mb)
mnotify mail send --to a@example.com --to b@example.com --cc lead@example.com \
  --subject "log bundle" --body "attached" --attach /tmp/app.log

# Teams: a channel post, and a DM to one person
mnotify teams send alerts --title "Build 42" --text "nightly run **finished**"
mnotify teams send dm --to someone@example.com --text "the deploy needs your approval"
```

Untrusted text goes in a file, not in a shell string: `--body-file` /
`--text-file` with an argv array in the caller. That keeps alert content out of
your shell history and your process list.

If you find yourself reaching for `curl` against Graph, stop: that path needs a
bearer token in your command line, which is exactly what `mnotify` exists to avoid.

## Machine mode (`--json`) and exit codes

Every send/doctor/config command takes `--json`. Success prints one JSON document on
stdout with the design §4 shape; errors print
`{"ok": false, "outcome": "error", "exitCode": N, "message": "..."}` on stdout (in
human mode the message goes to stderr instead). Keys are sorted, one line each, so
it is `jq`-safe:

```sh
mnotify mail send --to ops@example.com --subject "hi" --body "x" --json
# {"ok": true, "outcome": "sent", "recipients": ["ops@example.com"], "requestId": "…"}
```

Exit codes are a public contract for agents — they do not change (§4). The fix
column is the exact thing to do, per code:

| Code | Meaning                                                            | The fix                                                              |
| ---- | ------------------------------------------------------------------ | -------------------------------------------------------------------- |
| 0    | sent (or a `--dry-run` payload printed, or a check passed)          | nothing to do                                                        |
| 2    | usage or config error (bad flag, missing/invalid config, unknown target, a refused secret backend: no backend selected off macOS, an unknown `MICRO_NOTIFY_SECRETS` value, `file` with no `MICRO_NOTIFY_SECRETS_DIR`) | read the message — it names the flag, the file, or the variable. `mnotify config show`; `mnotify teams targets list` |
| 3    | refused by a guardrail (allowlist, recipient count, attachment size) | the message names the recipient or limit. Add the domain: `mnotify setup --force --allow-domain <domain>`, re-passing every domain you already have (or re-run `mnotify admin bootstrap` with the extra `--allow-domain`; a bootstrap refuses to *finish* with an empty allowlist, and carries `[limits]` across). Shrink `--attach` totals or the recipient list against `[limits]` |
| 4    | auth error (missing or unreadable secret — a keychain item, a secret file rejected on permissions, an absent file; token acquisition; an unreadable `roles` claim, or a readable one that names other roles but not `Mail.Send`) | app mode: re-run `mnotify setup --gen-cert` (or `--auth secret`); on the file backend, check the file exists with the mode rules above. An `AADSTS…` detail means tenant/client ID or the uploaded certificate — ADMIN-SETUP step 1. Delegated mode: nobody is signed in or the cache is dead — `mnotify login` (then `mnotify whoami` to confirm); `mnotify logout` first if the cache itself is unreadable |
| 5    | remote error (Graph or webhook non-2xx; the message carries the request-id) | a Graph `HTTP 403` on mail almost always means **the sender is outside the Exchange scoped role** — the `exchange-scope` step of `mnotify admin bootstrap` (ADMIN-SETUP steps 2.1–2.4) is what binds the app to one mailbox; re-run it and re-check `Test-ServicePrincipalAuthorization`. A `401` is a credential problem — treat it as exit 4. Teams `404`/`410`: the workflow was deleted or rotated — recreate it and `mnotify teams targets add <name> --kind <kind>` |
| 6    | daily cap reached (`limits.daily_max`)                              | stop retrying today — the counter is keyed by UTC date and rolls at midnight UTC. If the volume is real, raise `daily_max` in `[limits]` deliberately, by editing the config: `mnotify setup` has no limits flag and never rewrites `[limits]` |

`1` means an unexpected crash — a bug, never a documented outcome. An
unwritable audit directory no longer crashes at all: before a send it refuses
with exit 2, after one it warns and exits 0. `130` is the shell convention
for Ctrl-C. A stub of a future command exits 2 and says so loudly; it never
pretends to have sent something.

Handling it in a script — the point is that "not sent" is a *result*, not a crash:

```sh
#!/bin/sh
set -u
mnotify mail send --to ops@example.com --subject "job done" --body "$1" --json > /tmp/out.json
case $? in
  0) echo "sent: $(tr -d '\n' < /tmp/out.json)" ;;
  3) echo "refused by guardrail — check [allow]; nothing was sent" >&2 ;;
  4) echo "credential problem — run mnotify doctor" >&2 ;;
  5) echo "Microsoft refused the request — see the request-id in the message" >&2 ;;
  6) echo "daily cap reached; not retrying today" >&2 ;;
  *) echo "unexpected failure" >&2; exit 1 ;;
esac
```

### Agent usage

No TTY, no prompts, no secret needed at call time — they are already stored, and the
exit code says what happened. Two calls an agent usually wants:

```sh
mnotify log --tail 20 --json | jq -r '.entries[] | "\(.ts) \(.outcome) \(.channel)"'
mnotify doctor --json | jq '.checks'
```

### Timeouts and retries are not settings

You cannot configure them, and there is no flag or config key that would.

| Path | Timeout per attempt | Retries |
| ---- | ------------------- | ------- |
| Graph mail | 30 s | 429 and 5xx only, 3 attempts in total. `Retry-After` is honoured, each wait capped at 60 s; otherwise 1 s then 2 s. |
| Teams webhook | 15 s | 429 and 5xx only, 3 attempts. `Retry-After` is honoured as sent — a long one is waited out in full; otherwise 1 s then 2 s. |
| Teams chat (Graph) | 30 s | as the webhook row |

No other 4xx is retried, and transport failures (DNS, a refused connection, a reset)
are never retried. One mail send therefore costs about 210 s at worst — three attempts
plus two waits — before token acquisition, so give a calling service more than that and
treat its own timeout as an unknown outcome, not a clean failure. Worked caller and
per-path budgets: [`docs/SERVICE-INTEGRATION.md`](docs/SERVICE-INTEGRATION.md).

## Previewing without sending: `--dry-run`

Both send commands take `--dry-run`: it prints the **exact payload** that would go on
the wire, audits it as `dry_run`, requests no token, makes no request, and leaves the
daily counter alone. What it prints is the webhook URL **masked**, so `teams send`
does read the secret store. `--json` adds the payload under `payload`.

```sh
mnotify mail send --to ops@example.com --subject "dry" --body "x" --dry-run
```

Exit 0 means the payload is valid and the guardrails passed. It does not prove the
credential works. For that, send for real, or run one guarded test message:
`mnotify doctor --send-test <addr>`.

## Teams targets

A target is a named Teams destination recorded in `[teams.targets]`. The two
webhook kinds — `channel` (one fixed channel) and `dm` (one person per call
through the tenant's single shared DM workflow, so `--to <UPN>` is required for
`dm` and rejected for `channel`) — keep their URL in the secret store (§3.2). The
third kind, `chat`, addresses a Teams conversation by `chat_id` through the
delegated sign-in; a chat id is not a secret, so it lives in the config file.

```sh
mnotify teams targets add alerts --kind channel    # prompts for the URL, hidden input
mnotify teams targets add dm --kind dm
mnotify teams targets list                         # name, kind, presence — never the URL
mnotify teams targets remove alerts                # config entry *and* the stored secret
```

A `chat` target is registered from the signed-in person's chat list (delegated
mode only — an app-mode config refuses it, and `chat` targets reject `--to`
because the conversation is fixed when the alias is registered):

```sh
mnotify teams chats list                           # your chats; ids masked in human output
mnotify teams chats add workchat --pick            # choose by number, or pass the 19:…@thread.v2 id
mnotify teams send workchat --title "Deploy" --text "staging is up"
```

The webhook URL contains a signature, so **it is a secret**: paste it only at the
hidden prompt, never into a flag, an env var, a config file or a ticket. If a URL
leaks, `teams targets remove` it, recreate the workflow in Teams, and add the new
URL.

Card building is `--title`, `--text` (markdown), repeatable `--fact k=v`, and one
`--link URL --link-title T` button; `--card-file F` posts your own Adaptive Card JSON
verbatim and cannot be combined with the others.

## Where each secret lives

Accounts are named the same on both backends — keychain account name, and file
name under `MICRO_NOTIFY_SECRETS_DIR` (`:` becomes `__`). Service is `mnotify`
on both. Written only by the commands named here:

| Account                            | Holds                                              | Written by                           |
| ---------------------------------- | -------------------------------------------------- | ------------------------------------ |
| `graph.certificate_pem`            | the private key (auth = `certificate`)              | `mnotify setup --gen-cert`            |
| `graph.certificate_thumbprint`     | the certificate thumbprint paired with that key     | `mnotify setup --gen-cert`            |
| `graph.client_secret`              | the client secret (auth = `secret`)                 | `mnotify setup --auth secret`         |
| `graph.delegated_token_cache`      | the delegated (as-a-person) token cache             | `mnotify login`; removed by `mnotify logout` |
| `teams:<target>`                   | the Workflows webhook URL for `<target>` (= secret) | `mnotify teams targets add`           |

Ask `mnotify` about them rather than the store — `mnotify config show` prints the
effective config with credentials reduced to presence markers, and `mnotify doctor`
checks the accounts the configured mode needs. To delete one:

```sh
# macOS keychain (a delete prints nothing secret)
/usr/bin/security delete-generic-password -s mnotify -a graph.client_secret
# file backend
rm "$MICRO_NOTIFY_SECRETS_DIR/graph.client_secret"
```

Never read a value into a terminal, a log or a screenshot: `security
find-generic-password … -w` prints the secret, and this tool never calls it that way.

## Configuration file

`~/.config/mnotify/config.toml`, mode 0600, and it **cannot hold a secret** (§3.4).
`MICRO_NOTIFY_CONFIG=/path/to/config.toml` points at a different file — that is
how tests and CI get an isolated config, and how two setups share one machine. A
missing or unreadable file is exit 2 and the message names the path it tried;
invalid TOML, or a value that fails validation, is exit 2 too.

```toml
[mail]
mode = "app"                      # the default; "delegated" = send as the signed-in person
tenant_id = "00000000-0000-0000-0000-000000000000"   # your tenant GUID
client_id = "00000000-0000-0000-0000-000000000000"   # your app (client) GUID
sender = "noreply@example.com"    # delegated mode: must equal the signed-in UPN
auth = "certificate"            # or "secret"
default_reply_to = "ops@example.com"

[allow]
domains = ["example.com"]       # EMPTY = every send refused
addresses = []

[limits]
max_recipients = 20
daily_max = 200
max_attach_mb = 3

[paths]                         # optional; defaults shown, absolute after ~ expansion
audit = "~/Library/Logs/mnotify/sent.jsonl"
state_dir = "~/Library/Application Support/mnotify"

[teams.targets.alerts]
kind = "channel"                # the URL lives in the secret store, not here
[teams.targets.dm]
kind = "dm"
[teams.targets.workchat]
kind = "chat"                   # delegated mode; a chat id is config data, not a secret
chat_id = "19:example@thread.v2"
```

`mnotify setup` writes this file. `--force` rewrites the `[mail]` fields from
the flags you pass and keeps everything else: `[teams.targets]`, `[paths]`, a
raised `[limits]`, and `[allow] addresses`. The one `[allow]` decision a flag
makes is `--allow-domain`, which replaces the *domains* with the ones you
pass; it never touches `[allow] addresses`, and setup has no `[limits]` flag,
so `[limits]` always survives.

Values that look like URLs are refused when `mnotify setup` takes them, in every
field it fills. A file you edit yourself is not checked, so a webhook URL pasted
into this config stays there — webhook URLs belong in the secret store, and so
does anything else with a signature in it.

The `[paths]` defaults are macOS-shaped paths and they are the defaults on every
OS, so a Linux or container config usually sets them itself:

```toml
[paths]
audit = "/var/log/mnotify/sent.jsonl"
state_dir = "/var/lib/mnotify/state"
```

Both must be absolute once `~` is expanded. Before a send is attempted they
are also checked: a directory that cannot accept a write is an exit-2 refusal
with nothing sent, safe to retry once fixed. The audit log and the daily
counter (`<state_dir>/counter.json`) are written on every successful attempt;
concurrent sends serialise on `<state_dir>/counter.json.lock`, so simultaneous
finishes never lose an increment. If a write fails *after* a message is
already sent, `mnotify` prints `WARNING: the message WAS SENT — do not retry
it` on stderr and still exits 0: a non-zero exit would invite a retry and
send the message twice.

## What is NOT supported

Two lists: what the design rules out (§2 non-goals), and what is a real gap. The
second is not a roadmap.

- **Reading or receiving anything.** No inbox, no Graph notifications, no reading
  Teams replies. `mnotify` is send-only, and the audit log is the only record it
  keeps.
- **Files in Teams.** Attachments are email-only (see above); a Teams message
  carries a card, not a file.
- **Bulk or marketing mail.** No lists, no template engine, no throttled fan-out. A
  file body is the templating story; use a real sending service for campaigns.
- **Calendar, contacts, OneDrive, Teams chat history** — nothing beyond `Mail.Send`
  on one mailbox (app mode) or on your own account (delegated mode, which adds only
  `ChatMessage.Send` / `Chat.ReadBasic` / `User.Read` / `offline_access`), plus
  Workflows and chat posts.
- **A sanitising or escaping layer.** The body is what you wrote; `--html` marks it
  as HTML and nothing sanitises it.
- **A sender other than the configured one.** There is no `--from`/`--sender` flag:
  the tenant-side scoping (ADMIN-SETUP.md steps 2–3) restricts the app to one
  mailbox, and a flag that lets an agent pick the sender would defeat it.
- **Sending to non-allowlisted addresses.** No `--allow-external`, no per-send
  override.
- **Attachment uploads above the cap** — refused with exit 3 rather than
  attempted. Larger files belong in a share link (`--link` on a Teams card), not in
  the message.
- **Reading Teams replies or interactive cards.** `--card-file` gives you a full
  Adaptive Card; buttons other than the single `Action.OpenUri` are your problem.

And the ones that are gaps, stated plainly:

- **The released tag `v0.1.0` has no file secret backend.** `brew install` and the
  release tarball give you the keychain only: no selection, no file path, just a
  call to `/usr/bin/security`. So an installed release cannot run on Linux. The
  file backend is on `main` until the next release.
- **No container image is published.** The Docker examples in the operator docs
  need an image that you build and pin yourself.
- **`mnotify --version` does not name the backend.** It prints a version string
  (`mnotify 0.1.0` today, the same on the tag and on `main`). Read the backend
  from `mnotify doctor`'s second check.
- **Timeouts and retry counts are fixed in the code.** No setting changes them.
- **The daily cap is not concurrency-safe** (see
  [Guardrails](#guardrails-read-this-before-your-first-send)): no lock, so
  concurrent sends sharing a `state_dir` can under-count and exceed it.
- **Windows has no package, no CI, and no verified backend.** CI runs Ubuntu and
  macOS. The file backend is explicit and would be attempted, but nothing here
  has been run or tested on Windows.
- **Delegated mode is the wrong shape for unattended 24/7 sending.** A device-code
  login needs a human, and the refresh token dies with the person's consent or
  session. App mode is the production default.

## FAQ

**`mnotify doctor` prints `token: warn — ... not verifiable from the token`. Is my setup broken?**
No — in **app mode** that is the expected steady state, and it exits 0. The tenant
hardening in ADMIN-SETUP step 3 *deliberately refuses* (removes) the tenant-wide
Entra `Mail.Send` consent, so that the Exchange Online scoped role is the only
thing limiting the app to one mailbox. That role is invisible to the Entra `roles`
claim `doctor` reads, so the honest verdict is `warn`, not `pass`. **Do not
re-grant the consent to silence the line** — that would undo the hardening. Prove
the grant instead, with one guarded real send: `mnotify doctor --send-test
<addr>` or plain `mnotify mail send`. A `token: fail` (exit 4) in app mode *is* a
real fault: `AADSTS…` names a credential problem, and a `roles` list naming other
roles but not `Mail.Send` means someone re-granted the consent — undo it
(ADMIN-SETUP 3.2).

In **delegated mode** the same line means the opposite: there is no scoped-role
story there, so a `token` check that fails (exit 4, "neither an access token nor a
refresh token") genuinely means nobody is signed in — fix with `mnotify login`. A
delegated `warn` (token expired but a refresh token cached) is benign: the next
send refreshes silently, though `mnotify login` refreshes it now.

`doctor` is mode-aware, and the two check lists are:

| Mode | Checks, in run order |
| ---- | -------------------- |
| app (= `mode = "app"`, the default) | `config` → `keychain` → `teams` → `token` → `allow` → `send-test` |
| delegated | `config` → `keychain` → `teams` → `token` → `scopes` → `sender` → `allow` → `send-test` |

Checks run in that order and the run stops at the first `fail`, reporting the rest
as `skipped`; each `fail` prints a `fix:` hint naming the command or admin step.
`send-test` is `skipped` unless you pass `--send-test <addr>` — a green check for a
send nobody asked for would overstate what `doctor` proved.

**Does `mnotify` run on Linux, or in a container?**
Yes, from a `main` checkout, with the file backend named explicitly:
`MICRO_NOTIFY_SECRETS=file` and a `MICRO_NOTIFY_SECRETS_DIR` the process can read
(and write, if a command stores a secret or delegated mode refreshes a token).
Set absolute `[paths]` you can write to. The released `v0.1.0` cannot: it has the
keychain path and no selection at all. No image is published; you build it.
Login still needs a human with a browser for delegated mode.
[`docs/ADMIN-SETUP.md`](docs/ADMIN-SETUP.md#linux--containers-file-secret-backend)
has the mounts, and
[`docs/DELEGATED-SETUP.md`](docs/DELEGATED-SETUP.md#running-delegated-mode-in-a-linux-container)
the container login and its limits.

**Why does every send exit 2 with "no secret backend selected"?**
Because the machine is not macOS and nothing chose a backend, so `mnotify` refuses
rather than guessing: set `MICRO_NOTIFY_SECRETS=keychain` (macOS) or `file` plus
`MICRO_NOTIFY_SECRETS_DIR`. A typo in the value is refused the same way.

**Can I attach a file to a Teams message?**
No. Attachments are **email-only** (`mnotify mail send --attach`, total capped by
`limits.max_attach_mb`, default 3 MB, refused with exit 3 above it). A Teams
message carries a card; the card's place for a big file is a `--link URL
--link-title "Report"` button pointing at a share.

**Is the Teams Workflows webhook URL sensitive?**
Yes — treat it as a password. The URL's query string carries a signature, and
anyone holding it can post into the channel or as the Workflows bot. That is why
`mnotify teams targets add` collects it only at a hidden prompt and stores it in
the secret store (account `teams:<target>`, service `mnotify`), why the config file
refuses values that look like URLs, and why `targets list` / `--dry-run` / the
audit log show the URL only masked or absent. If a URL leaks:
`mnotify teams targets remove <name>`, delete or recreate the workflow in Teams,
`add` the new URL. (A `chat` target's `chat_id` is *not* a secret — it is a
conversation address, and it sits in the config file.)

**How do I rotate the certificate?**
When Entra warns the credential is near expiry, re-run
`mnotify setup --gen-cert --force` with the same `--tenant-id` / `--client-id` /
`--sender` / `--allow-domain` values — nothing to re-set afterwards: `--force`
carries `[limits]` and `[allow] addresses` across (or re-run `mnotify admin bootstrap`, which
reuses the existing pair while it is valid), upload the newly printed public
certificate in Entra, verify the new thumbprint, then remove the old certificate.
Keep the old one until a real `mnotify mail send` succeeds — Entra accepts several
credentials at once. Post-step-3 the `token` line is `warn` either way, so the
rotation problem you are looking for is an `AADSTS…` detail (exit 4). Full
walkthrough: ADMIN-SETUP, *Rotating the certificate*.

**How do I sign out / revoke a delegated session?**
`mnotify logout` deletes the local token cache (account
`graph.delegated_token_cache`, in whichever backend is selected) — that is the
*local* revoke and it stops this machine only. The hard, tenant-wide revoke is
Entra's: Entra ID → Users → *\<user\>* → **Revoke sessions**, plus removing the
delegated consent if you mean it forever. The command prints that sentence too,
because calling `logout` a full revoke would be a claim it cannot support.

**`mnotify mail send` exits 3 and says the recipient is not allowed — but I allowed the domain.**
Matching is exact: `example.com` admits `a@example.com` but not an address at a
sub-domain such as `dept.example.com`. Sub-domains need their own `--allow-domain`
entry. `mnotify config show` prints the effective `[allow]` list.

## Troubleshooting

| Symptom                                     | Do this                                                            |
| ------------------------------------------- | ------------------------------------------------------------------ |
| exit 2, "no secret backend selected", or an unknown `MICRO_NOTIFY_SECRETS` value | choose one: `MICRO_NOTIFY_SECRETS=keychain`, or `file` with `MICRO_NOTIFY_SECRETS_DIR` pointing at a directory |
| exit 2, `MICRO_NOTIFY_SECRETS_DIR must be set` | the backend is `file` and the directory is unset or empty           |
| exit 2, message names a config path         | that file is missing, unreadable, or bad TOML — `mnotify config show` after fixing it; `MICRO_NOTIFY_CONFIG` for a non-default path |
| exit 3 on every send                        | the allowlist is empty or does not cover the recipient — `mnotify config show`, then `mnotify setup --force --allow-domain <domain>` with every domain you already allow |
| exit 4, message names an account            | re-run `mnotify setup` (or `mnotify teams targets add`) on this machine |
| exit 4, message names a secret file path    | the file is absent, or its mode/owner is refused: your own file must be `0400`/`0600`, a provisioned one read-only and world-readable; never group- or other-writable |
| exit 4 with an `AADSTS…` detail             | wrong tenant/client ID, certificate not uploaded, or expired — see ADMIN-SETUP.md step 1 |
| exit 5 with `HTTP 403`                      | the mailbox is outside the Exchange scoped role — ADMIN-SETUP.md steps 2–3 |
| exit 6                                      | `limits.daily_max` spent today (UTC); the counter rolls at midnight UTC |
| exit 4 in delegated mode, "no delegated sign-in cached" | `mnotify login` — the app-mode credential checks do not apply; a delegated send needs a signed-in person |
| `WARNING: the message WAS SENT` on stderr   | the audit log or daily counter could not be written *after* a delivered send — do not retry, the message went out; fix `[paths] audit` / `state_dir` permissions (before a send, the same problem refuses with exit 2 and sends nothing) |
| `doctor` `sender: fail`, signed-in UPN ≠ `[mail] sender` | exit 2 by design: a delegated send has no send-as-other. `mnotify logout` and sign in as the configured sender, or fix `[mail] sender` to the UPN |
| `no recipient: pass --to ADDRESS`           | exit 2; `--to` is required for mail. `dm` targets need `--to <UPN>` too |
| `unknown teams target '…'`                  | exit 2; `mnotify teams targets list` to see what exists             |
| config already exists, rewrite refused      | expected without `--force`; re-run with it — `[teams.targets]`, `[paths]`, `[limits]` and `[allow] addresses` all survive |

`mnotify log --tail 20` shows what the tool already tried, including refusals. The
admin-side failure table is in
[`docs/ADMIN-SETUP.md`](docs/ADMIN-SETUP.md#where-to-look-when-something-fails).

## Uninstall

```sh
brew uninstall micro-notify        # pip/pipx installs: pipx uninstall micro-notify (or pip uninstall)
```

There is deliberately **no `mnotify uninstall` command** — the tool never touches
anything outside its named files, so cleanup is those files, listed here:

| What | Where | Remove with |
| ---- | ----- | ----------- |
| Config + generated public cert | `~/.config/mnotify/config.toml` (0600) and, if `--gen-cert` was used, `~/.config/mnotify/entra-certificate.pem` | `rm` (a `MICRO_NOTIFY_CONFIG` override lives wherever you pointed it) |
| Keychain secrets, macOS (service `mnotify`) | `graph.certificate_pem`, `graph.certificate_thumbprint`, `graph.client_secret`, `graph.delegated_token_cache`, `teams:<target>` per webhook target | `/usr/bin/security delete-generic-password -s mnotify -a <account>` per account — or open Keychain Access and delete the `mnotify` items; `mnotify logout` removes only the delegated cache |
| Secret files, file backend (service `mnotify`) | one file per account under `MICRO_NOTIFY_SECRETS_DIR`, same names, `teams:<target>` as `teams__<target>` | `rm` the files, then the directory |
| Audit log + daily-cap counter | `[paths] audit` (default `~/Library/Logs/mnotify/sent.jsonl`) and `[paths] state_dir` (default `~/Library/Application Support/mnotify`) | `rm -r` (the audit log records no bodies and no secrets — deleting it loses your own history, nothing else) |

Nothing else is installed: no launch agent, no daemon, no system extension. The
tenant-side objects (app registration, certificate credential, Exchange scoped
role, Workflows) live in your tenant, not on this machine — ADMIN-SETUP's steps
tell you what each one was, so you can remove the ones you no longer want.

## Development

```sh
python -m venv .venv && .venv/bin/pip install -e '.[test]'
.venv/bin/pytest -q
```

The suite is hermetic by construction: `tests/conftest.py` blocks sockets autouse,
so a test that opens a real connection fails, and `tests/test_leak_guard.py` scans
every tracked file for real tenant identifiers (§5, §7). No test sends an email or a
Teams message. CI runs `pytest` on Ubuntu and macOS for every pull request and
push to `main`, which is where both secret backends get exercised.

Packaging and releases — the Homebrew formula template and `scripts/release.py`,
which prints the publish commands without running them:
[`packaging/README.md`](packaging/README.md).

## License

MIT — see [`LICENSE`](LICENSE).
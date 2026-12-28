# dsh-graph-mail

Microsoft Graph mail tools for [DSH](https://github.com/deepseek-ai/dsh) agents — a native tool surface for Microsoft mailboxes (Outlook.com / Microsoft 365) over the Graph API.

## What it does

Registers **20 tools** covering the full mail chain: list / unread / read / search / whoami / folders / attachments / drafts / settings / sent read-back, plus mark / delete / move / flag / draft / autoreply and send / reply / forward / send-draft.

Why Graph instead of IMAP: basic-auth IMAP is retired for personal Microsoft accounts, so this plugin talks to `https://graph.microsoft.com/v1.0` with OAuth tokens and never handles your password.

Design highlights:

- **Cancellation & deadlines everywhere** — the caller/host abort signal is combined with a per-request deadline and passed to every fetch (including token refresh) and every 429 wait.
- **Honest outbound semantics** — `sendMail` returns HTTP 202 with no proof of delivery. Outbound tools report `submitted` (not "sent") and instruct the agent to read back with `graph_mail_sent_check` before treating a message as sent. Writes that get a definitive response report `confirmed`; ambiguous failures report `not_sent` / `failed` / `unknown` with guidance, so agents never blindly resend.
- **Structured transaction receipts** — every write/outbound tool returns a `tx` object (`phase`, `op`, `messageId`, `conversationId`, `to`, `subject`, `bodySha256`, `httpStatus`, `submittedAt`, `error`).
- **Safe id handling** — list `#numbers` are per session; write/outbound tools accept only full message ids (Graph ids share long prefixes, so prefixes and short numbers are rejected). Moved messages are tracked (old id → new id) and redirected without extra API calls.
- **Reading does not mark as read** unless you pass `mark_read: true`.
- **Shared token file with a cross-process lock** — refresh is protected by a macOS kernel lock, re-read under lock, pre-write CAS and atomic writes, so the DSH host and external scripts can share one token file safely. Token values never appear in logs or errors.

## Requirements

- DSH host (`@deepseek-ai/dsh`), Node.js ≥ 20.3.
- A Microsoft account (personal or work/school) and an Entra ID (Azure AD) app registration with **delegated** permissions: `offline_access`, `User.Read`, `Mail.ReadWrite`, `Mail.Send`, `MailboxSettings.ReadWrite`, and **Allow public client flows** enabled (device-code flow).
- Token locking uses the macOS kernel `flock` (`O_EXLOCK`). On other platforms, create the `.nolock` switch file to use the legacy unlocked path (see [Platform notes](#platform-notes)).

## Install

### From source (currently available)

```bash
dsh plugin --profile web add git+https://github.com/dearbld/dsh-graph-mail.git
```

The spec is the GitHub repository address. DSH runs pnpm in the profile directory to fetch the package from git and checks the package's bundle declaration.

### From npm (not yet published)

```bash
dsh plugin --profile web add dsh-graph-mail
```

This package is not on npm yet; use the source install above. The command will work once the package is published to the npm registry.

Or add it to your profile's `package.json` dependencies:

```json
{ "dependencies": { "dsh-graph-mail": "^0.4.0" } }
```

The `package.json` form resolves the version from the npm registry, so it also only works after publication.

The plugin registers under the name `dsh-graph-mail` and injects `tools`.

### Manual mount required

This package declares no `dsh.bundle.patch`, so installing it adds a plain dependency and does not activate the plugin by itself. Mount it in that profile's own patch layer, `~/.dsh/profiles/<profile>/cordis.patch.yml`:

```yaml
- insert:
    - id: dsh-graph-mail
      name: dsh-graph-mail
```

Restart the profile afterwards. On start the plugin writes one line to the log:

```
[dsh-graph-mail] Graph mail tools online (20 tools: ...)
```

## Authentication

The plugin reads OAuth tokens from a local JSON file (it does not run the login flow itself):

- Default path: `~/.dsh/data/dsh-email/graph-tokens.json`
- Override: plugin `config.tokenFile` (absolute path) or env `DSH_GRAPH_MAIL_TOKEN_FILE` (precedence: config > env > default).
- The file is kept at mode `0600`; refresh is automatic (within 2 minutes of expiry).

Token file shape:

```json
{
  "accessToken": "<access_token>",
  "refreshToken": "<refresh_token>",
  "clientId": "<your app client id>",
  "scope": "offline_access User.Read Mail.ReadWrite Mail.Send MailboxSettings.ReadWrite",
  "expiresAt": 1760000000000
}
```

`expiresAt` is epoch milliseconds (`Date.now() + expires_in * 1000`). A legacy shape (`obtainedAt` ISO string + `expiresIn` seconds) is also accepted.

One-time device-code login recipe (run it yourself; keep the tokens local):

```bash
CLIENT_ID="<your app client id>"
SCOPE="offline_access User.Read Mail.ReadWrite Mail.Send MailboxSettings.ReadWrite"

# 1. Ask for a device code
curl -s -X POST "https://login.microsoftonline.com/common/oauth2/v2.0/devicecode" \
  -d "client_id=$CLIENT_ID" -d "scope=$SCOPE"
# -> follow verification_uri, enter user_code, sign in and consent

# 2. Poll for tokens (repeat while the response is authorization_pending)
curl -s -X POST "https://login.microsoftonline.com/common/oauth2/v2.0/token" \
  -d "client_id=$CLIENT_ID" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:device_code" \
  -d "device_code=<device_code from step 1>"

# 3. Save the result as the token file (mode 600), mapping:
#    access_token -> accessToken, refresh_token -> refreshToken,
#    expires_in -> expiresAt = Date.now() + expires_in * 1000,
#    plus clientId and scope as above.
mkdir -p ~/.dsh/data/dsh-email
# write ~/.dsh/data/dsh-email/graph-tokens.json, then:
chmod 600 ~/.dsh/data/dsh-email/graph-tokens.json
```

Verify with the `graph_mail_whoami` tool. Any external script can share the same token file through the bundled [token store](#token-store-library).

## Configuration

All keys are optional (plugin `config`):

| Key | Default | Effect |
|-----|---------|--------|
| `tokenFile` | env `DSH_GRAPH_MAIL_TOKEN_FILE` or `~/.dsh/data/dsh-email/graph-tokens.json` | Absolute path to the token file |
| `readTimeoutMs` | `20000` | Per-request deadline for reads (total, incl. 429 retries/waits) |
| `writeTimeoutMs` | `30000` | Per-request deadline for writes and outbound |
| `toolTimeoutMs` | `90000` | Outer tool timeout declared to the host |
| `maxReadRetries` | `3` | Max 429 retries for GET reads (writes/outbound never retry) |
| `maxRetryAfterMs` | `30000` | Cap for a single `Retry-After` wait |
| `tokenLockWaitMs` | shorter request deadline − 2s (min 1s) | Cap for waiting on the token lock |
| `perSessionCache` | `true` | `false` = one shared list-numbering cache (legacy) |
| `strictIds` | `true` | `false` = writes accept `#numbers` and id prefixes (legacy) |
| `markReadOnRead` | `false` | `true` = reading marks as read (legacy) |
| `testTransport` | off | Absolute path of a CJS test-transport module (drills only; see below) |

Environment: `DSH_GRAPH_MAIL_TOKEN_FILE` — alternative default token-file path.

### Test transport (drills)

`config.testTransport` points at a CJS module exporting `fetch(url, init)` and optionally `onResult({tool, agentId, callId, value})`. Token source, exactly one of:

1. export **both** `readToken()` / `writeToken(t)` → fake in-memory token source, no token file touched;
2. export **neither** → real file layer via the token store; `config.tokenFile` is then **required** and must resolve outside `~/.dsh` and away from the production token file (enforced).

Only the explicit fields above are taken from the module; extra exports are ignored.

## Tools

Read tools (list results carry a leading `#number` for this session's latest list and the full `id:` at end of line):

| Tool | Purpose |
|------|---------|
| `graph_mail_list` | Recent messages across all folders (not just inbox; folder of each message not returned). `n` ≤ 50 |
| `graph_mail_unread` | Unread messages (top 20) |
| `graph_mail_read` | One message in full; `mark_read: true` to mark as read |
| `graph_mail_search` | Full-text search (subject + body). `q`, `n` ≤ 25 |
| `graph_mail_whoami` | Verify token and account |
| `graph_mail_folders` | Folder names / totals / unread counts |
| `graph_mail_attachments` | Attachment names / sizes / types |
| `graph_mail_drafts` | Draft list (full ids) |
| `graph_mail_settings` | Time zone / language / automatic-replies status |
| `graph_mail_sent_check` | Read-only sent-mail read-back by `conversation_id` / `to` / `subject` / `since` |

Write tools (definitive response = `confirmed`; full id required):

| Tool | Purpose |
|------|---------|
| `graph_mail_mark` | Mark read/unread without reading |
| `graph_mail_delete` | Soft delete (recoverable) or `hard: true` permanent delete |
| `graph_mail_move` | Move to a folder by name or id; returns the **new** id |
| `graph_mail_flag` | Flag / unflag |
| `graph_mail_draft` | Create a draft (not sent) |
| `graph_mail_autoreply` | Automatic replies: `off` / `always` / `scheduled` |

Outbound tools (HTTP 202 = `submitted`, **read back before treating as sent**):

| Tool | Purpose |
|------|---------|
| `graph_mail_send` | Send a new message (`to`, `subject`, `body`) |
| `graph_mail_reply` | Reply to the original sender |
| `graph_mail_forward` | Forward to `to` |
| `graph_mail_send_draft` | Send an existing draft (full id; verified `isDraft` first) |

`tx.phase` values: `not_sent` (request never left — safe to fix and retry), `failed` (platform explicitly rejected with an error body), `unknown` (request left; outcome unclear — read back, do not blindly retry), `submitted` (outbound accepted, pending read-back), `confirmed` (response proves the result).

`graph_mail_sent_check` notes: `to` accepts a single address only; `subject` comparison is case-insensitive with whitespace collapsed; `since` defaults to two hours ago, floored to whole seconds and relaxed by 5s (clock skew); a `conversation_id` matches the whole thread, so combine it with `to`/`subject` to identify one send.

## Token store library

`token-store.cjs` (CJS) / `token-store.mjs` (ESM re-export, same module instance) is a standalone shared read/write layer for the token file, usable by external CLIs:

```js
const { createTokenStore, refreshViaEndpoint, lockEnabled, formatEvent, API_VERSION } = require("dsh-graph-mail/token-store.cjs");
const store = createTokenStore({ file: "/abs/path/graph-tokens.json", onEvent: (e) => console.log(formatEvent(e)) });
const accessToken = await store.getAccessToken({ signal, refresh: (t, s) => refreshViaEndpoint(t, { signal: s }) });
await store.writeLogin({ accessToken, refreshToken, clientId, scope, expiresAt }); // after a fresh login
```

- **Proper paths**: `read`, `getAccessToken` (refresh under lock + CAS), `writeLogin`. Check `API_VERSION` after loading; stop on mismatch.
- **Lock protocol `flock-1`** (macOS): persistent `<tokenfile>.lock` acquired with `O_EXLOCK`; the kernel releases it when the holder dies. Userspace never takes over, deletes or replaces the lock file; an overdue live holder only produces warnings, and waiters fail with `lock-held` at their deadline.
- **Switch file**: create `<tokenfile>.nolock` to disable locking (all writers fall back to the legacy unlocked path, read fresh on every call). Create/remove it only in a quiet window — see platform notes.
- **Low-level dangerous entries**: `writeAtomic`, `writeToken`, `withLock` skip re-read/CAS protections; prefer the proper paths.
- **Event whitelist**: `formatEvent(e)` prints only whitelisted fields per event type (`EVENT_FIELDS`); token values, token responses and upstream error text never appear in events or errors.

## Security

- **No secrets in code or logs** — tokens live only in the local token file; logs/events/error texts carry states, counts, pids and whitelisted codes only.
- **Token file hardening** — atomic writes (temp + rename + fsync), explicit `0600` with post-rename verification, pre-write CAS so a replaced token chain is never overwritten.
- **No blind resend** — outbound ambiguity is surfaced as `unknown`/`submitted` with read-back instructions, never auto-retried.
- **Drill isolation** — a test transport without a fake token source can never point at the production token file or anywhere under `~/.dsh`.
- **Threat model** — the lock protects cooperating processes of the same local user; it does not defend against malicious same-user processes.

## Platform notes

- Token locking requires macOS (`O_EXLOCK` kernel flock) and a volume that supports it; a self-check verifies the lock actually excludes.
- On Linux/Windows (or unsupported volumes), create `<tokenfile>.nolock` to use the legacy unlocked path. With locking off, coordinate refreshes yourself (single writer) — concurrent unlocked refreshes can lose a rotated refresh token.
- Switch changes in either direction should happen in a quiet window (no in-flight refresh or login write): removing the switch cannot drain legacy unlocked refreshes already in flight.

## License

MIT — see [LICENSE](LICENSE).

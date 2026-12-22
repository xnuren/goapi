# Email Validation API (Go)

A small backend API server written in Go that checks whether an email
address is valid **and likely deliverable**. It runs on **port 5834**
and uses only the Go standard library — no external packages to install.

## API at a glance

| | |
|---|---|
| Base URL | `http://localhost:5834` |
| Endpoint | `POST /validate/email` |
| Request body | JSON: `{"email": "user@example.com"}` (form-encoded `email=...` also works) |
| Response | JSON: `{"email": "...", "valid": true/false, "bounce": "yes"/"no", "disposable": "yes"/"no", "mx_records": [...], "mx_check": {...}, "smtp_check": {...}}` |

Every response includes these things about the email you sent:

| Field | Meaning |
|---|---|
| `email` | The address you sent (trimmed of surrounding whitespace) |
| `valid` | Overall verdict: `true` only if the format is correct **and** the email is not expected to bounce |
| `bounce` | `"yes"` if the email would likely bounce (invalid format, domain has no mail service, or the receiving server rejects the recipient), otherwise `"no"` |
| `disposable` | `"yes"` if the domain is a known disposable/temporary email provider, otherwise `"no"` |
| `mx_records` | The domain's real MX (mail server) records from a live DNS lookup, sorted by preference — `[]` if the domain has none or the lookup fails |
| `mx_check` | Direct probe of the domain's **own** MX server: connects to it on port 25, `EHLO`, `MAIL FROM`, `RCPT TO`, then disconnects — no email is sent. `{"status":"accepted","code":250,"host":"gmail-smtp-in.l.google.com"}` or `{"status":"rejected","code":550,...}` etc. |
| `smtp_check` | Same kind of handshake probe, but through **your configured relay** SMTP server (with login). `{"status":"skipped"}` unless the relay is configured — see [SMTP handshake check](#smtp-handshake-check-optional) |

> **Why not just check the format?** A well-formed address like
> `nosuchuser99999@gmail.com` *looks* valid, but Gmail's mail server
> rejects it with `550 5.1.1 NoSuchUser` — it would bounce. The
> `bounce` field and the direct MX probe exist to catch those cases.

## Requirements

- **Go 1.22 or newer** — download it from [go.dev/dl](https://go.dev/dl/)
  (on macOS you can also run `brew install go` if you use Homebrew)
- Nothing else. There are no third-party dependencies.

> ⚠️ Go was not installed on this Mac when this project was created
> (the server was tested with a temporary toolchain). Install Go first,
> then follow the steps below.

## How to run

```bash
cd /Users/atulkumar/Desktop/goapi

# Option A: run directly
go run .

# Option B: build a binary, then run it
go build -o server .
./server
```

You should see:

```
SMTP handshake check disabled (set SMTP_PASSWORD env var to enable)
Direct MX probe enabled (set MX_PROBE=off to disable)
MX resolver: using custom DNS server 192.168.1.1   (only if MX_DNS_SERVER set)
Rate limiting enabled: 20 checks per 24h0m0s per IP (permanent ban after >5 blocked attempts)
Shared Redis ban check enabled (ban:{ip} via Upstash REST)   (only if Upstash vars set)
Proxy headers trusted: X-Forwarded-For/X-Real-IP identify clients for rate limiting   (with mTLS or TRUST_PROXY_HEADERS=true; otherwise the log says NOT trusted)
email validation API listening on http://localhost:5834
POST http://localhost:5834/validate/email  {"email": "..."}
```

(With mTLS configured the listen lines say `https://` instead — see
[Backend security](#backend-security-mtls--rate-limiting).)

The server keeps running until you stop it with `Ctrl+C`.
To run the tests (optional):

```bash
go test ./... -v
go vet ./...
```

> ⚠️ **Restart after code changes:** a running `go run .` keeps serving
> the build from when you started it. After pulling/editing code, stop
> it (`Ctrl+C`) and run it again to pick up changes — otherwise you may
> be talking to an older version on port 5834.

### SMTP handshake check (optional, via your relay)

In addition to probing the destination domain's MX server directly, the
API can — for every format-valid email — perform a pre-send handshake
through **your own SMTP server**: connect → `EHLO` → `STARTTLS` (if
offered) → `AUTH` → `MAIL FROM` → `RCPT TO` → `QUIT`. It **disconnects
before `DATA`, so no email is ever sent** — it only asks the server
"would you accept mail for this recipient?"

This is configured **by environment variables only** (the password is
never stored in code):

| Variable | Default | Meaning |
|---|---|---|
| `SMTP_PASSWORD` | *(empty = relay check disabled)* | Password for your SMTP server. Setting this enables the relay check; can come from the environment or from a `.env` file (see below). |
| `SMTP_HOST` | `87.232.72.4` | Your SMTP server host/IP |
| `SMTP_PORT` | `25` | SMTP port |
| `SMTP_USER` | `mail@mailserver-00095.com` | Login user (also the default sender) |
| `SMTP_FROM` | = `SMTP_USER` | Envelope sender used in `MAIL FROM` |
| `SMTP_TLS_SERVER_NAME` | derived from `SMTP_HOST` (for the default IP: `web.cloudonfire.com`, whose name the server's certificate is issued for) | Name verified against the STARTTLS certificate |
| `SMTP_TIMEOUT` | `6` | Relay probe overall timeout in seconds. Raise it (e.g. `60` in `.env`) if you see `rcpt_to: read tcp ...: i/o timeout` errors and need the relay's verdict. |
| `MX_DNS_SERVER` | *(system default)* | DNS server used for **MX lookups**. Set to your router (e.g. `192.168.1.1`, from `/etc/resolv.conf`) if MX lookups are slow or come back empty due to dead IPv6 nameservers ahead of it. |
| `MX_PROBE` | *(on)* | Set to `off`/`false`/`0`/`no` to disable the **direct** MX probe (`mx_check`); the relay check still runs if configured |
| `MX_PROBE_TIMEOUT` | `4` | Direct MX probe overall timeout in seconds. Lower values answer faster on greeting-delay (tarpit) servers but may miss their verdict (falls back to relay/MX presence); raise if your logs show many `greeting: ... i/o timeout` errors on domains that should be accepted/rejected definitively. |
| `TRUST_PROXY_HEADERS` | `false` (auto-`true` with mTLS) | Honour `X-Forwarded-For`/`X-Real-IP` as the client IP for rate limiting. Set `true` **only** when the Next.js frontend is the sole caller of this port (e.g. plain-HTTP localhost dev); otherwise anyone reaching the port could spoof IPs to evade limits. With mTLS on, headers are trusted automatically (the client cert proves the caller). |
| `VALIDATOR_API_KEY` | *(unset = off)* | Optional shared secret: callers must send it as the `X-API-Key` header (all routes except `/health`). Defence in depth on top of mTLS, or the main auth control when TLS is terminated elsewhere. Set the same value in the Next.js server env and send the header in its fetch. |
| `VALIDATOR_API_KEY_HASH` | *(unset)* | Preferred alternative: SHA256 hex (64 chars) of the API key, e.g. `printf %s "$KEY" \| shasum -a 256`. Callers still send the raw key; Go hashes it and compares hashes, so the raw key need not be stored here and a leaked hash cannot be replayed as the key. Takes precedence over `VALIDATOR_API_KEY`. |
| `VALIDATOR_ENCRYPTION_KEY_PATH` | *(unset = plaintext mode)* | Path to the RSA private-key PEM for decrypting JWE email payloads (`RSA-OAEP-256`/`A256GCM`; payload `{email, generationtime}`, generationtime must be within 5 minutes). Set only on the validator host; the matching X.509 public cert belongs on the frontend (`VALIDATOR_ENCRYPTION_CERT_PATH` there). Unset = plaintext emails accepted as before. |
| `PROBE_ALLOW_PRIVATE_HOSTS` | `false` | Allow direct MX probes to non-public IPs. Leave off: the probe dials only public IPs so a submitted domain cannot make the validator connect to LAN hosts. Local-dev/testing only. |
| `CORS_ALLOWED_ORIGINS` | *(unset = `*`)* | Comma-separated browser origins allowed by CORS. Set to your frontend origin(s) if browsers ever call this API directly; set empty to send no CORS headers. Server-to-server callers ignore CORS entirely. |
| `HTTP_BIND_ADDR` | *(all interfaces)* | Bind address, e.g. `127.0.0.1` when the frontend runs on the same host — the port then isn't reachable from the network at all. |

The easiest way to supply the password is a `.env` file in the project
directory (already listed in `.gitignore` — never commit it):

```
SMTP_PASSWORD=your-smtp-password
```

The server loads `.env` automatically at startup (working directory
first, then next to the executable; variables already set in your shell
take precedence over the file). Then just start it normally — no
`export` needed:

```bash
go run .
```

The startup log then shows `SMTP handshake check enabled: ...` (never
the password). Without `SMTP_PASSWORD` (in the environment or `.env`),
the relay check is skipped but the direct MX probe still runs.
Note `.env` is read once at startup, so restart the server after
creating/editing it.

The relay (`smtp_check`) result looks like:

```json
{"status":"accepted","code":250}
{"status":"rejected","code":550,"detail":"rcpt_to: 550 ..."}
{"status":"error","code":535,"detail":"auth: 535 ..."}
{"status":"skipped"}
```

- `accepted` — the relay replied 250/251 to `RCPT TO`
- `rejected` — the relay replied with an error code to `RCPT TO`
  (`code` + server text are in `detail`)
- `error` — the check failed earlier (`connect`, `ehlo`, `starttls`,
  `auth`, or `mail_from` — named in `detail`)
- `skipped` — relay not configured, or the email format was invalid

Notes: credentials are never sent over plaintext (the relay must offer
`STARTTLS`, and its certificate is verified). The relay probe has a
6-second timeout (`SMTP_TIMEOUT`), the direct MX probe 4 seconds (`MX_PROBE_TIMEOUT`), so enabled checks
make responses a few seconds slower. See the limitations below about
what a relay accepting a recipient does and does not prove.

The relay handshake was tested against the default server
(`87.232.72.4:25`, banner `web.cloudonfire.com`): it offers `STARTTLS`
first, advertises `AUTH PLAIN LOGIN` only after TLS, authentication
succeeded (`235`), and it disconnected cleanly (`221`) without sending
any mail. You can re-run that live test yourself with:

```bash
SMTP_LIVE=1 go test -run TestSMTPHandshakeLive -v   # password is read from .env if present
```

## Backend security: mTLS + rate limiting

In production the browser never talks to this Go server directly:

```
Browser → POST /api/validate/email (Next.js server) ──mTLS──▶ this validator (:5834)
```

### mTLS (only your frontend host may connect)

Set these in the validator's environment (or `.env`):

| Variable | Meaning |
|---|---|
| `TLS_CERT_PATH` | Server certificate for the validator (with `TLS_KEY_PATH`) |
| `TLS_KEY_PATH` | Server private key |
| `MTLS_CA_PATH` | CA bundle that signs *client* certificates (strongly recommended) |
| `MTLS_ALLOWED_CLIENTS` | Comma-separated client identities allowed in (CN or DNS/email/URI SAN). Empty = any CA-signed client cert |

Behavior:

- **Both cert+key set** → the server serves **HTTPS on the same port
  5834** and requires a CA-signed client certificate
  (`RequireAndVerifyClientCert`, TLS ≥ 1.2). No cert → TLS handshake
  failure. Cert signed by your CA but not in the allowlist → `403`.
  Only one of cert/key set → startup fails with a clear error.
- **Neither set** → plain HTTP as before (local development), with a
  startup warning when rate limiting is on. In this mode forwarded-IP
  headers are **ignored** unless `TRUST_PROXY_HEADERS=true` — anyone
  who can reach the port could otherwise spoof IPs to evade the
  limiter/ban lists. Don't expose plain HTTP beyond localhost/the
  frontend host (or set `HTTP_BIND_ADDR=127.0.0.1` when the frontend
  runs on the same machine).

Additional request-security controls (all on by default):

- **Optional API key** — set `VALIDATOR_API_KEY` and the caller must
  send it as `X-API-Key` (constant-time compared; `/health` exempt).
  Extra defence in depth on top of mTLS, or the auth control when no
  mTLS is used.
- **SSRF guard on direct probes** — submitted domains are
  attacker-controlled, and their MX hosts could point at LAN
  addresses. The direct probe resolves the mail host and dials only
  public IPs (loopback/private/link-local/CGNAT/reserved are
  refused and reported as `mx_check: skipped`; override only for
  local testing with `PROBE_ALLOW_PRIVATE_HOSTS=true`).
- **Request hardening** — 1 MiB body cap on every encoding (JSON,
  form, multipart), header/read/write/idle server timeouts,
  `Cache-Control: no-store` + `nosniff` on responses (they contain
  email addresses), and probe error details with local IP addresses
  stripped. At most 32 validations run outbound SMTP probes at
  once; excess requests are answered from MX presence with the
  probes marked `skipped` ("validator busy") instead of piling up.
- **Redis transport** — the Upstash REST URL must be `https://`
  (loopback excepted), so the token in the `Authorization` header
  never crosses the network in plaintext. Ban verdicts are cached
  briefly in memory (60s banned / 5s allowed) to avoid a REST
  round-trip per request.

On the frontend (Next.js) side, point it at the validator with e.g.
`VALIDATOR_API_URL=https://<validator-host>:5834` plus
`MTLS_CLIENT_CERT_PATH`, `MTLS_CLIENT_KEY_PATH`, and `MTLS_CA_PATH`
(it already supports this; browsers/proxies never see certificates).

Certificates: issue one server cert (SAN = validator hostname/IP the
frontend dials) and one client cert per calling service (CN/SAN =
that service's identity, e.g. `nextjs-frontend`), all signed by your
private CA; rotate before expiry. Keep key files on the servers only —
never commit them (`.gitignore` already excludes `*.key`, `mtls/`,
`certs/`), never prefix them `NEXT_PUBLIC_`. For a quick local test
certificates, `openssl` with a throwaway CA works exactly like the
ones used to test this code.

### Rate limiting + permanent IP ban (same policy as the frontend)

`POST /validate/email` is rate-limited per client IP (defaults match
the frontend exactly):

| Variable | Default | Meaning |
|---|---|---|
| `RATE_LIMIT_MAX` | `20` | Allowed checks per IP per window (`0` disables) |
| `RATE_LIMIT_WINDOW` | `24h` | Window length (Go duration, e.g. `24h`, `1h`) |
| `RATE_LIMIT_MAX_STRIKES` | `5` | Ban when blocked attempts exceed this (6th blocked attempt bans) |

Behavior per IP (identified by first `X-Forwarded-For` hop, else
`X-Real-IP`, else the TCP peer — but the forwarded headers are only
honoured when trusted: mTLS on, or `TRUST_PROXY_HEADERS=true` in
dev; otherwise the TCP peer is the identity and spoofed headers are
ignored):

1. **Banned IP** → `403` immediately with the permanent-ban message.
2. **First 20 checks** in the 24h window pass; the **21st gets `429`**
   with a `Retry-After` header (seconds until reset) and a message
   showing when the window resets.
3. Each `429` adds a **strike** (24h strike window). **More than
   5 strikes (the 6th blocked attempt) permanently bans the IP**:
   `403` — *"Your IP address (…) has been permanently blocked after
   repeated rate-limit violations. Contact info@reru.io with your IP
   address (…) to remove restrictions."*

Storage split, honestly:

- **Frontend (primary, durable):** Redis counters/strikes/ban mirror +
  Postgres `banned_ips`/`check_log`. Survives restarts.
- **This validator (defense-in-depth):** if `UPSTASH_REDIS_REST_URL` +
  `UPSTASH_REDIS_REST_TOKEN` are set (as in `.env` here), it also
  **reads** the shared `ban:{ip}` key and rejects banned IPs with
  `403` — read-only, so checks are never double-counted (fail-open if
  Redis is unreachable). Its own counters/strikes/bans are **in-memory
  per-process** with the same thresholds: they protect the validator
  if called directly, but reset on restart. Unbanning a frontend-banned
  IP = delete its Postgres `banned_ips` row + Redis `ban:{ip}` key (and
  restart this validator if it also banned the IP in memory).

Local testing note: with defaults on, your own `curl` testing from one
IP stops after 20 checks/day — set `RATE_LIMIT_MAX=0` (or a higher
value) in the environment for heavy local testing.

## How to use it

### 1. Validate an email (JSON — recommended)

```bash
curl -X POST http://localhost:5834/validate/email \
  -H 'Content-Type: application/json' \
  -d '{"email":"user@example.com"}'
```

Response (relay check enabled via `.env`, as configured here):

```json
{"email":"user@example.com","valid":false,"bounce":"yes","disposable":"no","mx_records":[],"mx_check":{"status":"skipped","detail":"domain publishes a null MX record (accepts no mail)"},"smtp_check":{"status":"rejected","code":550,"detail":"rcpt_to: 550 550 an MX or SRV record indicated no SMTP service"}}
```

`example.com` publishes a *null MX* record meaning "accepts no mail",
so it correctly reports `valid:false, bounce:"yes"`.

A mailbox that doesn't exist at a real provider is caught by the
direct MX probe — this address is well-formed, and your relay even
accepts it, but Gmail's own server rejects it, so it bounces:

```bash
curl -X POST http://localhost:5834/validate/email \
  -H 'Content-Type: application/json' \
  -d '{"email":"nosuchuser99999@gmail.com"}'
```

```json
{"email":"nosuchuser99999@gmail.com","valid":false,"bounce":"yes","disposable":"no","mx_records":[{"preference":5,"host":"gmail-smtp-in.l.google.com"}, "... 4 more ..."],"mx_check":{"status":"rejected","code":550,"host":"gmail-smtp-in.l.google.com","detail":"rcpt_to: 550 550 5.1.1 ... NoSuchUser ..."},"smtp_check":{"status":"accepted","code":250}}
```

A disposable address is flagged `"disposable":"yes"` — note it can
still be `valid:true, bounce:"no"` (the disposable provider *does*
accept mail; it's just temporary):

```json
{"email":"user@mailinator.com","valid":true,"bounce":"no","disposable":"yes","mx_records":[{"preference":1,"host":"mail2.mailinator.com"}, "..."],"mx_check":{"status":"accepted","code":250,"host":"mail2.mailinator.com"},"smtp_check":{"status":"accepted","code":250}}
```

An email with invalid format returns the same shape with
`"valid": false, "bounce": "yes"` (disposable/MX/SMTP checks are
skipped for it):

```bash
curl -X POST http://localhost:5834/validate/email \
  -H 'Content-Type: application/json' \
  -d '{"email":"not-an-email"}'
```

```json
{"email":"not-an-email","valid":false,"bounce":"yes","disposable":"no","mx_records":[],"mx_check":{"status":"skipped"},"smtp_check":{"status":"skipped"}}
```

### 2. Validate with a form-encoded body

If you're calling it from an HTML form or a simple script, you can send
the `email` value as regular form data instead of JSON:

```bash
curl -X POST http://localhost:5834/validate/email \
  -d 'email=user@example.com'
```

```json
{"email":"user@example.com","valid":false,"bounce":"yes","disposable":"no","mx_records":[],"mx_check":{"status":"skipped","detail":"domain publishes a null MX record (accepts no mail)"},"smtp_check":{"status":"rejected","code":550,"detail":"rcpt_to: 550 550 an MX or SRV record indicated no SMTP service"}}
```

### 3. From JavaScript (browser)

CORS is enabled (by default `Access-Control-Allow-Origin: *`; restrict
with `CORS_ALLOWED_ORIGINS`), so a web page can call it directly:

```javascript
const res = await fetch('http://localhost:5834/validate/email', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ email: 'user@gmail.com' }),
});
const data = await res.json();
console.log(data.valid);       // overall verdict (format + not bouncing)
console.log(data.bounce);      // "yes" | "no"
console.log(data.disposable);  // "yes" | "no"
console.log(data.mx_records);  // [{ preference: 5, host: 'gmail-smtp-in.l.google.com' }, ...]
console.log(data.mx_check);    // direct probe of the domain's own MX server
console.log(data.smtp_check);  // relay probe { status: 'accepted', code: 250 }
```

## Responses and status codes

| Situation | Status | Body |
|---|---|---|
| Email supplied, deliverable (format OK, not bouncing) | `200` | `{"email":"...","valid":true,"bounce":"no","disposable":"no","mx_records":[...],"mx_check":{"status":"accepted","code":250},"smtp_check":{"status":"accepted","code":250}}` |
| Email supplied, would bounce (bad format, no mail service, or recipient rejected) | `200` | `{"email":"...","valid":false,"bounce":"yes","disposable":"no","mx_records":[...],"mx_check":{...},"smtp_check":{...}}` |
| Rate-limited (over limit for this IP) | `429` (+ `Retry-After` header) | `{..., "error":"Rate limit exceeded for IP address (...): ..."}` |
| Banned IP, or client cert not authorized | `403` | `{..., "error":"Your IP address (...) has been permanently blocked ..."}` / `"client certificate not authorized"` |
| API key missing/wrong (only when `VALIDATOR_API_KEY`/`VALIDATOR_API_KEY_HASH` set) | `401` | `{..., "error":"unauthorized: missing or invalid API key"}` |
| Body over 1 MiB | `413` | `{..., "error":"request body too large (max 1 MiB)"}` |
| `email` field missing from the body | `400` | `{"email":"","valid":false,"bounce":"yes","disposable":"no","mx_records":[],"mx_check":{"status":"skipped"},"smtp_check":{"status":"skipped"},"error":"missing \"email\" value in request body"}` |
| Malformed JSON body | `400` | `{"email":"","valid":false,"bounce":"yes","disposable":"no","mx_records":[],"mx_check":{"status":"skipped"},"smtp_check":{"status":"skipped"},"error":"invalid JSON body, expected ..."}` |
| Any method other than POST on `/validate/email` | `405` | `{"email":"","valid":false,"bounce":"yes","disposable":"no","mx_records":[],"mx_check":{"status":"skipped"},"smtp_check":{"status":"skipped"},"error":"method not allowed, use POST"}` |
| Unknown URL path | `404` | `{"email":"","valid":false,"bounce":"yes","disposable":"no","mx_records":[],"mx_check":{"status":"skipped"},"smtp_check":{"status":"skipped"},"error":"not found"}` |

In short: **`200` + `valid:false` + `bounce:"yes"` means "this email
is invalid / would bounce"** — that is a normal answer, not an error.
`400` means the request itself was wrong (e.g. you forgot to send the
`email` value).

## How the validation works

When a request arrives, it first passes the middleware chain (mTLS
client-certificate auth if enabled → shared Redis ban check → per-IP
rate limit on this endpoint — see
[Backend security](#backend-security-mtls--rate-limiting)), then:

1. **Reads the `email` value** from the POST body — JSON
   (`{"email": "..."}`), form-encoded, or multipart form data.
   (Request bodies are capped at 1 MiB.)
2. **Trims surrounding whitespace** from the value.
3. **Checks the format** (`isValidEmail` in `main.go`):
   - Not empty, no spaces anywhere, total length ≤ 254 characters.
   - `net/mail.ParseAddress` must accept it *and* return exactly the
     input — this rejects display-name forms like `Bob <bob@example.com>`.
   - Local part (before `@`) is 1–64 characters, with no leading,
     trailing, or consecutive dots (`.user@…`, `us..er@…` are invalid).
   - Domain (after `@`) has **at least two labels** separated by dots,
     each 1–63 letters/digits/hyphens and not starting or ending with a
     hyphen, with no leading/trailing/consecutive dots.
   - The top-level domain (last label) is at least 2 letters
     (or a punycode `xn--…` TLD), so `user@example` and `user@example.c`
     are invalid.
   
   Failing this step already settles the verdict: `valid:false,
   bounce:"yes"`, and the remaining steps are skipped.
4. **Checks if it's disposable** (`isDisposableEmail`): the domain is
   compared (case-insensitively) against a built-in list of common
   disposable email providers (`mailinator.com`, `guerrillamail.com`,
   `temp-mail.org`, `yopmail.com`, `throwaway.email`, … — see
   `disposableDomains` in `main.go`). Subdomains of a listed domain
   (e.g. `sub.mailinator.com`) also count. Result: `"yes"` or `"no"`.
5. **Fetches the domain's MX records** (`lookupMXRecords`): a live DNS
   lookup (`net.Resolver.LookupMX`, 15-second timeout) returns the mail
   servers for the domain, sorted by preference (lowest first = tried
   first by mail senders), with trailing dots removed from host names.
   A domain that publishes a *null MX* (`.` — "accepts no mail",
   RFC 7505, e.g. `example.com`) yields an empty list **and** is
   remembered as null-MX (it must never fall back to step 6's
   implicit-MX delivery).
6. **Probes the domain's own mail server directly** (`probeMXHost`,
   `mx_check`): the mail host is the lowest-preference MX server, or —
   when the domain has no MX record but resolves — the domain itself
   (implicit MX). The probe connects to port 25 from this server,
   sends a proper FQDN `EHLO` (sender domain), `MAIL FROM`, and
   `RCPT TO` for your address, then disconnects with `QUIT` —
   **before `DATA`, so no email is ever sent** (4-second timeout, `MX_PROBE_TIMEOUT`;
   `STARTTLS` is attempted if the server demands it before `MAIL`).
   Disable with `MX_PROBE=off`.
7. **Relay handshake probe** (`smtpHandshakeCheck`, `smtp_check`): if
   your SMTP relay is configured (`SMTP_PASSWORD` set), the same
   envelope exchange is repeated through it with login, again
   disconnecting before `DATA` (6-second timeout; it is started after
   a 2-second head start only if the direct probe is slow or
   inconclusive, and reported `skipped` when the direct verdict is
   conclusive — so most requests never touch the relay). See
   [SMTP handshake check](#smtp-handshake-check-optional).
8. **Decides bounce** (`isBounce`): the email **bounces** when the
   format is invalid, the domain publishes a null MX, there is no
   mail host at all, the domain's own server rejects the recipient
   (`mx_check: rejected`), or — when the direct probe was
   inconclusive — the relay rejected it. Otherwise it does not
   bounce. `valid` is then simply "format OK **and** not bouncing".
9. **Replies with JSON** — email, overall `valid`, `bounce`,
   `disposable`, `mx_records`, `mx_check`, and `smtp_check`.

Examples (verified live):

| Email | Valid? | Bounce? | Disposable? | Why |
|---|---|---|---|---|
| `user@example.com` | ❌ | **Yes** | No | Null MX — "accepts no mail"; relay also rejects (550) |
| `nosuchuser99999@gmail.com` | ❌ | **Yes** | No | Gmail MX rejects recipient (`550 5.1.1 NoSuchUser`); relay accepts, but the direct verdict wins |
| `user@nonexistent-domain-xyz-12345.com` | ❌ | **Yes** | No | No MX, domain doesn't resolve; relay: `550 Unrouteable address` |
| `test@test.com` | ❌ | **Yes** | No | No MX records and domain doesn't resolve (`mx_records` empty) |
| `not-an-email` | ❌ | **Yes** | No (not checked) | No `@` — format invalid |
| `mail@mailserver-00095.com` | ✅ | No | No | Own MX server accepts the recipient directly (`mx_check` 250) |
| `user@mailinator.com` | ✅ | No | **Yes** | Disposable provider, but it *does* accept mail |
| `user@exam ple.com` | ❌ | **Yes** | No (not checked) | Space in domain — format invalid |
| `Bob <bob@example.com>` | ❌ | **Yes** | No (not checked) | Display-name form, not a bare address |

### Good to know (limitations)

- **`valid` means "not expected to bounce, based on these checks"** —
  it is not a proof that a mailbox exists. Two important cases:
  - **Catch-all domains** accept `RCPT TO` for *every* localpart
    (your own `mailserver-00095.com` behaves this way), so a
    nonexistent mailbox there still probes as `accepted`.
  - **Relay acceptance ≠ mailbox exists.** When the probe goes
    through your authenticated relay, the relay accepting a recipient
    for an *external* domain usually just means "I'll try to deliver
    it" — which is why the direct MX probe (step 6) is the decisive
    bounce signal whenever it reaches the `RCPT TO` stage.
- **Inconclusive probes don't count against the email.** If the
  direct probe cannot reach the MX server (`mx_check: error` —
  blocked, timeout, greylisting), bounce falls back to the relay
  verdict and MX presence: a domain with MX records that nobody
  actively rejected is `bounce:"no"`. Some large providers block
  unauthenticated probes from non-mail-server IPs entirely; expect
  `error` results (`mx_check`, `host` + failure stage in `detail`)
  for those.
- **The disposable list is built-in and static** (no network fetch at
  runtime). It covers the common providers but can't be exhaustive —
  add domains to `disposableDomains` in `main.go` to extend it.
- **An empty `mx_records` list** means "no usable MX records found":
  the domain may genuinely have none, publish a null MX, or the DNS
  lookup may have failed/timed out (15 seconds). When the relay check
  is enabled its verdict (plus the direct probe / DNS resolution in
  step 6) distinguishes most of these in `bounce`.
- **Latency:** MX lookups and implicit-host resolutions are cached
  (5 min positive / 60s negative) and run in parallel, and the relay
  probe only starts if the direct probe hasn't answered conclusively
  within 2 seconds — typically 1–3 seconds end-to-end, and repeat
  checks of the same domain are DNS-free. Both probes cap their TCP
  connect at 3 seconds. Worst case for a domain whose DNS answers
  slowly (some routers take ~3s even to return NXDOMAIN) plus an
  unreachable/tarpitting mail server is bounded by the DNS/probe
  timeouts, and the verdict then falls back to MX presence.
- **Keep the SMTP password secret:** pass it only via the
  `SMTP_PASSWORD` environment variable / `.env` file — never
  hard-code it in `main.go`, commit it, or share it. If it was ever
  shared in plain text, consider changing it.

## Other endpoints

| Endpoint | Description |
|---|---|
| `GET /health` | `{"status":"ok","port":"5834"}` — quick "is it up?" check |
| `GET /` | Service info and usage text |
| `OPTIONS ...` | CORS pre-flight (handled automatically) |

## Project structure

| File | What it does |
|---|---|
| `main.go` | The whole server: routing, request parsing, format validation, disposable check, MX lookup, direct MX probe, bounce decision, relay handshake probe, JSON responses |
| `main_test.go` | Tests for the validator, disposable check, MX lookup, bounce decision, direct probe + relay handshake (fake SMTP/DNS servers + opt-in live test), `.env` parsing, mTLS client-cert auth, rate limiting/ban (fake clock), Redis ban checker, and the HTTP handler (`go test ./...`) |
| `go.mod` | Module definition (`module goapi`, Go 1.22) — no dependencies |
| `.env` | Local secrets such as `SMTP_PASSWORD` — read automatically at startup, free-form `KEY=value` lines |
| `.gitignore` | Keeps `.env` (secrets) and built binaries out of version control |

## Troubleshooting

- **`go: command not found`** — Go isn't installed (or terminal needs
  reopening after install). Install it from [go.dev/dl](https://go.dev/dl/),
  then open a new terminal and retry `go run .`.
- **`listen tcp :5834: bind: address already in use`** — another copy of
  the server is already running (possibly an older version — a running
  `go run .` does not pick up code edits). Stop it with `Ctrl+C` in its
  terminal (or find it with `lsof -i :5834`, then `kill <PID>`), then
  start the current code again.
- **`curl: (7) Failed to connect`** — the server isn't running.
  Start it with `go run .` in this folder and leave that terminal open.
- **`smtp_check` is always `"skipped"`** — the relay check is disabled
  until `SMTP_PASSWORD` is available from the server's environment or
  from a `.env` file in the project directory. `.env` is read once at
  startup, so restart the server (`Ctrl+C`, then `go run .`) after
  creating or editing it — a server started before the `.env` existed
  stays "skipped" until restarted.
- **`mx_check` is `"skipped"` with "domain has no MX records..."** —
  that domain publishes no MX and doesn't resolve (or publishes a
  null MX): there is no mail server to probe, and the email counts as
  bouncing. Set `MX_PROBE=off` if you want to skip direct probes
  entirely (`mx_check` then reports `"disabled via MX_PROBE=off"` and
  bounce falls back to MX presence + the relay verdict).
- **`mx_check` status `"error"`** — the domain's MX server couldn't be
  probed (connection refused/timeout, greeting/EHLO/MAIL FROM failure,
  or it's blocked from probing). The email is *not* marked bouncing
  for this alone; check `detail` for the failing stage.
- **`smtp_check` status `"error"` with `auth:` / `starttls:`** — check
  the relay credentials/host; note the relay only advertises `AUTH`
  after `STARTTLS`, and connecting by IP needs `SMTP_TLS_SERVER_NAME`
  set to a name on its certificate (default `web.cloudonfire.com` for
  the default IP above).
- **`smtp_check` error `rcpt_to: read tcp ...: i/o timeout`** — your
  relay took longer than the probe timeout to answer `RCPT TO` (it does
  DNS/RBL checks at that stage). This is inconclusive, not a rejection —
  the bounce verdict in the same response falls back to `mx_check`.
  Retry the same email, or raise `SMTP_TIMEOUT` in `.env`
  (e.g. `SMTP_TIMEOUT=60`) and restart.
- **Every email takes ~10s and `mx_records` comes back empty (but `dig` works)** —
  Go's pure-Go DNS resolver tries each nameserver in `/etc/resolv.conf`
  in turn; a dead ISP IPv6 nameserver costs a 5s timeout per query,
  which can exceed lookup deadlines (MX deadline is 15s to tolerate
  this). Setting `MX_DNS_SERVER=<router IP>` in `.env` (e.g.
  `192.168.1.1`) makes MX lookups answer in milliseconds. Restart
  after editing `.env`.
- **TLS handshake errors (`curl: (56)`/`(35)`) against `https://…:5834`** —
  mTLS is on: present a CA-signed client cert
  (`curl --cacert <ca.crt> --cert <client.crt> --key <client.key> https://…`).
  No cert → handshake failure; CA-signed but not allowlisted → `403`
  "client certificate not authorized". Plain `http://` to the TLS port
  gets `Client sent an HTTP request to an HTTPS server.`
- **`429` / banned after local testing** — defaults allow 20 checks/day
  per IP. For heavy local testing set `RATE_LIMIT_MAX=0` (or higher) in
  the environment. This validator's in-memory ban clears on restart;
  a frontend (Redis/Postgres) ban persists until its row + `ban:{ip}`
  key are deleted — see [Backend security](#backend-security-mtls--rate-limiting).
- **Slow responses / timeouts** — each enabled probe adds network
  round-trips (plus possible anti-spam greeting delays). Set
  `MX_PROBE=off` to skip the direct probe, or unset `SMTP_PASSWORD`
  to skip the relay probe.

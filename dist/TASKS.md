# Distributed version — task breakdown by file

This bundle is the standalone, distributable copy of the email
validation API (stdlib-only Go, no external dependencies):

| File | Lines | Role |
|---|---|---|
| `main.go` | ~1850 | the entire server (comment-free) |
| `main_test.go` | ~1350 | the entire test suite (fakes/stubs included, no network in normal runs) |
| `go.mod` | 3 | module definition (`module goapi`, `go 1.22`) — required for the copy to build/test on its own |
| `TASKS.md` | — | this file |

Deliberately **not** included: `.env` and any secrets (SMTP password,
Redis/Postgres tokens), TLS keys/certificates, and binaries. The
recipient supplies those via environment variables / their own
`.env` (see "Recipient setup" below).

Build / test / run from this folder:

```bash
go build -o goapi-server .   # distributed binary
go test ./...                 # full suite (offline fakes; live tests are opt-in)
go run .                      # dev server on http://localhost:5834
```

---

## `main.go` — implementation tasks

### Startup & configuration (`main`, `loadDotEnv`, `loadSMTPConfig`)
- [x] Load `.env` (cwd, then next to executable); real env vars win
- [x] SMTP relay config from env (`SMTP_HOST/PORT/USER/PASSWORD/FROM/TLS_SERVER_NAME/TIMEOUT`)
- [x] Custom DNS resolver via `MX_DNS_SERVER`
- [x] Wire feature flags: `MX_PROBE`, `TRUST_PROXY_HEADERS`, `VALIDATOR_API_KEY`,
      `PROBE_ALLOW_PRIVATE_HOSTS`, `CORS_ALLOWED_ORIGINS`, `HTTP_BIND_ADDR`
- [x] mTLS config load (fail fast on partial cert/key), client allowlist parse
- [x] Rate limiter + shared Redis ban checker construction (with startup logs)
- [x] HTTP server hardening: header/read/write/idle timeouts, max header size,
      graceful shutdown on SIGINT/SIGTERM

### HTTP layer (`validateEmailHandler`, `healthHandler`, `rootHandler`, `extractEmail`)
- [x] `POST /validate/email` only (405 otherwise); `GET /health`, `GET /`
- [x] Accept JSON, form-encoded and multipart bodies; 1 MiB cap on all encodings
      (`413` when exceeded), `400` for missing/malformed `email`
- [x] Gated pipeline: format → MX gate → disposable gate → SMTP stage → bounce verdict
- [x] Lazy relay probe: relay starts after a 2s head start only if the direct
      probe is slow/inconclusive; skipped when the direct verdict is conclusive
- [x] Probe concurrency cap (32); excess requests answered from MX presence
      ("validator busy")

### Validation core (`isValidEmail`, `isDisposableEmail`, `isBounce`)
- [x] Syntax: length, no spaces, exact `net/mail` parse, local-part dot rules,
      domain labels, TLD ≥2 letters or punycode
- [x] Built-in disposable-domain list (subdomains match, suffix tricks don't)
- [x] `valid` = format OK **and** not bouncing; `bounce` decision table
      (direct verdict decisive, relay only when direct inconclusive)

### DNS (`lookupMXRecordsFull`, MX cache, `customDNSResolver`)
- [x] MX lookup sorted by preference; null MX (RFC 7505) filtered and flagged
- [x] Implicit-MX fallback (domain itself) via the configured resolver, never on null MX
- [x] In-memory MX cache: 5 min positive/null-MX, 60s negative, max 4096 entries

### Outbound probes
- [x] Direct MX probe (`probeMXHost`): EHLO FQDN → MAIL FROM → RCPT TO → QUIT,
      never DATA; one STARTTLS upgrade+retry on 530
- [x] SSRF guard: dial only public IPs pinned from resolution
      (loopback/private/link-local/CGNAT/reserved/documentation refused)
- [x] Relay handshake (`smtpHandshakeCheck`): STARTTLS (verified) → AUTH PLAIN/LOGIN,
      credentials refused over plaintext (loopback exempt) → MAIL/RCPT → QUIT, never DATA
- [x] 3s TCP dial cap on both probes; 6s overall defaults (`SMTP_TIMEOUT` overrides relay)
- [x] Context-cancellation watchers; error details sanitised (no local IPs);
      CR/LF injection guards on addresses
- [x] SMTP reply lines capped at 8 KiB; a resolution failure fails the
      probe instead of falling back to unchecked hostname dials

### Request security middleware (execution order: security headers → CORS →
### client-cert → API key → Redis ban → rate limit → handler)
- [x] `withSecurityHeaders`: `Cache-Control: no-store`, `nosniff`, `Referrer-Policy`
- [x] `withCORS`: `*` by default, `CORS_ALLOWED_ORIGINS` allowlist when set
- [x] `withClientCertAuth`: RequireAndVerifyClientCert + `MTLS_ALLOWED_CLIENTS` allowlist
- [x] `withAPIKeyAuth`: optional `X-API-Key` shared secret (constant-time; `/health` exempt)
- [x] `withRedisBanCheck`: read-only Upstash `ban:{ip}` check, HTTPS enforced,
      verdict cache (60s banned / 5s allowed), fail-open on errors
- [x] `withRateLimit` + `rateLimiter`: N/window → 429+`Retry-After`, strikes → permanent 403 ban
- [x] `clientIP`: X-Forwarded-For/X-Real-IP only when trusted (mTLS or `TRUST_PROXY_HEADERS=true`), valid IP literals only

---

## `main_test.go` — test tasks

### Test doubles (no real network in normal runs)
- [x] `fakeMXResolver` / `countingMXResolver` + `stubMXResolver` (also resets MX cache)
- [x] `stubDirectProbe`, `stubLookupHost` — replace outbound probe/DNS
- [x] `fakeSMTPServer` (records commands, asserts QUIT-without-DATA) + `fakeSMTPConfig`
- [x] `enableTrustProxyHeaders` helper for middleware tests

### Email rules
- [x] `TestIsValidEmail` (valid/invalid tables incl. dots, labels, TLD, punycode)
- [x] Disposable detection incl. subdomains and suffix-trick domains
- [x] `TestIsBounce` decision table (direct wins, relay fallback, null MX, no host)

### DNS & MX
- [x] Sorting/trimming, error → empty non-nil, null-MX handling
- [x] `TestMXCache` — second lookup of same domain does not re-query DNS

### Handler pipeline
- [x] Present-but-invalid email → 200 `valid:false`; missing/malformed → 400
- [x] MX gate: no MX → SMTP stage skipped entirely (relay never contacted)
- [x] Disposable gate: SMTP stage skipped entirely
- [x] Relay verdict used when direct is inconclusive (`TestValidateEmailHandlerSMTPCheck`)
- [x] Direct-conclusive → relay never contacted; saturated stage → "validator busy"
- [x] Oversized body → 413

### SMTP probes
- [x] Accepted (250) / rejected (550) at RCPT TO, QUIT before DATA, EHLO/MAIL/RCPT present
- [x] Relay context cancellation aborts a stalled handshake promptly
- [x] Non-public mail hosts blocked (`TestProbeMXHostBlocksPrivateIPs`, `TestIsPublicIP`)
- [x] Live relay test kept opt-in behind `SMTP_LIVE=1` + `SMTP_PASSWORD`

### Request security
- [x] Client-cert allowlist (CN/DNS SAN, wrong CN, no cert, empty allowlist)
- [x] `clientIP` trusted vs untrusted (spoofed XFF ignored when untrusted)
- [x] Rate limiter windows/strikes/permanent ban (fake clock) + middleware sequence 200→429→403
- [x] Redis ban checker (fake Upstash), HTTPS requirement, verdict caching
- [x] API key auth (401 no/wrong key, pass with key, `/health` exempt, empty key disables)
- [x] Security headers present; CORS default vs allowlist vs disabled

Run: `go test ./...` — optionally `go test -race ./...`, and
`SMTP_LIVE=1 go test -run TestSMTPHandshakeLive -v` for the real relay.

---

## Shared contracts between the two files

Both files are one Go package (`main`), so tests reach internals
directly. Keep these in sync when editing either side:

- **Stub seams in `main.go`** used by `main_test.go`: `directProbeFunc`,
  `lookupHostFunc`, `defaultMXResolver`, `probeLookupIP`
- **Globals reset by tests**: `smtpSettings`, `mxProbeEnabled`,
  `trustProxyHeaders`, `allowPrivateProbeHosts`, `sharedBanChecker`,
  `corsAllowedOrigins`/`corsOriginsConfigured`, `smtpStageSem`, MX cache
  (`resetMXCache`)
- **Env-var contract**: `main.go` reads env in `main`/`load*` functions;
  tests use `t.Setenv` or the stub seams above instead of process env tricks
- **Response contract**: `validateResponse` JSON shape is asserted by
  handler tests — changing fields means updating both files and the README

---

## Recipient setup (distributed-version checklist)

- [ ] Provide secrets via environment or a private `.env` next to the
      binary — never commit/send them with this bundle:
      `SMTP_PASSWORD` (enables relay probe), optionally
      `UPSTASH_REDIS_REST_URL`/`UPSTASH_REDIS_REST_TOKEN`,
      `MX_DNS_SERVER` (e.g. `192.168.1.1` for fast MX lookups)
- [ ] Decide transport security: mTLS (`TLS_CERT_PATH`, `TLS_KEY_PATH`,
      `MTLS_CA_PATH`, `MTLS_ALLOWED_CLIENTS`) for production, or plain
      HTTP + `VALIDATOR_API_KEY` (+ `HTTP_BIND_ADDR=127.0.0.1`) for
      localhost-only deployments
- [ ] Set `TRUST_PROXY_HEADERS=true` only when the frontend is the
      sole caller over plain HTTP (auto-trusted under mTLS)
- [ ] Verify: `go test ./...` green, then `go run .` and
      `curl -X POST localhost:5834/validate/email -d '{"email":"user@example.com"}'`
      (frontend integration details live in the main README, not in this bundle)

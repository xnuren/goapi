# Reru deployment — Oracle Linux 8/9, two VMs (frontend + backend)

Full, copy-paste deployment for the on-site email trial:

- **VM1 (public, frontend):** Nginx + AlphaSSL (`reru.io`, `www`) →
  Next.js server action. Also terminates the validator endpoint
  `ap-hyderabad-1-validation.reru.io` with mTLS client-certificate
  verification and proxies it internally.
- **VM2 (private, backend):** the Go validator only. No public IP
  exposure for its port; reachable only from VM1 over the private
  network.

Works identically on Oracle Linux 8 and 9 (all commands are `dnf`-based).

```mermaid
flowchart TD
    Browser["Browser<br/>trial page form"]
    subgraph VM1["VM1 — frontend (public IP)"]
        NginxPub["Nginx :443<br/>AlphaSSL *.reru.io + reru.io<br/>browser TLS termination"]
        Next["Next.js :3000 (127.0.0.1 only)<br/>validateEmailAction<br/>session cookie · IP/session counters · bans"]
        NginxVal["Nginx :443 ap-hyderabad-1-validation.reru.io<br/>ssl_verify_client on — internal CA reru-client-ca<br/>verifies Next.js client certificate"]
        NginxPub --> Next
        Next -->|"mTLS client cert + X-API-Key (raw)<br/>X-Forwarded-For / X-Real-IP"| NginxVal
    end
    subgraph VM2["VM2 — backend (private network only)"]
        Go["Go validator :5834<br/>binds VM2 private IP only<br/>X-API-Key checked against stored SHA256 hash"]
        NginxVal -->|"proxy_pass http://VM2_PRIVATE_IP:5834<br/>private network"| Go
    end
    Browser -->|"HTTPS :443"| NginxPub
    Next --> Redis[("Upstash Redis<br/>counters · bans · abuse log")]
    Next --> PG[("Postgres<br/>banned_ips · check_log")]
    Go --> DNS["Public DNS 1.1.1.1<br/>MX + host lookups (cached)"]
    Go --> SMTP["SMTP :25<br/>direct MX probes + relay"]
```

Request sequence (one trial check):

```mermaid
sequenceDiagram
    participant B as Browser
    participant N as Nginx (VM1 :443)
    participant A as Next server action
    participant R as Redis / Postgres
    participant V as Nginx validator host (mTLS)
    participant G as Go validator (VM2 :5834)
    B->>N: page form submit (same-origin server action)
    N->>A: proxied request + X-Forwarded-For (real IP)
    A->>A: issue/validate reru_session cookie
    A->>R: ban check + INCR checks:ip + checks:session (24h)
    alt banned or over limit
        A-->>B: banned / rate_limited message (Go never called)
    else allowed
        A->>V: HTTPS POST /validate/email, client cert, X-API-Key raw, X-Forwarded-For
        V->>V: verify client cert vs reru-client-ca
        V->>G: proxy_pass (private network)
        G->>G: SHA256(header key) == stored hash?
        G->>G: own rate limit + Redis ban read, MX cache, probes
        G-->>V: JSON result
        V-->>A: JSON result
        A->>R: cache result by email hash (10 min), log check
        A-->>B: masked result (valid / bounce / disposable ...)
    end
```

Placeholders used below — replace with your real values once:

```bash
VM1_PUBLIC_IP=203.0.113.10        # example only
VM1_PRIVATE_IP=10.0.0.11          # example only
VM2_PRIVATE_IP=10.0.0.12          # example only
VALIDATOR_HOST=ap-hyderabad-1-validation.reru.io
ADMIN_IP=198.51.100.5             # your SSH source, example only
```

---

## 1. DNS prerequisites

| Record | Type | Value |
|---|---|---|
| `reru.io` | A | VM1 public IP |
| `www.reru.io` | A/CNAME | VM1 public IP |
| `ap-hyderabad-1-validation.reru.io` | A | VM1 public IP (Nginx mTLS endpoint; the wildcard cert covers it) |

TTL 300 while setting up. VM2 needs **no** public record.

## 2. Common setup — both VMs (Oracle Linux 8/9)

```bash
sudo dnf -y update
sudo dnf -y install git openssl firewalld policycoreutils-python-utils
sudo systemctl enable --now firewalld chronyd

# service users
sudo useradd --system --create-home --home-dir /opt/reru-frontend --shell /bin/bash reru-frontend   # VM1 only
sudo useradd --system --create-home --home-dir /opt/reru-backend  --shell /bin/bash reru-backend    # VM2 only
```

Lock SSH down to your admin IP (after confirming key login works):

```bash
sudo firewall-cmd --permanent --add-rich-rule="rule family=ipv4 source address=$ADMIN_IP port protocol=tcp port=22 accept"
sudo firewall-cmd --reload
```

SELinux stays enforcing. Binding Go to a nonstandard port and Nginx to
443 need no SELinux changes; only troubleshoot with
`sudo ausearch -m avc -ts recent` if a bind is denied — do not leave
SELinux permissive as a fix.

## 3. VM2 — backend (Go validator)

### 3.1 Install Go, build, test

```bash
ARCH=$(uname -m); case "$ARCH" in x86_64) GOARCH=amd64;; aarch64) GOARCH=arm64;; *) echo "unsupported: $ARCH"; exit 1;; esac
curl -LO "https://go.dev/dl/go1.22.12.linux-${GOARCH}.tar.gz"
# verify the SHA256 from https://go.dev/dl/ for that file, then:
sha256sum "go1.22.12.linux-${GOARCH}.tar.gz"
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf "go1.22.12.linux-${GOARCH}.tar.gz"
echo 'export PATH=/usr/local/go/bin:$PATH' | sudo tee /etc/profile.d/go.sh
export PATH=/usr/local/go/bin:$PATH

sudo -u reru-backend git clone <backend-repo-url> /opt/reru-backend/src
cd /opt/reru-backend/src
sudo -u reru-backend go test ./...
sudo -u reru-backend go build -o /opt/reru-backend/goapi-server .
```

### 3.2 Secrets (generate the API key pair once, on a trusted machine)

```bash
openssl rand -hex 32 > validator.key        # RAW key — goes ONLY to VM1 (frontend env)
chmod 600 validator.key
KEY_HASH=$(printf %s "$(cat validator.key)" | shasum -a 256 | cut -d' ' -f1)   # HASH — goes ONLY to VM2
echo "$KEY_HASH"
```

### 3.3 Backend env file + systemd

`/opt/reru-backend/.env` (mode `600`, owned by `reru-backend`).
Everything backend-side lives in this one file — SMTP host/port/user/
password/from/TLS name/timeout, DNS server, probe timeouts, bind
address, proxy trust, and the API-key **hash**. The Go binary loads
it at startup (working directory first, then next to the executable);
real environment variables, if ever set, take precedence over it:

```ini
# SMTP relay probe (leave SMTP_PASSWORD empty to disable the relay probe)
SMTP_HOST=87.232.72.4
SMTP_PORT=25
SMTP_USER=mail@mailserver-00095.com
SMTP_PASSWORD=<relay-password>
SMTP_FROM=mail@mailserver-00095.com
SMTP_TIMEOUT=6
# Speed / behaviour
MX_DNS_SERVER=1.1.1.1
MX_PROBE_TIMEOUT=4
HTTP_BIND_ADDR=<VM2_PRIVATE_IP>
TRUST_PROXY_HEADERS=true
# Auth: Go stores ONLY the hash; VM1 sends the raw key
VALIDATOR_API_KEY_HASH=<KEY_HASH from 3.2>
# JWE payload decryption: private key stays on this VM; public cert goes to VM1
VALIDATOR_ENCRYPTION_KEY_PATH=/opt/reru-backend/validator-encryption.key
# Optional shared ban list (read-only) + own rate limiting
UPSTASH_REDIS_REST_URL=<same Upstash URL as frontend>
UPSTASH_REDIS_REST_TOKEN=<same Upstash token as frontend>
RATE_LIMIT_MAX=20
RATE_LIMIT_WINDOW=24h
RATE_LIMIT_MAX_STRIKES=5
```

> **Clock synchronization (NTP) is required:** JWE payloads carry a `generationtime` that the validator requires to be within ±5 minutes (`jweFreshnessWindow`). Keep both VMs NTP-synchronized (`chronyd` is installed in §2 — verify with `chronyc tracking` / `timedatectl status`) or legitimate checks will fail as expired. Replay protection (unique `jti` per payload, recorded in Redis for the freshness window) also depends on the payload timestamp, so drift breaks both checks. The same applies locally when the frontend and validator run on different machines.

`/etc/systemd/system/reru-backend.service`:

```ini
[Unit]
Description=Reru Go email validator
After=network-online.target
Wants=network-online.target

[Service]
User=reru-backend
WorkingDirectory=/opt/reru-backend
ExecStart=/opt/reru-backend/goapi-server
Restart=on-failure
RestartSec=3
LimitNOFILE=32768
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

```bash
sudo install -m 600 -o reru-backend -g reru-backend backend.env.example /opt/reru-backend/.env   # your edited copy
sudo systemctl daemon-reload
sudo systemctl enable --now reru-backend
sudo journalctl -u reru-backend -n 20 --no-pager
# expect: MX resolver 1.1.1.1 · Direct MX probe enabled (timeout 4s) ·
#         API key auth enabled (SHA256 hash mode) · listening
```

> `TRUST_PROXY_HEADERS=true` is safe **only** because of the next
> step: the port accepts connections solely from VM1's private IP
> (firewall) and requests additionally need the API key. Never expose
> `:5834` beyond that source.

### 3.4 Firewall — backend accepts VM1 only

```bash
sudo firewall-cmd --permanent --add-rich-rule="rule family=ipv4 source address=$VM1_PRIVATE_IP port protocol=tcp port=5834 accept"
sudo firewall-cmd --reload
sudo firewall-cmd --list-all
```

### 3.5 Verify on VM2

```bash
curl -s http://$VM2_PRIVATE_IP:5834/health
# {"status":"ok","port":"5834"}
curl -s -X POST http://$VM2_PRIVATE_IP:5834/validate/email \
  -H 'Content-Type: application/json' -d '{"email":"user@mailinator.com"}'
# HTTP 401 — correct: no API key presented
# (retry with -H "X-API-Key: $(cat validator.key)" → 200, disposable=yes)
```

## 4. VM1 — frontend (Nginx + Next.js + AlphaSSL + mTLS endpoint)

### 4.1 Install Node 20 + Nginx, fetch the app

```bash
sudo dnf -y install nginx
curl -fsSL https://rpm.nodesource.com/setup_20.x | sudo bash -
sudo dnf -y install nodejs
node --version   # v20.x

sudo -u reru-frontend git clone <frontend-repo-url> /opt/reru-frontend/app
cd /opt/reru-frontend/app
sudo -u reru-frontend npm ci
```

### 4.2 AlphaSSL certificate for `reru.io` (GlobalSign)

The validator host is a subdomain covered by the same wildcard.

```bash
sudo mkdir -p /etc/pki/tls/private /etc/reru/mtls
cd /etc/pki/tls/private
sudo openssl req -newkey rsa:2048 -nodes \
  -keyout reru.io.key -out reru.io.csr \
  -subj "/C=IN/ST=Telangana/L=Hyderabad/O=Reru/OU=IT/CN=*.reru.io" \
  -addext "subjectAltName=DNS:reru.io,DNS:www.reru.io,DNS:ap-hyderabad-1-validation.reru.io"
sudo chmod 600 reru.io.key
```

1. In the AlphaSSL/GlobalSign portal (or via your reseller), submit
   `reru.io.csr`, complete domain-control validation (DNS or file),
   and download the issued **leaf certificate + intermediate chain**.
2. Assemble the fullchain (leaf first, then intermediate(s)) — serving
   a leaf-only chain is what previously caused
   `UNABLE_TO_VERIFY_LEAF_SIGNATURE` in Node:

```bash
sudo cat reru.io.crt intermediate.crt > /etc/pki/tls/certs/reru.io-fullchain.pem
sudo chmod 644 /etc/pki/tls/certs/reru.io-fullchain.pem
openssl x509 -in reru.io.crt -noout -subject -issuer -dates -ext subjectAltName
```

Renewal: replace both files before expiry and `sudo nginx -s reload`
(Next.js does not need a restart). Put a calendar reminder — commercial
CA certificates are not auto-renewed by certbot.

### 4.3 Internal CA + mTLS client certificate (Next → Nginx)

Create this CA on a trusted admin machine, keep its key offline:

```bash
openssl req -x509 -newkey rsa:4096 -nodes -days 825 \
  -keyout reru-client-ca.key -out reru-client-ca.crt \
  -subj "/CN=Reru Client CA"
chmod 600 reru-client-ca.key

openssl req -newkey rsa:2048 -nodes \
  -keyout reru-frontend.key -out reru-frontend.csr \
  -subj "/CN=reru-frontend"
openssl x509 -req -in reru-frontend.csr \
  -CA reru-client-ca.crt -CAkey reru-client-ca.key -CAcreateserial \
  -out reru-frontend.crt -days 365
```

Install: `reru-frontend.crt/.key` on VM1 at
`/etc/reru/mtls/` (key `600`, owned by `reru-frontend`);
`reru-client-ca.crt` on VM1 for Nginx `ssl_client_certificate`.

### 4.4 Frontend env + systemd

`/etc/reru/frontend.env` (mode `600`, root-owned, read via systemd):

```ini
POSTGRES_URI=postgres://...            # hosted Postgres, TLS (see note in §7)
UPSTASH_REDIS_REST_URL=https://...upstash.io
UPSTASH_REDIS_REST_TOKEN=...
VALIDATOR_API_URL=https://ap-hyderabad-1-validation.reru.io
VALIDATOR_API_KEY=<RAW key from 3.2 — never the hash>
MTLS_CLIENT_CERT_PATH=/etc/reru/mtls/reru-frontend.crt
MTLS_CLIENT_KEY_PATH=/etc/reru/mtls/reru-frontend.key
# MTLS_CA_PATH intentionally unset: the validator host cert is public
# AlphaSSL; lib/validator.ts bundles Node roots + the GlobalSign
# intermediate. Only set it if that host cert is ever private-CA issued.
```

`/etc/systemd/system/reru-frontend.service`:

```ini
[Unit]
Description=Reru Next.js frontend
After=network-online.target
Wants=network-online.target

[Service]
User=reru-frontend
WorkingDirectory=/opt/reru-frontend/app
EnvironmentFile=/etc/reru/frontend.env
ExecStart=/usr/bin/npm start -- --hostname 127.0.0.1 --port 3000
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

(`ProtectSystem=strict` note: if the app ever writes outside
`WorkingDirectory` at runtime, add a `ReadWritePaths=` line for that
path instead of removing the hardening.)

### 4.5 Nginx — public site + mTLS validator endpoint

`/etc/nginx/conf.d/reru.conf`:

```nginx
# Redirect HTTP → HTTPS
server {
    listen 80;
    server_name reru.io www.reru.io ap-hyderabad-1-validation.reru.io;
    return 301 https://$host$request_uri;
}

# Public site
server {
    listen 443 ssl;
    http2 on;
    server_name reru.io www.reru.io;

    ssl_certificate     /etc/pki/tls/certs/reru.io-fullchain.pem;
    ssl_certificate_key /etc/pki/tls/private/reru.io.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_session_cache   shared:SSL:10m;
    ssl_session_timeout 1d;

    client_max_body_size 1m;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 30s;
    }
}

# Validator endpoint — mTLS client cert required, proxies to VM2.
# Not linked from any page; only the Next.js server calls this host.
server {
    listen 443 ssl;
    http2 on;
    server_name ap-hyderabad-1-validation.reru.io;

    ssl_certificate     /etc/pki/tls/certs/reru.io-fullchain.pem;
    ssl_certificate_key /etc/pki/tls/private/reru.io.key;
    ssl_protocols       TLSv1.2 TLSv1.3;

    ssl_client_certificate /etc/reru/mtls/reru-client-ca.crt;
    ssl_verify_client      on;
    ssl_verify_depth       2;

    client_max_body_size 1m;

    location / {
        proxy_pass http://<VM2_PRIVATE_IP>:5834;
        proxy_http_version 1.1;
        proxy_set_header Host             $host;
        # Preserve the real client IP set by Next.js — do NOT append ours:
        proxy_set_header X-Forwarded-For  $http_x_forwarded_for;
        proxy_set_header X-Real-IP        $http_x_real_ip;
        proxy_set_header X-API-Key        $http_x_api_key;
        proxy_read_timeout 30s;
    }
}
```

```bash
sudo nginx -t && sudo systemctl enable --now nginx
sudo firewall-cmd --permanent --add-service=https
sudo firewall-cmd --permanent --add-service=http
sudo firewall-cmd --reload
```

Port 3000 is never opened in the firewall — Next binds localhost only.

Build & start the app (first time, and on every update — §6):

```bash
cd /opt/reru-frontend/app
sudo -u reru-frontend npm ci
sudo -u reru-frontend npm run build      # needs outbound internet for Google Fonts
sudo systemctl enable --now reru-frontend
sudo journalctl -u reru-frontend -f
```

## 5. Connection program (how the frontend talks to the backend)

Code path in the frontend repo:

- `app/actions/validate-email.ts` — `"use server"` action
  `validateEmailAction(email)`: issues/validates the `reru_session`
  cookie, derives the client IP from proxy headers, checks bans
  (Redis `ban:{ip}` → Postgres `banned_ips`), increments
  `checks:{ip}` **and** `checks:session:{id}` (24h rolling, limit 20;
  sessions only ever get 429, never a permanent ban), logs a
  UA-hash abuse record (90-day TTL, no email), serves repeats from a
  10-minute Redis result cache keyed by `sha256(email)`, then calls
  the validator.
- `lib/validator.ts` — `callValidator(email, ip)`: when
  `VALIDATOR_API_URL` is `https://` and both mTLS cert envs are set it
  uses `https.request` with a shared keep-alive agent presenting
  `reru-frontend.crt/.key` (`rejectUnauthorized: true`, 20s timeout);
  otherwise plain `fetch` (local dev only). Both paths send
  `Content-Type: application/json`, `X-Forwarded-For`/`X-Real-IP`
  (the real client IP), `X-API-Key`, body `{"email": "..."}`.

Env contract between the VMs:

| Value | VM1 frontend env | VM2 backend env |
|---|---|---|
| API key | **raw** key (`VALIDATOR_API_KEY`) | only its **SHA256 hash** (`VALIDATOR_API_KEY_HASH`) |
| Client IP | derived from Nginx headers | trusted (`TRUST_PROXY_HEADERS=true`, source-locked by firewall) |
| Validator address | `https://ap-hyderabad-1-validation.reru.io` | binds private IP only (`HTTP_BIND_ADDR`) |

## 6. End-to-end verification (working prototype checklist)

```bash
# 1) Cert chain + expiry presented by Nginx
echo | openssl s_client -connect reru.io:443 -servername reru.io -showcerts 2>/dev/null | grep -E "^ [0-9] s:|^   i:"
curl -sI https://reru.io | head -1

# 2) Validator endpoint requires a client certificate (expect TLS failure)
curl -sv https://ap-hyderabad-1-validation.reru.io/health 2>&1 | tail -3

# 3) With cert + raw API key (run on VM1; expect 200, disposable=yes, fast)
curl -s --cert /etc/reru/mtls/reru-frontend.crt --key /etc/reru/mtls/reru-frontend.key \
  https://ap-hyderabad-1-validation.reru.io/validate/email \
  -H 'Content-Type: application/json' -H "X-API-Key: $RAW_KEY" \
  -d '{"email":"user@mailinator.com"}'

# 4) With cert but NO API key (expect 401)
curl -s -o /dev/null -w '%{http_code}\n' --cert /etc/reru/mtls/reru-frontend.crt \
  --key /etc/reru/mtls/reru-frontend.key \
  https://ap-hyderabad-1-validation.reru.io/validate/email \
  -H 'Content-Type: application/json' -d '{"email":"user@mailinator.com"}'

# 5) Backend port is NOT reachable from the internet (expect timeout/refused)
nc -vz <VM2_PRIVATE_IP> 5834   # from an unrelated host: must fail
```

Then in a browser: open `https://reru.io`, run the trial with a known
bad address (e.g. a non-existent Gmail user → bounce) and a disposable
address, confirm results render; check
`journalctl -u reru-frontend` and `journalctl -u reru-backend` show
the call with no 401/502/handshake errors.

## 7. Directory structure

```
VM1 (frontend, public)
├── /etc/nginx/conf.d/reru.conf            # :443 site + :443 mTLS validator host
├── /etc/pki/tls/certs/reru.io-fullchain.pem
├── /etc/pki/tls/private/reru.io.key       # 600, root
├── /etc/reru/
│   ├── frontend.env                       # 600, root — secrets for Next.js
│   └── mtls/
│       ├── reru-client-ca.crt             # Nginx verifies clients against this
│       ├── reru-frontend.crt              # presented by Next.js
│       └── reru-frontend.key              # 600, reru-frontend
├── /opt/reru-frontend/app/                # Next.js repo (git clone)
│   ├── app/actions/validate-email.ts
│   ├── lib/validator.ts
│   └── .next/                             # build output (npm run build)
└── systemd: reru-frontend.service         # Next on 127.0.0.1:3000 only

VM2 (backend, private)
├── /opt/reru-backend/
│   ├── .env                               # 600, reru-backend — ALL backend config (SMTP host/auth, HASH-only API key)
│   ├── goapi-server                       # built binary (systemd ExecStart)
│   └── src/                               # Go repo (git clone, for rebuilds)
│       ├── main.go  main_test.go  go.mod
│       ├── dist/                          # standalone copy of the sources
│       └── DEPLOYMENT.md                  # this file
└── systemd: reru-backend.service          # binds <VM2_PRIVATE_IP>:5834 only
```

External services used by VM1: Upstash Redis (HTTPS REST) and hosted
Postgres (`POSTGRES_URI`; the frontend enables TLS for non-local URIs
— if your provider offers a root CA, prefer verifying it instead of
the current `rejectUnauthorized: false`).

## 8. Operations

**Update backend:** build new binary beside the old one, test, swap:

```bash
cd /opt/reru-backend/src && git pull
sudo -u reru-backend go test ./... && sudo -u reru-backend go build -o /opt/reru-backend/goapi-server.next .
sudo cp -a /opt/reru-backend/goapi-server /opt/reru-backend/goapi-server.prev
sudo mv /opt/reru-backend/goapi-server.next /opt/reru-backend/goapi-server
sudo systemctl restart reru-backend && sudo journalctl -u reru-backend -n 5 --no-pager
# rollback: sudo cp -a goapi-server.prev goapi-server && sudo systemctl restart reru-backend
```

**Update frontend:** `git pull && npm ci && npm run build && sudo systemctl restart reru-frontend`.

**Rotate the API key:** generate a new raw key → put its hash in VM2
`/opt/reru-backend/.env`, raw value in VM1 `frontend.env` → restart both
services. Old key stops working immediately.

**AlphaSSL renewal:** download new leaf+intermediate, rebuild
fullchain, replace files, `sudo nginx -t && sudo nginx -s reload`;
verify with the `openssl s_client` check in §6.

**Logs:** `journalctl -u reru-backend -f`,
`journalctl -u reru-frontend -f`, Nginx at
`/var/log/nginx/{access,error}.log`.

**Back up:** VM2 `/opt/reru-backend/.env` and VM1
`/etc/reru/frontend.env`, AlphaSSL key, mTLS CA key
(store the CA key offline — losing it means issuing a new CA and
redeploying client certs), and the two git repos.

## 9. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| Frontend log `Validator rejected the API key (401)` | Next env has the hash instead of the raw key, or frontend/backend values differ — they must be raw↔hash of the **same** secret (§3.2, §5) |
| `UNABLE_TO_VERIFY_LEAF_SIGNATURE` in Next | Nginx serving leaf-only chain; install §4.2 fullchain (the hardcoded intermediate in `lib/validator.ts` is only a fallback) |
| TLS handshake failure to validator host | Client cert not issued by `reru-client-ca`, expired, or clock skew; check Nginx error log `SSL client verify` |
| `ECONNREFUSED …:5834` in Next | Backend down/wrong bind IP — `journalctl -u reru-backend`; `HTTP_BIND_ADDR` must be an IP actually on VM2 |
| `502` from validator host | VM2 firewall source rule missing/wrong VM1 private IP (`firewall-cmd --list-all` on VM2) |
| Browser trial works but slow on some domains | Public DNS/probe behaviour, not the connection: check Go response `mx_check` detail; tune `MX_PROBE_TIMEOUT` (§3.3) |
| `401` from curl test in §6 step 3 | `$RAW_KEY` not exported in that shell, or header quoting lost the value |

**Alternative (not used above):** Go can terminate mTLS itself
(`TLS_CERT_PATH`/`TLS_KEY_PATH`/`MTLS_CA_PATH`/
`MTLS_ALLOWED_CLIENTS` on VM2, `MTLS_CA_PATH` pointing at the private
CA on VM1) and Nginx's validator server block can be dropped. The
Nginx-terminated design above is what the current frontend code is
built and tested against, so prefer it unless you have a reason to
change both sides together.

### Update: JWE payload encryption, frontend mTLS removed, Turnstile

The frontend no longer uses mTLS (previous section) — it fetches this API over
plain HTTPS (Node fetch) with the API key header. The Nginx block above must
therefore not require a client certificate for the validator host:

    ssl_verify_client off;   # or: ssl_verify_client optional;

otherwise Next.js requests are rejected with 400. `MTLS_CA_PATH` /
`MTLS_ALLOWED_CLIENTS` on Go remain supported but unused in this setup.

Email payload encryption (Adyen-style hybrid JWE) is now supported:

- On VM2 (private key, `chmod 600`, never leaves this VM):

      openssl req -x509 -newkey rsa:2048 -keyout validator-encryption.key \
        -out validator-encryption.crt -days 3650 -nodes \
        -subj "/CN=reru-validator-encryption"

      # in /opt/reru-backend/.env:
      VALIDATOR_ENCRYPTION_KEY_PATH=/opt/reru-backend/validator-encryption.key

- On VM1: copy only `validator-encryption.crt` and set
  `VALIDATOR_ENCRYPTION_CERT_PATH=<path to crt>` in the frontend env. The Next
  action then sends `{"email":"<jwe>"}` instead of the plaintext email.
- Go detects a 5-segment compact JWE, unwraps the RSA-OAEP-256 content key,
  decrypts `{"email","generationtime"}` and requires generationtime within
  5 minutes (tampered/expired tokens → 400). If the env var is unset on Go,
  plaintext emails are accepted (dev mode unchanged).
- Interop verified with the frontend `jose` implementation (encrypt in Node,
  decrypt in Go, fresh/stale/plaintext cases).

Also on the frontend (VM1 env): `NEXT_PUBLIC_TURNSTILE_SITE_KEY` +
`TURNSTILE_SECRET_KEY` (Cloudflare Turnstile, invisible widget, verified
server-side before rate-limit counters; blank secret skips verification).
The frontend must hold the **raw** `VALIDATOR_API_KEY` — if only
`VALIDATOR_API_KEY_HASH` is set there, its hash fallback sends the hash itself
and Go (hash mode) answers 401. The SHA-keyed frontend result cache was
removed: repeat checks re-probe the validator and still count against the
20/24h limits.

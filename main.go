package main

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

const port = "5834"

func main() {
	smtpSettings = loadSMTPConfig()
	if smtpSettings.Enabled {
		log.Printf("SMTP handshake check enabled: %s:%s (user=%s, from=%s)",
			smtpSettings.Host, smtpSettings.Port, smtpSettings.User, smtpSettings.From)
	} else {
		log.Printf("SMTP handshake check disabled (set SMTP_PASSWORD env var to enable)")
	}

	switch strings.ToLower(strings.TrimSpace(os.Getenv("MX_PROBE"))) {
	case "off", "false", "0", "no":
		mxProbeEnabled = false
	}
	mxProbeTimeout = loadMXProbeTimeout()
	if mxProbeEnabled {
		log.Printf("Direct MX probe enabled (timeout %s; MX_PROBE_TIMEOUT=<seconds> to change, MX_PROBE=off to disable)", mxProbeTimeout)
	} else {
		log.Printf("Direct MX probe disabled (MX_PROBE=off)")
	}

	if dnsServer := strings.TrimSpace(os.Getenv("MX_DNS_SERVER")); dnsServer != "" {
		defaultMXResolver = customDNSResolver(dnsServer)
		log.Printf("MX resolver: using custom DNS server %s", dnsServer)
	}

	tlsConfig, err := loadTLSConfig()
	if err != nil {
		log.Fatalf("mTLS configuration error: %v", err)
	}
	allowedClients := parseAllowedClients(os.Getenv("MTLS_ALLOWED_CLIENTS"))
	if tlsConfig != nil && len(allowedClients) > 0 {
		log.Printf("mTLS client allowlist: %s", strings.Join(sortedKeys(allowedClients), ", "))
	}

	limiter := loadRateLimiter()
	if limiter.enabled() {
		log.Printf("Rate limiting enabled: %d checks per %s per IP (permanent ban after >%d blocked attempts)",
			limiter.maxRequests, limiter.window, limiter.maxStrikes)
	} else {
		log.Printf("Rate limiting disabled (RATE_LIMIT_MAX=0)")
	}

	sharedBanChecker = newRedisBanCheckerFromEnv()
	if sharedBanChecker != nil {
		log.Printf("Shared Redis ban check enabled (ban:{ip} via Upstash REST)")
	}

	trustProxyHeaders = envBoolTrue("TRUST_PROXY_HEADERS") || tlsConfig != nil
	if trustProxyHeaders {
		log.Printf("Proxy headers trusted: X-Forwarded-For/X-Real-IP identify clients for rate limiting")
	} else {
		log.Printf("Proxy headers NOT trusted: client identity is the TCP peer (set TRUST_PROXY_HEADERS=true only when the frontend is the sole caller, e.g. localhost dev)")
	}

	if h := strings.TrimSpace(os.Getenv("VALIDATOR_API_KEY_HASH")); h != "" {
		if raw, err := hex.DecodeString(h); err != nil || len(raw) != sha256.Size {
			log.Fatalf("VALIDATOR_API_KEY_HASH must be 64 hex characters (SHA256 of the API key)")
		}
		validatorAPIKey = "sha256:" + strings.ToLower(h)
		log.Printf("API key auth enabled (SHA256 hash mode: callers send X-API-Key, only its hash is stored here)")
	} else if v := strings.TrimSpace(os.Getenv("VALIDATOR_API_KEY")); v != "" {
		validatorAPIKey = v
		log.Printf("API key auth enabled (callers must send X-API-Key)")
	}

	if encKey, err := loadValidatorEncryptionKey(); err != nil {
		log.Fatalf("validator encryption key: %v", err)
	} else if encKey != nil {
		validatorEncryptionKey = encKey
		log.Printf("JWE email decryption enabled (RSA-OAEP-256/A256GCM, VALIDATOR_ENCRYPTION_KEY_PATH)")
	}

	if envBoolTrue("PROBE_ALLOW_PRIVATE_HOSTS") {
		allowPrivateProbeHosts = true
		log.Printf("warning: PROBE_ALLOW_PRIVATE_HOSTS=true — direct MX probes may dial non-public IPs (development/testing only)")
	}

	corsAllowedOrigins, corsOriginsConfigured = parseCORSOrigins()
	if corsOriginsConfigured {
		log.Printf("CORS allowlist: %s", strings.Join(corsAllowedOrigins, ", "))
	}

	bindAddr := strings.TrimSpace(os.Getenv("HTTP_BIND_ADDR"))
	if bindAddr != "" {
		log.Printf("Binding to %s:%s (HTTP_BIND_ADDR)", bindAddr, port)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/validate/email", validateEmailHandler)
	mux.HandleFunc("/health", healthHandler)
	mux.HandleFunc("/", rootHandler)

	handler := http.Handler(mux)
	handler = withRateLimit(handler, limiter)
	handler = withRedisBanCheck(handler)
	if tlsConfig != nil {
		handler = withClientCertAuth(handler, allowedClients)
	}
	handler = withAPIKeyAuth(handler, validatorAPIKey)

	srv := &http.Server{
		Addr:      bindAddr + ":" + port,
		Handler:   withSecurityHeaders(withCORS(handler)),
		TLSConfig: tlsConfig,

		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      35 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	shutdownCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	go func() {
		<-shutdownCtx.Done()
		sc, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sc)
	}()

	scheme := "http"
	if tlsConfig != nil {
		scheme = "https"
	} else if limiter.enabled() {
		log.Printf("warning: serving plain HTTP - proxy headers are only honoured with TRUST_PROXY_HEADERS=true or mTLS; enable mTLS (TLS_CERT_PATH/TLS_KEY_PATH/MTLS_CA_PATH) before exposing this server")
	}
	log.Printf("email validation API listening on %s://localhost:%s", scheme, port)
	log.Printf("POST %s://localhost:%s/validate/email  {\"email\": \"...\"}", scheme, port)
	var serveErr error
	if tlsConfig != nil {
		serveErr = srv.ListenAndServeTLS("", "")
	} else {
		serveErr = srv.ListenAndServe()
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		log.Fatal(serveErr)
	}
	log.Printf("server shut down")
}

type mxRecord struct {
	Preference uint16 `json:"preference"`
	Host       string `json:"host"`
}

type smtpCheckResult struct {
	Status string `json:"status"`
	Code   int    `json:"code,omitempty"`
	Detail string `json:"detail,omitempty"`
}

var skippedSMTPCheck = smtpCheckResult{Status: "skipped"}

type mxCheckResult struct {
	Status string `json:"status"`
	Code   int    `json:"code,omitempty"`
	Host   string `json:"host,omitempty"`
	Detail string `json:"detail,omitempty"`
}

var skippedMXCheck = mxCheckResult{Status: "skipped"}

type validateResponse struct {
	Email      string          `json:"email"`
	Valid      bool            `json:"valid"`
	Bounce     string          `json:"bounce"`
	Disposable string          `json:"disposable"`
	MXRecords  []mxRecord      `json:"mx_records"`
	MXCheck    mxCheckResult   `json:"mx_check"`
	SMTPCheck  smtpCheckResult `json:"smtp_check"`
	Error      string          `json:"error,omitempty"`
}

func errorResponse(msg string) validateResponse {
	return validateResponse{
		Valid:      false,
		Bounce:     "yes",
		Disposable: "no",
		MXRecords:  []mxRecord{},
		MXCheck:    skippedMXCheck,
		SMTPCheck:  skippedSMTPCheck,
		Error:      msg,
	}
}

func validateEmailHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, errorResponse("method not allowed, use POST"))
		return
	}

	if r.Body == nil {
		r.Body = http.NoBody
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	email, present, err := extractEmail(r)
	if err != nil {
		if strings.Contains(err.Error(), "request body too large") {
			writeJSON(w, http.StatusRequestEntityTooLarge, errorResponse("request body too large (max 1 MiB)"))
			return
		}
		writeJSON(w, http.StatusBadRequest, errorResponse(err.Error()))
		return
	}
	if !present {
		writeJSON(w, http.StatusBadRequest, errorResponse(`missing "email" value in request body`))
		return
	}

	if isJWECompact(email) {
		plain, jti, derr := decryptEmailPayloadWithJTI(email)
		if derr != nil {
			writeJSON(w, http.StatusBadRequest, errorResponse(derr.Error()))
			return
		}
		if jti != "" {
			replayed, rerr := recordJWEJTI(r.Context(), jti)
			if rerr != nil {
				log.Printf("JWE replay check failed (allowing): %v", rerr)
			} else if replayed {
				writeJSON(w, http.StatusBadRequest, errorResponse("encrypted email payload replay detected"))
				return
			}
		}
		email = plain
	}

	email = strings.TrimSpace(email)

	formatValid := isValidEmail(email)
	resp := validateResponse{
		Email:      email,
		Valid:      formatValid,
		Bounce:     "yes",
		Disposable: "no",
		MXRecords:  []mxRecord{},
		MXCheck:    skippedMXCheck,
		SMTPCheck:  skippedSMTPCheck,
	}

	if formatValid {

		var nullMX bool
		mailHost := ""
		if domain, ok := emailDomain(email); ok {
			hctx, hcancel := context.WithTimeout(r.Context(), 3*time.Second)
			hostCh := make(chan bool, 1)
			lf := lookupHostFunc
			go func() {
				ips, err := lf(hctx, domain)
				hostCh <- err == nil && len(ips) > 0
			}()
			ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			full := lookupMXRecordsFull(ctx, domain)
			cancel()
			resp.MXRecords = full.records
			nullMX = full.nullMX
			received := false
			switch {
			case len(full.records) > 0:
				mailHost = full.records[0].Host
			case !nullMX:
				if <-hostCh {
					mailHost = domain
				}
				received = true
			}
			hcancel()
			if !received {
				<-hostCh
			}
		}
		mxPassed := mailHost != "" && !nullMX

		if mxPassed && isDisposableEmail(email) {
			resp.Disposable = "yes"
		}

		switch {
		case !mxPassed:
			detail := "domain has no MX records and does not resolve"
			if nullMX {
				detail = "domain publishes a null MX record (accepts no mail)"
			}
			resp.MXCheck = mxCheckResult{Status: "skipped", Detail: detail}
			resp.SMTPCheck = smtpCheckResult{Status: "skipped", Detail: "no valid MX record — SMTP check skipped"}
		case resp.Disposable == "yes":
			resp.MXCheck = mxCheckResult{Status: "skipped", Detail: "disposable domain — SMTP check skipped"}
			resp.SMTPCheck = smtpCheckResult{Status: "skipped", Detail: "disposable domain — SMTP check skipped"}
		case !tryAcquireSMTPStage():

			resp.MXCheck = mxCheckResult{Status: "skipped", Detail: "validator busy — SMTP checks skipped"}
			resp.SMTPCheck = smtpCheckResult{Status: "skipped", Detail: "validator busy — SMTP checks skipped"}
		case !mxProbeEnabled:
			resp.MXCheck = mxCheckResult{Status: "skipped", Detail: "disabled via MX_PROBE=off"}
			resp.SMTPCheck = smtpHandshakeCheck(r.Context(), smtpSettings, email)
			releaseSMTPStage()
		default:

			relayTimeout := smtpSettings.Timeout
			if relayTimeout <= 0 {
				relayTimeout = 6 * time.Second
			}
			relayCtx, cancelRelay := context.WithTimeout(r.Context(), relayTimeout)
			defer cancelRelay()
			directCh := make(chan mxCheckResult, 1)
			go func() {
				directCh <- directProbeFunc(r.Context(), mailHost, "25", email, directProbeFrom(), mxProbeTimeout)
			}()
			launchRelay := func() chan smtpCheckResult {
				ch := make(chan smtpCheckResult, 1)
				go func() { ch <- smtpHandshakeCheck(relayCtx, smtpSettings, email) }()
				return ch
			}
			conclusive := func(s string) bool { return s == "accepted" || s == "rejected" }
			headStart := time.NewTimer(2 * time.Second)
			select {
			case resp.MXCheck = <-directCh:
				headStart.Stop()
				if conclusive(resp.MXCheck.Status) {
					resp.SMTPCheck = smtpCheckResult{Status: "skipped", Detail: "direct MX probe conclusive — relay check skipped"}
				} else {
					resp.SMTPCheck = <-launchRelay()
				}
			case <-headStart.C:
				relayCh := launchRelay()
				resp.MXCheck = <-directCh
				if conclusive(resp.MXCheck.Status) {
					select {
					case resp.SMTPCheck = <-relayCh:
					case <-time.After(200 * time.Millisecond):
						cancelRelay()
						resp.SMTPCheck = smtpCheckResult{Status: "skipped", Detail: "direct MX probe conclusive — relay check skipped"}
					}
				} else {
					resp.SMTPCheck = <-relayCh
				}
			}
			releaseSMTPStage()
		}

		if isBounce(true, nullMX, mailHost, resp.MXCheck, resp.SMTPCheck) {
			resp.Valid = false
			resp.Bounce = "yes"
		} else {
			resp.Valid = true
			resp.Bounce = "no"
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
		"port":   port,
	})
}

func rootHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		writeJSON(w, http.StatusNotFound, errorResponse("not found"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"service": "email validation API",
		"usage":   fmt.Sprintf("POST http://localhost:%s/validate/email with JSON {\"email\": \"user@example.com\"}", port),
	})
}

func extractEmail(r *http.Request) (email string, present bool, err error) {
	ctype := strings.ToLower(r.Header.Get("Content-Type"))

	switch {
	case strings.Contains(ctype, "application/x-www-form-urlencoded"):
		if perr := r.ParseForm(); perr != nil {
			return "", false, fmt.Errorf("invalid form body: %v", perr)
		}
		vals, ok := r.PostForm["email"]
		if !ok {
			return "", false, nil
		}
		if len(vals) > 0 {
			email = vals[0]
		}
		return email, true, nil

	case strings.Contains(ctype, "multipart/form-data"):
		if perr := r.ParseMultipartForm(1 << 20); perr != nil {
			return "", false, fmt.Errorf("invalid form body: %v", perr)
		}
		vals, ok := r.PostForm["email"]
		if !ok {
			return "", false, nil
		}
		if len(vals) > 0 {
			email = vals[0]
		}
		return email, true, nil

	default:

		var req struct {
			Email *string `json:"email"`
		}

		dec := json.NewDecoder(r.Body)
		if derr := dec.Decode(&req); derr != nil {
			return "", false, fmt.Errorf("invalid JSON body, expected {\"email\": \"...\"}: %v", derr)
		}
		var extra any
		if derr := dec.Decode(&extra); derr != io.EOF {
			return "", false, fmt.Errorf("invalid JSON body: trailing data after JSON value")
		}
		if req.Email == nil {

			if q := r.URL.Query().Get("email"); r.URL.Query().Has("email") {
				return q, true, nil
			}
			return "", false, nil
		}
		return *req.Email, true, nil
	}
}

func isValidEmail(email string) bool {
	if email == "" || len(email) > 254 {
		return false
	}
	if strings.ContainsAny(email, " \t\r\n") {
		return false
	}

	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email {
		return false
	}

	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 {
		return false
	}
	local, domain := email[:at], email[at+1:]

	if len(local) > 64 {
		return false
	}
	if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return false
	}

	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !isValidDomainLabel(label) {
			return false
		}
	}

	tld := labels[len(labels)-1]
	if strings.HasPrefix(strings.ToLower(tld), "xn--") {
		return len(tld) > 4
	}
	if len(tld) < 2 {
		return false
	}
	for _, ch := range tld {
		if !unicode.IsLetter(ch) {
			return false
		}
	}
	return true
}

func isValidDomainLabel(label string) bool {
	if label == "" || len(label) > 63 {
		return false
	}
	if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
		return false
	}
	for _, ch := range label {
		if ch == '-' || unicode.IsLetter(ch) || unicode.IsDigit(ch) {
			continue
		}
		return false
	}
	return true
}

func emailDomain(email string) (string, bool) {
	at := strings.LastIndex(email, "@")
	if at < 0 || at == len(email)-1 {
		return "", false
	}
	return strings.TrimSuffix(email[at+1:], "."), true
}

var disposableDomains = map[string]bool{
	"10minutemail.com":       true,
	"10minutemail.net":       true,
	"20minutemail.com":       true,
	"1secmail.com":           true,
	"1secmail.net":           true,
	"1secmail.org":           true,
	"binkmail.com":           true,
	"burnermail.io":          true,
	"discard.email":          true,
	"dismail.de":             true,
	"disposable.email":       true,
	"dispostable.com":        true,
	"emailondeck.com":        true,
	"fakeinbox.com":          true,
	"fakemailgenerator.com":  true,
	"getairmail.com":         true,
	"getnada.com":            true,
	"getnada.net":            true,
	"grr.la":                 true,
	"guerrillamail.biz":      true,
	"guerrillamail.com":      true,
	"guerrillamail.de":       true,
	"guerrillamail.info":     true,
	"guerrillamail.net":      true,
	"guerrillamail.org":      true,
	"guerrillamailblock.com": true,
	"harakirimail.com":       true,
	"inboxkitten.com":        true,
	"inboxes.com":            true,
	"jetable.org":            true,
	"maildrop.cc":            true,
	"mailforspam.com":        true,
	"mailin8r.com":           true,
	"mailinator.com":         true,
	"mailmoat.com":           true,
	"mailnesia.com":          true,
	"mailtrap.io":            true,
	"meltmail.com":           true,
	"mintemail.com":          true,
	"mohmal.com":             true,
	"mytemp.email":           true,
	"nobugmail.com":          true,
	"sharklasers.com":        true,
	"sneakemail.com":         true,
	"spamgourmet.com":        true,
	"spamhereplease.com":     true,
	"temp-mail.io":           true,
	"temp-mail.org":          true,
	"tempail.com":            true,
	"tempinbox.com":          true,
	"throwam.com":            true,
	"throwaway.email":        true,
	"tmpmail.org":            true,
	"trashmail.com":          true,
	"trashmail.de":           true,
	"trashmail.net":          true,
	"wegwerfemail.com":       true,
	"wegwerfemail.de":        true,
	"wegwerfemail.net":       true,
	"yopmail.com":            true,
	"yopmail.fr":             true,
	"yopmail.io":             true,
	"yopmail.net":            true,
	"yopmail.org":            true,
}

func isDisposableEmail(email string) bool {
	domain, ok := emailDomain(email)
	if !ok {
		return false
	}
	domain = strings.ToLower(domain)
	labels := strings.Split(domain, ".")
	for i := range labels {
		if disposableDomains[strings.Join(labels[i:], ".")] {
			return true
		}
	}
	return false
}

type mxResolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
}

var defaultMXResolver mxResolver = net.DefaultResolver

type mxLookupResult struct {
	records []mxRecord
	nullMX  bool
}

func lookupMXRecords(ctx context.Context, domain string) []mxRecord {
	return lookupMXRecordsFull(ctx, domain).records
}

const (
	mxCacheMaxEntries  = 4096
	mxCachePositiveTTL = 5 * time.Minute
	mxCacheNegativeTTL = 60 * time.Second
	mxCacheNullMXTTL   = 5 * time.Minute
)

type mxCacheEntry struct {
	result  mxLookupResult
	expires time.Time
}

var mxCache = struct {
	sync.Mutex
	entries map[string]mxCacheEntry
}{entries: make(map[string]mxCacheEntry)}

func resetMXCache() {
	mxCache.Lock()
	mxCache.entries = make(map[string]mxCacheEntry)
	mxCache.Unlock()
}

func cloneMXRecords(in []mxRecord) []mxRecord {
	out := make([]mxRecord, len(in))
	copy(out, in)
	return out
}

func mxCacheGet(domain string) (mxLookupResult, bool) {
	mxCache.Lock()
	defer mxCache.Unlock()
	e, ok := mxCache.entries[domain]
	if !ok {
		return mxLookupResult{}, false
	}
	if !time.Now().Before(e.expires) {
		delete(mxCache.entries, domain)
		return mxLookupResult{}, false
	}
	return mxLookupResult{records: cloneMXRecords(e.result.records), nullMX: e.result.nullMX}, true
}

func mxCachePut(domain string, res mxLookupResult) {
	ttl := mxCacheNegativeTTL
	switch {
	case len(res.records) > 0:
		ttl = mxCachePositiveTTL
	case res.nullMX:
		ttl = mxCacheNullMXTTL
	}
	mxCache.Lock()
	defer mxCache.Unlock()
	if len(mxCache.entries) >= mxCacheMaxEntries {

		mxCache.entries = make(map[string]mxCacheEntry)
	}
	mxCache.entries[domain] = mxCacheEntry{
		result:  mxLookupResult{records: cloneMXRecords(res.records), nullMX: res.nullMX},
		expires: time.Now().Add(ttl),
	}
}

func lookupMXRecordsFull(ctx context.Context, domain string) mxLookupResult {
	key := strings.ToLower(domain)
	if cached, ok := mxCacheGet(key); ok {
		return cached
	}
	records, err := defaultMXResolver.LookupMX(ctx, domain)
	if err != nil || len(records) == 0 {
		res := mxLookupResult{records: []mxRecord{}}
		mxCachePut(key, res)
		return res
	}
	out := make([]mxRecord, 0, len(records))
	res := mxLookupResult{}
	for _, r := range records {
		host := strings.TrimSuffix(r.Host, ".")
		if host == "" {

			res.nullMX = true
			continue
		}
		out = append(out, mxRecord{
			Preference: r.Pref,
			Host:       host,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Preference < out[j].Preference
	})
	res.records = out
	mxCachePut(key, res)
	return res
}

func customDNSResolver(server string) *net.Resolver {
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, server)
		},
	}
}

var mxProbeEnabled = true

var mxProbeTimeout = 4 * time.Second

func loadMXProbeTimeout() time.Duration {
	if v := strings.TrimSpace(os.Getenv("MX_PROBE_TIMEOUT")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return 4 * time.Second
}

var directProbeFunc = probeMXHost

type hostResolveCacheEntry struct {
	ok      bool
	expires time.Time
}

var hostResolveCache = struct {
	sync.Mutex
	entries map[string]hostResolveCacheEntry
}{entries: make(map[string]hostResolveCacheEntry)}

func resetHostResolveCache() {
	hostResolveCache.Lock()
	hostResolveCache.entries = make(map[string]hostResolveCacheEntry)
	hostResolveCache.Unlock()
}

var lookupHostFunc = func(ctx context.Context, name string) ([]string, error) {
	key := strings.ToLower(name)
	hostResolveCache.Lock()
	if e, hit := hostResolveCache.entries[key]; hit {
		if time.Now().Before(e.expires) {
			hostResolveCache.Unlock()
			if e.ok {
				return []string{name}, nil
			}
			return nil, errors.New("host does not resolve (cached)")
		}
		delete(hostResolveCache.entries, key)
	}
	hostResolveCache.Unlock()
	var ips []string
	var err error
	if r, ok := defaultMXResolver.(interface {
		LookupHost(context.Context, string) ([]string, error)
	}); ok {
		ips, err = r.LookupHost(ctx, name)
	} else {
		ips, err = net.DefaultResolver.LookupHost(ctx, name)
	}
	ttl := 60 * time.Second
	resolved := err == nil && len(ips) > 0
	if resolved {
		ttl = 5 * time.Minute
	}
	hostResolveCache.Lock()
	if len(hostResolveCache.entries) >= mxCacheMaxEntries {
		hostResolveCache.entries = make(map[string]hostResolveCacheEntry)
	}
	hostResolveCache.entries[key] = hostResolveCacheEntry{ok: resolved, expires: time.Now().Add(ttl)}
	hostResolveCache.Unlock()
	return ips, err
}

const maxConcurrentSMTPChecks = 32

var smtpStageSem = make(chan struct{}, maxConcurrentSMTPChecks)

func tryAcquireSMTPStage() bool {
	select {
	case smtpStageSem <- struct{}{}:
		return true
	default:
		return false
	}
}

func releaseSMTPStage() {
	select {
	case <-smtpStageSem:
	default:
	}
}

func directProbeFrom() string {
	if smtpSettings.From != "" {
		return smtpSettings.From
	}
	return "probe@localhost"
}

func isBounce(formatValid, nullMX bool, mailHost string, mx mxCheckResult, smtp smtpCheckResult) bool {
	if !formatValid || nullMX || mailHost == "" {
		return true
	}
	if mx.Status == "rejected" {
		return true
	}
	if mx.Status != "accepted" && smtp.Status == "rejected" {
		return true
	}
	return false
}

const maxProbeDialTimeout = 3 * time.Second

var errNonPublicProbeHost = errors.New("mail host resolves only to non-public addresses")

var allowPrivateProbeHosts bool

var probeLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func isPublicIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func probeDialAddrs(ctx context.Context, host, port string) ([]string, error) {
	ips, err := probeLookupIP(ctx, host)
	if err != nil {
		return nil, err
	}
	var v4, other []net.IP
	for _, ip := range ips {
		if allowPrivateProbeHosts || isPublicIP(ip) {
			if ip.To4() != nil {
				v4 = append(v4, ip)
			} else {
				other = append(other, ip)
			}
		}
	}
	usable := append(v4, other...)
	if len(usable) == 0 {
		return nil, errNonPublicProbeHost
	}
	if len(usable) > 3 {
		usable = usable[:3]
	}
	out := make([]string, 0, len(usable))
	for _, ip := range usable {
		out = append(out, net.JoinHostPort(ip.String(), port))
	}
	return out, nil
}

var netPeerRe = regexp.MustCompile(`\b(dial|read|write) tcp \S+->(\S+):`)

func sanitizeNetError(s string) string {
	return netPeerRe.ReplaceAllString(s, "$1 tcp $2:")
}

func probeMXHost(ctx context.Context, host, port, target, from string, timeout time.Duration) mxCheckResult {
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	deadline := time.Now().Add(timeout)
	fail := func(stage string, code int, lines []string, err error) mxCheckResult {
		detail := stage + ": "
		if err != nil {
			detail += sanitizeNetError(err.Error())
		} else {
			detail += fmt.Sprintf("%d %s", code, strings.TrimSpace(lastSMTPLine(lines)))
		}
		return mxCheckResult{Status: "error", Code: code, Host: host, Detail: detail}
	}

	if strings.ContainsAny(target, "\r\n") || strings.ContainsAny(from, "\r\n") {
		return mxCheckResult{Status: "error", Host: host, Detail: "invalid address (control characters)"}
	}

	dialTimeout := timeout
	if dialTimeout > maxProbeDialTimeout {
		dialTimeout = maxProbeDialTimeout
	}
	dialAddrs, rerr := probeDialAddrs(ctx, host, port)
	if errors.Is(rerr, errNonPublicProbeHost) {
		return mxCheckResult{Status: "skipped", Host: host,
			Detail: "mail host resolves only to non-public addresses — direct probe skipped"}
	}
	if rerr != nil {
		return fail("connect", 0, nil, rerr)
	}
	dialer := net.Dialer{Timeout: dialTimeout}
	var conn net.Conn
	var err error
	for _, addr := range dialAddrs {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
		if err == nil {
			break
		}
	}
	if err != nil {
		return fail("connect", 0, nil, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return fail("connect", 0, nil, err)
	}

	stopWatcher := make(chan struct{})
	defer close(stopWatcher)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stopWatcher:
		}
	}()

	var rw io.ReadWriter = conn
	reader := bufio.NewReader(rw)

	ehloName := "probe.local"
	if at := strings.LastIndex(from, "@"); at >= 0 && at < len(from)-1 {
		if d := strings.TrimSpace(from[at+1:]); strings.Contains(d, ".") && !strings.ContainsAny(d, " \t<>[]") {
			ehloName = d
		}
	}

	greeted := false
	defer func() {
		if greeted {
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = io.WriteString(rw, "QUIT\r\n")
		}
	}()

	doCmd := func(line string) (int, []string, error) {
		if _, err := io.WriteString(rw, line+"\r\n"); err != nil {
			return 0, nil, err
		}
		return readSMTPReply(reader)
	}
	ehlo := func() (map[string]string, int, []string, error) {
		code, lines, err := doCmd("EHLO " + ehloName)
		if err != nil {
			return nil, code, lines, err
		}
		if code >= 500 {
			code, lines, err = doCmd("HELO " + ehloName)
			return map[string]string{}, code, lines, err
		}
		return parseSMTPextensions(lines), code, lines, nil
	}

	code, lines, err := readSMTPReply(reader)
	if err != nil {
		return fail("greeting", code, lines, err)
	}
	if code != 220 {
		return fail("greeting", code, lines, nil)
	}
	greeted = true

	extensions, code, lines, err := ehlo()
	if err != nil {
		return fail("ehlo", code, lines, err)
	}
	if code != 250 {
		return fail("ehlo", code, lines, nil)
	}

	code, lines, err = doCmd("MAIL FROM:<" + from + ">")
	if err == nil && code == 530 {
		if _, ok := extensions["STARTTLS"]; ok {

			if c2, l2, e2 := doCmd("STARTTLS"); e2 != nil || c2 != 220 {
				if e2 != nil {
					return fail("starttls", c2, l2, e2)
				}
				return fail("starttls", c2, l2, nil)
			}
			tlsConn, terr := startTLSConn(ctx, conn, host, deadline)
			if terr != nil {
				return fail("starttls", 0, nil, terr)
			}
			rw = tlsConn
			reader = bufio.NewReader(rw)
			extensions, code, lines, err = ehlo()
			if err == nil && code == 250 {
				code, lines, err = doCmd("MAIL FROM:<" + from + ">")
			}
		}
	}
	if err != nil {
		return fail("mail_from", code, lines, err)
	}
	if code != 250 {
		return fail("mail_from", code, lines, nil)
	}

	code, lines, err = doCmd("RCPT TO:<" + target + ">")
	if err != nil {
		return fail("rcpt_to", code, lines, err)
	}
	if code == 250 || code == 251 {
		return mxCheckResult{Status: "accepted", Code: code, Host: host}
	}
	return mxCheckResult{Status: "rejected", Code: code, Host: host,
		Detail: fmt.Sprintf("rcpt_to: %d %s", code, strings.TrimSpace(lastSMTPLine(lines)))}
}

func startTLSConn(ctx context.Context, conn net.Conn, serverName string, deadline time.Time) (*tls.Conn, error) {
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	_ = tlsConn.SetDeadline(deadline)
	return tlsConn, nil
}

type smtpConfig struct {
	Enabled       bool
	Host          string
	Port          string
	User          string
	Password      string
	From          string
	TLSServerName string
	Timeout       time.Duration
}

var smtpSettings smtpConfig

func loadSMTPConfig() smtpConfig {
	loadDotEnv()
	host := envOr("SMTP_HOST", "87.232.72.4")
	user := envOr("SMTP_USER", "mail@mailserver-00095.com")
	password := os.Getenv("SMTP_PASSWORD")
	tlsName := strings.TrimSpace(os.Getenv("SMTP_TLS_SERVER_NAME"))
	if tlsName == "" {
		tlsName = defaultTLSServerName(host)
	}
	return smtpConfig{
		Enabled:       password != "",
		Host:          host,
		Port:          envOr("SMTP_PORT", "25"),
		User:          user,
		Password:      password,
		From:          envOr("SMTP_FROM", user),
		TLSServerName: tlsName,
		Timeout:       smtpTimeout(),
	}
}

func smtpTimeout() time.Duration {
	if v := strings.TrimSpace(os.Getenv("SMTP_TIMEOUT")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return 6 * time.Second
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envBoolTrue(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func loadDotEnv() {
	candidates := []string{".env"}
	if exe, err := os.Executable(); err == nil {
		if p := filepath.Join(filepath.Dir(exe), ".env"); p != ".env" {
			candidates = append(candidates, p)
		}
	}
	for _, path := range candidates {
		parseDotEnvFile(path)
	}
}

func parseDotEnvFile(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			if unquoted, err := strconv.Unquote(value); err == nil {
				value = unquoted
			} else {
				value = value[1 : len(value)-1]
			}
		} else if len(value) >= 2 && value[0] == '\'' && value[len(value)-1] == '\'' {
			value = value[1 : len(value)-1]
		}
		if _, present := os.LookupEnv(key); !present {
			_ = os.Setenv(key, value)
		}
	}
}

func defaultTLSServerName(host string) string {
	if net.ParseIP(host) != nil {
		if host == "87.232.72.4" {
			return "web.cloudonfire.com"
		}
		return host
	}
	return host
}

func smtpHandshakeCheck(ctx context.Context, cfg smtpConfig, target string) smtpCheckResult {
	if !cfg.Enabled {
		return skippedSMTPCheck
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	deadline := time.Now().Add(timeout)

	fail := func(stage string, code int, lines []string, err error) smtpCheckResult {
		detail := stage + ": "
		if err != nil {
			detail += sanitizeNetError(err.Error())
		} else {
			detail += fmt.Sprintf("%d %s", code, strings.TrimSpace(lastSMTPLine(lines)))
		}
		return smtpCheckResult{Status: "error", Code: code, Detail: detail}
	}

	if strings.ContainsAny(target, "\r\n") || strings.ContainsAny(cfg.From, "\r\n") {
		return smtpCheckResult{Status: "error", Detail: "invalid address (control characters)"}
	}

	dialTimeout := timeout
	if dialTimeout > maxProbeDialTimeout {
		dialTimeout = maxProbeDialTimeout
	}
	dialer := net.Dialer{Timeout: dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(cfg.Host, cfg.Port))
	if err != nil {
		return fail("connect", 0, nil, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return fail("connect", 0, nil, err)
	}

	stopWatcher := make(chan struct{})
	defer close(stopWatcher)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stopWatcher:
		}
	}()

	var rw io.ReadWriter = conn
	reader := bufio.NewReader(rw)
	doCmd := func(line string) (int, []string, error) {
		if _, err := io.WriteString(rw, line+"\r\n"); err != nil {
			return 0, nil, err
		}
		return readSMTPReply(reader)
	}
	ehlo := func() (map[string]string, int, []string, error) {
		code, lines, err := doCmd("EHLO localhost")
		if err != nil {
			return nil, code, lines, err
		}
		if code >= 500 {
			code, lines, err = doCmd("HELO localhost")
			return map[string]string{}, code, lines, err
		}
		return parseSMTPextensions(lines), code, lines, nil
	}

	code, lines, err := readSMTPReply(reader)
	if err != nil {
		return fail("greeting", code, lines, err)
	}
	if code != 220 {
		return fail("greeting", code, lines, nil)
	}

	extensions, code, lines, err := ehlo()
	if err != nil {
		return fail("ehlo", code, lines, err)
	}
	if code != 250 {
		return fail("ehlo", code, lines, nil)
	}

	if _, ok := extensions["STARTTLS"]; ok {
		code, lines, err = doCmd("STARTTLS")
		if err != nil {
			return fail("starttls", code, lines, err)
		}
		if code != 220 {
			return fail("starttls", code, lines, nil)
		}
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: cfg.TLSServerName,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return fail("starttls", 0, nil, err)
		}
		_ = tlsConn.SetDeadline(deadline)
		rw = tlsConn
		reader = bufio.NewReader(rw)
		extensions, code, lines, err = ehlo()
		if err != nil {
			return fail("ehlo", code, lines, err)
		}
		if code != 250 {
			return fail("ehlo", code, lines, nil)
		}
	}

	if cfg.User != "" {
		mechs := strings.Fields(strings.ToUpper(extensions["AUTH"]))
		_, isTLS := rw.(*tls.Conn)
		ip := net.ParseIP(cfg.Host)
		loopback := cfg.Host == "localhost" || (ip != nil && ip.IsLoopback())
		plainOK := isTLS || loopback
		switch {
		case containsString(mechs, "PLAIN"):
			if !plainOK {
				return smtpCheckResult{Status: "error", Detail: "auth: refusing to send credentials over plaintext (server offers no STARTTLS)"}
			}
			token := base64.StdEncoding.EncodeToString([]byte("\x00" + cfg.User + "\x00" + cfg.Password))
			code, lines, err = doCmd("AUTH PLAIN " + token)
			if err != nil {
				return fail("auth", code, lines, err)
			}
			if code != 235 {
				return fail("auth", code, lines, nil)
			}
		case containsString(mechs, "LOGIN"):
			if !plainOK {
				return smtpCheckResult{Status: "error", Detail: "auth: refusing to send credentials over plaintext (server offers no STARTTLS)"}
			}
			code, lines, err = doCmd("AUTH LOGIN")
			if err != nil {
				return fail("auth", code, lines, err)
			}
			if code != 334 {
				return fail("auth", code, lines, nil)
			}
			code, lines, err = doCmd(base64.StdEncoding.EncodeToString([]byte(cfg.User)))
			if err != nil {
				return fail("auth", code, lines, err)
			}
			if code != 334 {
				return fail("auth", code, lines, nil)
			}
			code, lines, err = doCmd(base64.StdEncoding.EncodeToString([]byte(cfg.Password)))
			if err != nil {
				return fail("auth", code, lines, err)
			}
			if code != 235 {
				return fail("auth", code, lines, nil)
			}
		default:
			return smtpCheckResult{Status: "error", Detail: "auth: server does not advertise AUTH PLAIN or AUTH LOGIN"}
		}
	}

	from := cfg.From
	if from == "" {
		from = cfg.User
	}
	code, lines, err = doCmd("MAIL FROM:<" + from + ">")
	if err != nil {
		return fail("mail_from", code, lines, err)
	}
	if code != 250 {
		return fail("mail_from", code, lines, nil)
	}

	code, lines, err = doCmd("RCPT TO:<" + target + ">")
	if err != nil {
		return fail("rcpt_to", code, lines, err)
	}
	result := smtpCheckResult{Status: "rejected", Code: code,
		Detail: fmt.Sprintf("rcpt_to: %d %s", code, strings.TrimSpace(lastSMTPLine(lines)))}
	if code == 250 || code == 251 {
		result = smtpCheckResult{Status: "accepted", Code: code}
	}

	_, _, _ = doCmd("QUIT")
	return result
}

func readSMTPReply(r *bufio.Reader) (int, []string, error) {
	var lines []string
	for {
		raw, err := readSMTPLine(r)
		line := strings.TrimRight(raw, "\r\n")
		if len(line) >= 3 {
			if code, cerr := strconv.Atoi(line[:3]); cerr == nil {
				lines = append(lines, line)
				if len(line) == 3 || line[3] == ' ' {
					return code, lines, nil
				}
				if line[3] == '-' {
					continue
				}
			}
		}
		if err != nil {
			return 0, lines, err
		}
		return 0, lines, fmt.Errorf("malformed SMTP reply %q", line)
	}
}

func readSMTPLine(r *bufio.Reader) (string, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > 0 {
			if len(buf)+len(frag) > 8192 {
				return "", errors.New("SMTP reply line too long")
			}
			buf = append(buf, frag...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return string(buf), err
	}
}

func parseSMTPextensions(lines []string) map[string]string {
	ext := make(map[string]string)
	if len(lines) < 2 {
		return ext
	}
	for _, line := range lines[1:] {
		if len(line) <= 4 {
			continue
		}
		fields := strings.Fields(line[4:])
		if len(fields) == 0 {
			continue
		}
		ext[strings.ToUpper(fields[0])] = strings.Join(fields[1:], " ")
	}
	return ext
}

func lastSMTPLine(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return lines[len(lines)-1]
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func loadTLSConfig() (*tls.Config, error) {
	certPath := strings.TrimSpace(os.Getenv("TLS_CERT_PATH"))
	keyPath := strings.TrimSpace(os.Getenv("TLS_KEY_PATH"))
	if certPath == "" && keyPath == "" {
		return nil, nil
	}
	if certPath == "" || keyPath == "" {
		return nil, fmt.Errorf("TLS_CERT_PATH and TLS_KEY_PATH must both be set")
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load server key pair: %w", err)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS12,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	if caPath := strings.TrimSpace(os.Getenv("MTLS_CA_PATH")); caPath != "" {
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read MTLS_CA_PATH: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("no certificates found in MTLS_CA_PATH %s", caPath)
		}
		cfg.ClientCAs = pool
	} else {
		log.Printf("warning: MTLS_CA_PATH not set; client certificates must chain to a system-trusted CA (set MTLS_CA_PATH to your private CA)")
	}
	return cfg, nil
}

func parseAllowedClients(v string) map[string]bool {
	out := make(map[string]bool)
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out[p] = true
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func clientCertAllowed(cert *x509.Certificate, allowed map[string]bool) bool {
	if cert == nil {
		return false
	}
	if allowed[cert.Subject.CommonName] {
		return true
	}
	for _, name := range cert.DNSNames {
		if allowed[name] {
			return true
		}
	}
	for _, email := range cert.EmailAddresses {
		if allowed[email] {
			return true
		}
	}
	for _, uri := range cert.URIs {
		if uri != nil && allowed[uri.String()] {
			return true
		}
	}
	return false
}

func withClientCertAuth(next http.Handler, allowed map[string]bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			writeJSON(w, http.StatusForbidden, errorResponse("client certificate required"))
			return
		}
		cert := r.TLS.PeerCertificates[0]
		if len(allowed) > 0 && !clientCertAllowed(cert, allowed) {
			log.Printf("mTLS: rejecting client certificate CN=%q (not in MTLS_ALLOWED_CLIENTS)", cert.Subject.CommonName)
			writeJSON(w, http.StatusForbidden, errorResponse("client certificate not authorized"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

type redisBanChecker struct {
	baseURL string
	token   string
	client  *http.Client

	mu    sync.Mutex
	cache map[string]redisBanCacheEntry
}

type redisBanCacheEntry struct {
	banned  bool
	expires time.Time
}

var sharedBanChecker *redisBanChecker

func newRedisBanCheckerFromEnv() *redisBanChecker {
	baseURL := strings.TrimSpace(os.Getenv("UPSTASH_REDIS_REST_URL"))
	token := strings.TrimSpace(os.Getenv("UPSTASH_REDIS_REST_TOKEN"))
	if baseURL == "" || token == "" {
		return nil
	}

	if u, err := url.Parse(baseURL); err == nil && u.Scheme == "http" {
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":

		default:
			log.Printf("warning: UPSTASH_REDIS_REST_URL uses http:// for a non-loopback host; shared Redis ban check disabled (set https://...)")
			return nil
		}
	}
	return &redisBanChecker{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		client:  &http.Client{Timeout: 3 * time.Second},
		cache:   make(map[string]redisBanCacheEntry),
	}
}

func (c *redisBanChecker) cacheGet(ip string) (bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.cache[ip]
	if !ok {
		return false, false
	}
	if !time.Now().Before(e.expires) {
		delete(c.cache, ip)
		return false, false
	}
	return e.banned, true
}

func (c *redisBanChecker) cachePut(ip string, banned bool) {
	ttl := 5 * time.Second
	if banned {
		ttl = 60 * time.Second
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		c.cache = make(map[string]redisBanCacheEntry)
	}
	if len(c.cache) >= 4096 {
		c.cache = make(map[string]redisBanCacheEntry)
	}
	c.cache[ip] = redisBanCacheEntry{banned: banned, expires: time.Now().Add(ttl)}
}

func (c *redisBanChecker) isBanned(ctx context.Context, ip string) (bool, error) {
	if banned, ok := c.cacheGet(ip); ok {
		return banned, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.baseURL+"/get/"+url.PathEscape("ban:"+ip), nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return false, fmt.Errorf("upstash status %s: %s", resp.Status, msg)
	}
	var out struct {
		Result *string `json:"result"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return false, err
	}
	banned := out.Result != nil
	c.cachePut(ip, banned)
	return banned, nil
}

func withRedisBanCheck(next http.Handler) http.Handler {
	if sharedBanChecker == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/validate/email" || r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		ip := clientIP(r)
		banned, err := sharedBanChecker.isBanned(r.Context(), ip)
		if err != nil {
			log.Printf("shared Redis ban check failed for %s (failing open): %v", ip, err)
		} else if banned {
			writeJSON(w, http.StatusForbidden, errorResponse(banMessage(ip)))
			return
		}
		next.ServeHTTP(w, r)
	})
}

type rateLimiter struct {
	mu           sync.Mutex
	maxRequests  int
	window       time.Duration
	maxStrikes   int
	strikeWindow time.Duration
	entries      map[string]*rateEntry
	now          func() time.Time
}

type rateEntry struct {
	count             int
	windowStart       time.Time
	strikes           int
	strikeWindowStart time.Time
	banned            bool
}

type rateDecision struct {
	allowed    bool
	banned     bool
	retryAfter time.Duration
	resetAt    time.Time
}

func newRateLimiter(maxRequests int, window time.Duration, maxStrikes int) *rateLimiter {
	if window <= 0 {
		window = 24 * time.Hour
	}
	return &rateLimiter{
		maxRequests:  maxRequests,
		window:       window,
		maxStrikes:   maxStrikes,
		strikeWindow: window,
		entries:      make(map[string]*rateEntry),
		now:          time.Now,
	}
}

func loadRateLimiter() *rateLimiter {
	maxRequests := 20
	if v := strings.TrimSpace(os.Getenv("RATE_LIMIT_MAX")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			maxRequests = n
		} else {
			log.Printf("warning: invalid RATE_LIMIT_MAX=%q, using 20", v)
		}
	}
	window := 24 * time.Hour
	if v := strings.TrimSpace(os.Getenv("RATE_LIMIT_WINDOW")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			window = d
		} else {
			log.Printf("warning: invalid RATE_LIMIT_WINDOW=%q, using 24h", v)
		}
	}
	maxStrikes := 5
	if v := strings.TrimSpace(os.Getenv("RATE_LIMIT_MAX_STRIKES")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			maxStrikes = n
		} else {
			log.Printf("warning: invalid RATE_LIMIT_MAX_STRIKES=%q, using 5", v)
		}
	}
	return newRateLimiter(maxRequests, window, maxStrikes)
}

func (l *rateLimiter) enabled() bool {
	return l != nil && l.maxRequests > 0
}

func (l *rateLimiter) check(ip string) rateDecision {
	if !l.enabled() {
		return rateDecision{allowed: true}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.entries) > 10000 {
		l.pruneLocked(now)
	}
	e := l.entries[ip]
	if e == nil {
		e = &rateEntry{windowStart: now, strikeWindowStart: now}
		l.entries[ip] = e
	}
	if e.banned {
		return rateDecision{banned: true}
	}
	if !now.Before(e.windowStart.Add(l.window)) {
		e.count = 0
		e.windowStart = now
	}
	if e.count < l.maxRequests {
		e.count++
		return rateDecision{allowed: true}
	}

	if !now.Before(e.strikeWindowStart.Add(l.strikeWindow)) {
		e.strikes = 0
		e.strikeWindowStart = now
	}
	e.strikes++
	if e.strikes > l.maxStrikes {
		e.banned = true
		return rateDecision{banned: true}
	}
	retry := e.windowStart.Add(l.window).Sub(now)
	if retry < time.Second {
		retry = time.Second
	}
	return rateDecision{retryAfter: retry, resetAt: e.windowStart.Add(l.window)}
}

func (l *rateLimiter) pruneLocked(now time.Time) {
	for ip, e := range l.entries {
		if !e.banned &&
			!now.Before(e.windowStart.Add(l.window)) &&
			!now.Before(e.strikeWindowStart.Add(l.strikeWindow)) {
			delete(l.entries, ip)
		}
	}
}

var trustProxyHeaders bool

func clientIP(r *http.Request) string {
	if trustProxyHeaders {
		if v := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); v != "" {
			for _, part := range strings.Split(v, ",") {
				p := strings.TrimSpace(part)
				if p != "" && !strings.EqualFold(p, "unknown") {
					if _, err := netip.ParseAddr(p); err == nil {
						return p
					}
				}
			}
		}
		if v := strings.TrimSpace(r.Header.Get("X-Real-IP")); v != "" {
			if _, err := netip.ParseAddr(v); err == nil {
				return v
			}
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func banMessage(ip string) string {
	return fmt.Sprintf("Your IP address (%s) has been permanently blocked after repeated rate-limit violations. Contact info@reru.io with your IP address (%s) to remove restrictions.", ip, ip)
}

func rateLimitMessage(ip string, lim *rateLimiter, d rateDecision) string {
	secs := int((d.retryAfter + time.Second - 1) / time.Second)
	return fmt.Sprintf("Rate limit exceeded for IP address (%s): maximum %d checks per %s. Your window resets at %s. Retry after %d seconds.",
		ip, lim.maxRequests, lim.window.String(), d.resetAt.Format(time.RFC3339), secs)
}

func withRateLimit(next http.Handler, lim *rateLimiter) http.Handler {
	if !lim.enabled() {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/validate/email" || r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		ip := clientIP(r)
		decision := lim.check(ip)
		if decision.banned {
			writeJSON(w, http.StatusForbidden, errorResponse(banMessage(ip)))
			return
		}
		if !decision.allowed {
			secs := int((decision.retryAfter + time.Second - 1) / time.Second)
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			writeJSON(w, http.StatusTooManyRequests, errorResponse(rateLimitMessage(ip, lim, decision)))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

var validatorAPIKey string

var validatorEncryptionKey *rsa.PrivateKey

func loadValidatorEncryptionKey() (*rsa.PrivateKey, error) {
	path := strings.TrimSpace(os.Getenv("VALIDATOR_ENCRYPTION_KEY_PATH"))
	if path == "" {
		return nil, nil
	}
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if parsed, perr := x509.ParsePKCS8PrivateKey(block.Bytes); perr == nil {
		key, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("private key is not RSA")
		}
		return key, nil
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

func isJWECompact(s string) bool {
	if strings.Contains(s, "@") {
		return false
	}
	parts := strings.Split(s, ".")
	if len(parts) != 5 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
	}
	return true
}

const jweFreshnessWindow = 5 * time.Minute

func decryptEmailPayloadWithJTI(token string) (string, string, error) {
	if validatorEncryptionKey == nil {
		return "", "", errors.New("encrypted email payload received but decryption is not configured")
	}
	invalid := errors.New("invalid encrypted email payload")
	parts := strings.Split(token, ".")
	if len(parts) != 5 {
		return "", "", invalid
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", "", invalid
	}
	var header struct {
		Alg string `json:"alg"`
		Enc string `json:"enc"`
	}
	if json.Unmarshal(headerBytes, &header) != nil || header.Alg != "RSA-OAEP-256" || header.Enc != "A256GCM" {
		return "", "", invalid
	}
	encKey, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", invalid
	}
	iv, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", "", invalid
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return "", "", invalid
	}
	tag, err := base64.RawURLEncoding.DecodeString(parts[4])
	if err != nil {
		return "", "", invalid
	}
	cek, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, validatorEncryptionKey, encKey, nil)
	if err != nil {
		return "", "", invalid
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return "", "", invalid
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", invalid
	}
	plain, err := gcm.Open(nil, iv, append(ciphertext, tag...), []byte(parts[0]))
	if err != nil {
		return "", "", invalid
	}
	var payload struct {
		Email          string `json:"email"`
		GenerationTime string `json:"generationtime"`
		JTI            string `json:"jti"`
	}
	if json.Unmarshal(plain, &payload) != nil || payload.Email == "" {
		return "", "", invalid
	}
	if len(payload.JTI) > 128 {
		return "", "", invalid
	}
	genTime, err := time.Parse(time.RFC3339Nano, payload.GenerationTime)
	if err != nil {
		return "", "", invalid
	}
	age := time.Since(genTime)
	if age > jweFreshnessWindow || age < -jweFreshnessWindow {
		return "", "", errors.New("encrypted email payload expired")
	}
	return payload.Email, payload.JTI, nil
}

func decryptEmailPayload(token string) (string, error) {
	email, _, err := decryptEmailPayloadWithJTI(token)
	return email, err
}

// recordJWEJTI atomically records a JWE token id in the shared Redis
// (SET NX EX freshness window + 60s cushion). Reports true when the id
// was already recorded (replay within the freshness window). Fail-open:
// when Redis is not configured nothing is recorded and no replay is reported.
func recordJWEJTI(ctx context.Context, jti string) (bool, error) {
	if sharedBanChecker == nil {
		return false, nil
	}
	ttl := int(jweFreshnessWindow.Seconds()) + 60
	body, err := json.Marshal([][]string{{"SET", "jwe:jti:" + jti, "1", "NX", "EX", strconv.Itoa(ttl)}})
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sharedBanChecker.baseURL+"/pipeline", strings.NewReader(string(body)))
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+sharedBanChecker.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := sharedBanChecker.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return false, fmt.Errorf("redis pipeline status %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var out []struct {
		Result *string `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return false, err
	}
	if len(out) == 0 {
		return false, fmt.Errorf("redis pipeline empty response")
	}
	return out[0].Result == nil, nil
}

func withAPIKeyAuth(next http.Handler, key string) http.Handler {
	if key == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			got := r.Header.Get("X-API-Key")
			ok := subtle.ConstantTimeCompare([]byte(got), []byte(key)) == 1
			if strings.HasPrefix(key, "sha256:") {
				want, err := hex.DecodeString(strings.TrimPrefix(key, "sha256:"))
				sum := sha256.Sum256([]byte(got))
				ok = err == nil && len(want) == sha256.Size && subtle.ConstantTimeCompare(sum[:], want) == 1
			}
			if !ok {
				writeJSON(w, http.StatusUnauthorized, errorResponse("unauthorized: missing or invalid API key"))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

var (
	corsAllowedOrigins    []string
	corsOriginsConfigured bool
)

func parseCORSOrigins() ([]string, bool) {
	v, present := os.LookupEnv("CORS_ALLOWED_ORIGINS")
	if !present {
		return nil, false
	}
	var out []string
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out, true
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if corsOriginsConfigured {
			origin := r.Header.Get("Origin")
			for _, allowed := range corsAllowedOrigins {
				if origin == allowed {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Add("Vary", "Origin")
					break
				}
			}
		} else {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-API-Key")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

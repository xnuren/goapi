package main

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeMXResolver struct {
	records []*net.MX
	err     error
}

func (f fakeMXResolver) LookupMX(_ context.Context, _ string) ([]*net.MX, error) {
	return f.records, f.err
}

type countingMXResolver struct {
	mu      sync.Mutex
	calls   int
	records []*net.MX
}

func (c *countingMXResolver) LookupMX(_ context.Context, _ string) ([]*net.MX, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	return c.records, nil
}

func (c *countingMXResolver) callCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func stubMXResolver(t *testing.T, r mxResolver) {
	t.Helper()
	orig := defaultMXResolver
	defaultMXResolver = r
	resetMXCache()
	resetHostResolveCache()
	t.Cleanup(func() { defaultMXResolver = orig; resetMXCache(); resetHostResolveCache() })
}

func enableTrustProxyHeaders(t *testing.T) {
	t.Helper()
	orig := trustProxyHeaders
	trustProxyHeaders = true
	t.Cleanup(func() { trustProxyHeaders = orig })
}

func stubDirectProbe(t *testing.T, res mxCheckResult) {
	t.Helper()
	orig := directProbeFunc
	directProbeFunc = func(context.Context, string, string, string, string, time.Duration) mxCheckResult {
		return res
	}
	t.Cleanup(func() { directProbeFunc = orig })
}

func stubLookupHost(t *testing.T, ips []string, err error) {
	t.Helper()
	orig := lookupHostFunc
	lookupHostFunc = func(context.Context, string) ([]string, error) { return ips, err }
	t.Cleanup(func() { lookupHostFunc = orig })
}

func TestIsValidEmail(t *testing.T) {
	valid := []string{
		"user@example.com",
		"first.last@sub.domain.co.uk",
		"user+tag@example.com",
		"user_name@example-domain.com",
		"u@x.io",
		"USER@EXAMPLE.COM",
	}
	for _, e := range valid {
		if !isValidEmail(e) {
			t.Errorf("expected valid: %q", e)
		}
	}

	invalid := []string{
		"",
		"plainaddress",
		"@example.com",
		"user@",
		"user@example",
		"user@example.c",
		"user@example.123",
		"user@.example.com",
		"user@example.com.",
		"user..name@example.com",
		".user@example.com",
		"user.@example.com",
		"user name@example.com",
		"user@exam ple.com",
		"Bob <bob@example.com>",
		"user@-example.com",
		"user@example-.com",
		"user@@example.com",
		strings.Repeat("a", 65) + "@example.com",
	}
	for _, e := range invalid {
		if isValidEmail(e) {
			t.Errorf("expected invalid: %q", e)
		}
	}
}

func TestIsDisposableEmail(t *testing.T) {
	disposable := []string{
		"user@mailinator.com",
		"USER@Mailinator.COM",
		"user@sub.mailinator.com",
		"user@guerrillamail.com",
		"user@temp-mail.org",
		"user@yopmail.com",
		"user@throwaway.email",
	}
	for _, e := range disposable {
		if !isDisposableEmail(e) {
			t.Errorf("expected disposable: %q", e)
		}
	}

	notDisposable := []string{
		"user@example.com",
		"user@gmail.com",
		"user@notmailinator.com",
		"user@mailinator.com.evil.com",
		"plainaddress",
		"user@",
		"",
	}
	for _, e := range notDisposable {
		if isDisposableEmail(e) {
			t.Errorf("expected not disposable: %q", e)
		}
	}
}

func TestLookupMXRecords(t *testing.T) {

	stubMXResolver(t, fakeMXResolver{records: []*net.MX{
		{Host: "mx2.example.com.", Pref: 20},
		{Host: "mx1.example.com.", Pref: 10},
	}})

	got := lookupMXRecords(context.Background(), "example.com")
	want := []mxRecord{
		{Preference: 10, Host: "mx1.example.com"},
		{Preference: 20, Host: "mx2.example.com"},
	}
	if len(got) != len(want) {
		t.Fatalf("lookupMXRecords = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("record %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestLookupMXRecordsError(t *testing.T) {
	stubMXResolver(t, fakeMXResolver{err: errors.New("no such host")})

	got := lookupMXRecords(context.Background(), "nope.invalid")
	if got == nil {
		t.Fatal("expected non-nil empty slice (so JSON renders [] not null)")
	}
	if len(got) != 0 {
		t.Errorf("expected no records on error, got %v", got)
	}
}

func TestLookupMXRecordsNullMX(t *testing.T) {

	stubMXResolver(t, fakeMXResolver{records: []*net.MX{
		{Host: ".", Pref: 0},
	}})

	got := lookupMXRecords(context.Background(), "example.com")
	if got == nil || len(got) != 0 {
		t.Errorf("null MX: got %v, want empty non-nil slice", got)
	}
}

func TestValidateEmailHandler(t *testing.T) {

	stubMXResolver(t, fakeMXResolver{records: []*net.MX{{Host: "mx1.example.com.", Pref: 10}}})
	stubDirectProbe(t, mxCheckResult{Status: "accepted", Code: 250, Host: "mx1.example.com"})
	stubLookupHost(t, nil, errors.New("no such host"))

	tests := []struct {
		name           string
		method         string
		body           string
		ctype          string
		wantStatus     int
		wantValid      bool
		wantDisposable string
		wantBounce     string
	}{
		{"valid json", "POST", `{"email":"user@example.com"}`, "application/json", 200, true, "no", "no"},
		{"invalid json email", "POST", `{"email":"nope"}`, "application/json", 200, false, "no", "yes"},
		{"empty email value", "POST", `{"email":""}`, "application/json", 200, false, "no", "yes"},
		{"missing email field", "POST", `{}`, "application/json", 400, false, "no", "yes"},
		{"malformed json", "POST", `{`, "application/json", 400, false, "no", "yes"},
		{"form encoded", "POST", "email=user@example.com", "application/x-www-form-urlencoded", 200, true, "no", "no"},
		{"wrong method", "GET", "", "", 405, false, "no", "yes"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "/validate/email", strings.NewReader(tc.body))
			if tc.ctype != "" {
				req.Header.Set("Content-Type", tc.ctype)
			}
			rec := httptest.NewRecorder()

			validateEmailHandler(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body: %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			var resp validateResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("response is not JSON: %v (body: %s)", err, rec.Body.String())
			}
			if resp.Valid != tc.wantValid {
				t.Errorf("valid = %v, want %v (body: %s)", resp.Valid, tc.wantValid, rec.Body.String())
			}
			if resp.Disposable != tc.wantDisposable {
				t.Errorf("disposable = %q, want %q (body: %s)", resp.Disposable, tc.wantDisposable, rec.Body.String())
			}
			if resp.Bounce != tc.wantBounce {
				t.Errorf("bounce = %q, want %q (body: %s)", resp.Bounce, tc.wantBounce, rec.Body.String())
			}
			if resp.MXRecords == nil {
				t.Errorf("mx_records is null in JSON, want [] (body: %s)", rec.Body.String())
			}
		})
	}
}

func TestValidateEmailHandlerDisposableAndMX(t *testing.T) {
	stubMXResolver(t, fakeMXResolver{records: []*net.MX{
		{Host: "mx1.example.com.", Pref: 10},
		{Host: "mx2.example.com.", Pref: 20},
	}})
	stubDirectProbe(t, mxCheckResult{Status: "accepted", Code: 250, Host: "mx1.example.com"})

	post := func(body string) validateResponse {
		t.Helper()
		req := httptest.NewRequest("POST", "/validate/email", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		validateEmailHandler(rec, req)
		if rec.Code != 200 {
			t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
		}
		var resp validateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("response is not JSON: %v (body: %s)", err, rec.Body.String())
		}
		return resp
	}

	resp := post(`{"email":"user@mailinator.com"}`)
	if !resp.Valid {
		t.Errorf("mailinator email: valid = false, want true")
	}
	if resp.Disposable != "yes" {
		t.Errorf("mailinator email: disposable = %q, want \"yes\"", resp.Disposable)
	}
	if len(resp.MXRecords) != 2 || resp.MXRecords[0].Host != "mx1.example.com" || resp.MXRecords[0].Preference != 10 {
		t.Errorf("mailinator email: mx_records = %+v, want mx1.example.com pref 10 first", resp.MXRecords)
	}

	resp = post(`{"email":"user@example.com"}`)
	if resp.Disposable != "no" {
		t.Errorf("example.com email: disposable = %q, want \"no\"", resp.Disposable)
	}
	if len(resp.MXRecords) != 2 {
		t.Errorf("example.com email: mx_records = %+v, want 2 records", resp.MXRecords)
	}

	resp = post(`{"email":"not-an-email"}`)
	if resp.Valid || resp.Disposable != "no" || resp.Bounce != "yes" || len(resp.MXRecords) != 0 {
		t.Errorf("invalid email: got %+v, want valid=false bounce=yes disposable=no mx_records=[]", resp)
	}
}

type fakeSMTPServer struct {
	addr     string
	rcptCode int
	done     chan struct{}

	mu       sync.Mutex
	commands []string
}

func startFakeSMTPServer(t *testing.T, rcptCode int) *fakeSMTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &fakeSMTPServer{addr: ln.Addr().String(), rcptCode: rcptCode, done: make(chan struct{})}
	go func() {
		defer close(srv.done)
		defer ln.Close()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		_, _ = io.WriteString(conn, "220 fake.local ready\r\n")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			srv.mu.Lock()
			srv.commands = append(srv.commands, line)
			srv.mu.Unlock()
			switch {
			case strings.HasPrefix(line, "EHLO"), strings.HasPrefix(line, "HELO"):
				_, _ = io.WriteString(conn, "250-fake.local greets you\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n")
			case strings.HasPrefix(line, "AUTH PLAIN"):
				_, _ = io.WriteString(conn, "235 Authentication succeeded\r\n")
			case strings.HasPrefix(line, "MAIL FROM"):
				_, _ = io.WriteString(conn, "250 OK\r\n")
			case strings.HasPrefix(line, "RCPT TO"):
				_, _ = fmt.Fprintf(conn, "%d recipient result\r\n", srv.rcptCode)
			case strings.HasPrefix(line, "QUIT"):
				_, _ = io.WriteString(conn, "221 Bye\r\n")
				return
			default:
				_, _ = io.WriteString(conn, "502 not implemented\r\n")
			}
		}
	}()
	return srv
}

func (s *fakeSMTPServer) wait(t *testing.T) {
	t.Helper()
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		t.Fatal("fake SMTP server did not finish (client never QUIT/closed?)")
	}
}

func (s *fakeSMTPServer) joinedCommands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

func fakeSMTPConfig(t *testing.T, srv *fakeSMTPServer) smtpConfig {
	t.Helper()
	host, port, err := net.SplitHostPort(srv.addr)
	if err != nil {
		t.Fatalf("split fake addr: %v", err)
	}
	return smtpConfig{
		Enabled:  true,
		Host:     host,
		Port:     port,
		User:     "mail@mailserver-00095.com",
		Password: "test-only-password",
		From:     "mail@mailserver-00095.com",
		Timeout:  5 * time.Second,
	}
}

func TestSMTPHandshakeCheckAccepted(t *testing.T) {
	srv := startFakeSMTPServer(t, 250)
	cfg := fakeSMTPConfig(t, srv)

	res := smtpHandshakeCheck(context.Background(), cfg, "user@example.com")
	if res.Status != "accepted" || res.Code != 250 {
		t.Fatalf("smtpHandshakeCheck = %+v, want accepted/250", res)
	}

	srv.wait(t)
	cmds := srv.joinedCommands()
	find := func(prefix string) (string, bool) {
		for _, c := range cmds {
			if strings.HasPrefix(c, prefix) {
				return c, true
			}
		}
		return "", false
	}
	for _, prefix := range []string{"EHLO", "AUTH PLAIN", "MAIL FROM:<mail@mailserver-00095.com>", "RCPT TO:<user@example.com>", "QUIT"} {
		if _, ok := find(prefix); !ok {
			t.Errorf("missing command %q; got %v", prefix, cmds)
		}
	}
	if _, ok := find("DATA"); ok {
		t.Errorf("client sent DATA (must disconnect before sending email); got %v", cmds)
	}
}

func TestSMTPHandshakeCheckRejected(t *testing.T) {
	srv := startFakeSMTPServer(t, 550)
	cfg := fakeSMTPConfig(t, srv)

	res := smtpHandshakeCheck(context.Background(), cfg, "ghost@example.com")
	if res.Status != "rejected" || res.Code != 550 {
		t.Fatalf("smtpHandshakeCheck = %+v, want rejected/550", res)
	}
	srv.wait(t)
	for _, c := range srv.joinedCommands() {
		if strings.HasPrefix(c, "DATA") {
			t.Errorf("client sent DATA; got %v", srv.joinedCommands())
		}
	}
}

func TestSMTPHandshakeCheckSkipped(t *testing.T) {
	res := smtpHandshakeCheck(context.Background(), smtpConfig{}, "user@example.com")
	if res.Status != "skipped" {
		t.Fatalf("smtpHandshakeCheck (disabled) = %+v, want skipped", res)
	}
}

func TestValidateEmailHandlerSMTPCheck(t *testing.T) {
	stubMXResolver(t, fakeMXResolver{})

	stubDirectProbe(t, mxCheckResult{Status: "error", Host: "mx1.example.com", Detail: "connect: i/o timeout"})
	stubLookupHost(t, []string{"192.0.2.1"}, nil)
	srv := startFakeSMTPServer(t, 250)

	orig := smtpSettings
	smtpSettings = fakeSMTPConfig(t, srv)
	t.Cleanup(func() { smtpSettings = orig })

	req := httptest.NewRequest("POST", "/validate/email", strings.NewReader(`{"email":"user@example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	validateEmailHandler(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var resp validateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response is not JSON: %v (body: %s)", err, rec.Body.String())
	}
	if resp.SMTPCheck.Status != "accepted" || resp.SMTPCheck.Code != 250 {
		t.Errorf("smtp_check = %+v, want accepted/250 (body: %s)", resp.SMTPCheck, rec.Body.String())
	}
	srv.wait(t)
}

func TestSMTPHandshakeLive(t *testing.T) {
	if os.Getenv("SMTP_LIVE") == "" {
		t.Skip("set SMTP_LIVE=1 to test against the real SMTP server")
	}
	cfg := loadSMTPConfig()
	if !cfg.Enabled {
		t.Skip("SMTP_PASSWORD not set")
	}
	res := smtpHandshakeCheck(context.Background(), cfg, "user@gmail.com")
	t.Logf("smtp_check=%+v (host=%s:%s user=%s tlsName=%s)", res, cfg.Host, cfg.Port, cfg.User, cfg.TLSServerName)
	if res.Status != "accepted" {
		t.Fatalf("live SMTP handshake = %+v, want accepted (reply: %s)", res, res.Detail)
	}
}

func TestParseDotEnvFile(t *testing.T) {
	keys := []string{
		"TEST_DOTENV_PLAIN",
		"TEST_DOTENV_EXPORTED",
		"TEST_DOTENV_QUOTED",
		"TEST_DOTENV_SINGLE",
		"TEST_DOTENV_EQUALS",
		"TEST_DOTENV_EXISTING",
	}

	for _, k := range keys {
		k := k
		orig, had := os.LookupEnv(k)
		_ = os.Unsetenv(k)
		t.Cleanup(func() {
			if had {
				_ = os.Setenv(k, orig)
			} else {
				_ = os.Unsetenv(k)
			}
		})
	}
	t.Setenv("TEST_DOTENV_EXISTING", "from-env")

	path := filepath.Join(t.TempDir(), ".env")
	content := "# a comment\n" +
		"\n" +
		"TEST_DOTENV_PLAIN=hello\n" +
		"export TEST_DOTENV_EXPORTED=world\n" +
		`TEST_DOTENV_QUOTED="a=b c"` + "\n" +
		"TEST_DOTENV_SINGLE='single'\n" +
		"TEST_DOTENV_EQUALS=a=b=c\n" +
		"TEST_DOTENV_EXISTING=from-file\n" +
		"MALFORMEDLINE-WITHOUT-EQUALS\n" +
		"=empty-key-is-skipped\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp .env: %v", err)
	}

	parseDotEnvFile(path)

	want := map[string]string{
		"TEST_DOTENV_PLAIN":    "hello",
		"TEST_DOTENV_EXPORTED": "world",
		"TEST_DOTENV_QUOTED":   "a=b c",
		"TEST_DOTENV_SINGLE":   "single",
		"TEST_DOTENV_EQUALS":   "a=b=c",
		"TEST_DOTENV_EXISTING": "from-env",
	}
	for k, w := range want {
		if got := os.Getenv(k); got != w {
			t.Errorf("%s = %q, want %q", k, got, w)
		}
	}
}

func TestLoadSMTPConfigTimeout(t *testing.T) {

	t.Setenv("SMTP_PASSWORD", "")

	t.Setenv("SMTP_TIMEOUT", "7")
	if got := loadSMTPConfig().Timeout; got != 7*time.Second {
		t.Errorf("SMTP_TIMEOUT=7: Timeout = %v, want 7s", got)
	}

	t.Setenv("SMTP_TIMEOUT", "abc")
	if got := loadSMTPConfig().Timeout; got != 6*time.Second {
		t.Errorf("SMTP_TIMEOUT=abc: Timeout = %v, want 6s default", got)
	}

	t.Setenv("SMTP_TIMEOUT", "")
	if got := loadSMTPConfig().Timeout; got != 6*time.Second {
		t.Errorf("SMTP_TIMEOUT empty: Timeout = %v, want 6s default", got)
	}
}

func TestValidateEmailHandlerMXGateSkipsSMTP(t *testing.T) {
	stubMXResolver(t, fakeMXResolver{})
	stubLookupHost(t, nil, errors.New("no such host"))

	probeCalled := false
	origProbe := directProbeFunc
	directProbeFunc = func(context.Context, string, string, string, string, time.Duration) mxCheckResult {
		probeCalled = true
		return mxCheckResult{Status: "accepted", Code: 250}
	}
	t.Cleanup(func() { directProbeFunc = origProbe })

	srv := startFakeSMTPServer(t, 250)
	origSMTP := smtpSettings
	smtpSettings = fakeSMTPConfig(t, srv)
	t.Cleanup(func() { smtpSettings = origSMTP })

	req := httptest.NewRequest("POST", "/validate/email", strings.NewReader(`{"email":"user@nonexistent-domain-xyz-12345.com"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	validateEmailHandler(rec, req)

	var resp validateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response is not JSON: %v (body: %s)", err, rec.Body.String())
	}
	if resp.Valid || resp.Bounce != "yes" {
		t.Errorf("valid=%v bounce=%q, want false/yes (body: %s)", resp.Valid, resp.Bounce, rec.Body.String())
	}
	if resp.MXCheck.Status != "skipped" || !strings.Contains(resp.MXCheck.Detail, "no MX") {
		t.Errorf("mx_check = %+v, want skipped with no-MX detail", resp.MXCheck)
	}
	if resp.SMTPCheck.Status != "skipped" || !strings.Contains(resp.SMTPCheck.Detail, "no valid MX") {
		t.Errorf("smtp_check = %+v, want skipped with no-valid-MX detail", resp.SMTPCheck)
	}
	if probeCalled {
		t.Error("direct MX probe ran even though MX gate failed")
	}
	if cmds := srv.joinedCommands(); len(cmds) != 0 {
		t.Errorf("relay SMTP was contacted even though MX gate failed: %v", cmds)
	}
}

func TestValidateEmailHandlerDisposableGateSkipsSMTP(t *testing.T) {
	stubMXResolver(t, fakeMXResolver{records: []*net.MX{{Host: "mx1.example.com.", Pref: 10}}})

	probeCalled := false
	origProbe := directProbeFunc
	directProbeFunc = func(context.Context, string, string, string, string, time.Duration) mxCheckResult {
		probeCalled = true
		return mxCheckResult{Status: "accepted", Code: 250}
	}
	t.Cleanup(func() { directProbeFunc = origProbe })

	srv := startFakeSMTPServer(t, 250)
	origSMTP := smtpSettings
	smtpSettings = fakeSMTPConfig(t, srv)
	t.Cleanup(func() { smtpSettings = origSMTP })

	req := httptest.NewRequest("POST", "/validate/email", strings.NewReader(`{"email":"user@mailinator.com"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	validateEmailHandler(rec, req)

	var resp validateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response is not JSON: %v (body: %s)", err, rec.Body.String())
	}
	if !resp.Valid || resp.Bounce != "no" || resp.Disposable != "yes" {
		t.Errorf("valid=%v bounce=%q disposable=%q, want true/no/yes (body: %s)",
			resp.Valid, resp.Bounce, resp.Disposable, rec.Body.String())
	}
	if resp.MXCheck.Status != "skipped" || !strings.Contains(resp.MXCheck.Detail, "disposable") {
		t.Errorf("mx_check = %+v, want skipped/disposable detail", resp.MXCheck)
	}
	if resp.SMTPCheck.Status != "skipped" || !strings.Contains(resp.SMTPCheck.Detail, "disposable") {
		t.Errorf("smtp_check = %+v, want skipped/disposable detail", resp.SMTPCheck)
	}
	if probeCalled {
		t.Error("direct MX probe ran even though domain is disposable")
	}
	if cmds := srv.joinedCommands(); len(cmds) != 0 {
		t.Errorf("relay SMTP was contacted even though disposable gate failed: %v", cmds)
	}
}

func TestClientCertAllowed(t *testing.T) {
	allowed := map[string]bool{"nextjs-frontend": true, "validator-client": true}
	cases := []struct {
		name  string
		cert  *x509.Certificate
		allow map[string]bool
		want  bool
	}{
		{"cn match", &x509.Certificate{Subject: pkix.Name{CommonName: "nextjs-frontend"}}, allowed, true},
		{"dns san match", &x509.Certificate{DNSNames: []string{"validator-client"}}, allowed, true},
		{"wrong cn", &x509.Certificate{Subject: pkix.Name{CommonName: "evil-client"}}, allowed, false},
		{"nil cert", nil, allowed, false},
		{"empty allowlist matches nothing here (middleware skips check)", &x509.Certificate{Subject: pkix.Name{CommonName: "nextjs-frontend"}}, map[string]bool{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := clientCertAllowed(tc.cert, tc.allow); got != tc.want {
				t.Errorf("clientCertAllowed = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWithClientCertAuth(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	reqWithCN := func(cn string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/validate/email", nil)
		if cn != "" {
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{
				{Subject: pkix.Name{CommonName: cn}},
			}}
		}
		return req
	}

	h := withClientCertAuth(inner, map[string]bool{"nextjs-frontend": true})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, reqWithCN(""))
	if rec.Code != http.StatusForbidden {
		t.Errorf("no cert: status = %d, want 403", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqWithCN("evil-client"))
	if rec.Code != http.StatusForbidden {
		t.Errorf("wrong CN: status = %d, want 403 (body: %s)", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqWithCN("nextjs-frontend"))
	if rec.Code != http.StatusOK {
		t.Errorf("correct CN: status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}

	hAny := withClientCertAuth(inner, map[string]bool{})
	rec = httptest.NewRecorder()
	hAny.ServeHTTP(rec, reqWithCN("anything"))
	if rec.Code != http.StatusOK {
		t.Errorf("empty allowlist: status = %d, want 200", rec.Code)
	}
}

func TestClientIP(t *testing.T) {
	enableTrustProxyHeaders(t)
	cases := []struct {
		name   string
		xff    string
		xri    string
		remote string
		want   string
	}{
		{"xff first hop", "203.0.113.7, 10.0.0.1", "", "192.0.2.1:1234", "203.0.113.7"},
		{"xff unknown skipped", "unknown, 203.0.113.8", "", "192.0.2.1:1234", "203.0.113.8"},
		{"x-real-ip fallback", "", "198.51.100.9", "192.0.2.1:1234", "198.51.100.9"},
		{"xff invalid token skipped", "bogus, 203.0.113.10", "", "192.0.2.1:1234", "203.0.113.10"},
		{"x-real-ip invalid fallback peer", "", "not-an-ip", "192.0.2.9:61630", "192.0.2.9"},
		{"remote addr fallback", "", "", "192.0.2.9:61630", "192.0.2.9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/validate/email", nil)
			req.RemoteAddr = tc.remote
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			if tc.xri != "" {
				req.Header.Set("X-Real-IP", tc.xri)
			}
			if got := clientIP(req); got != tc.want {
				t.Errorf("clientIP = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRateLimiterWindowStrikesAndBan(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	lim := newRateLimiter(3, time.Hour, 5)
	lim.now = func() time.Time { return now }

	ip := "203.0.113.7"
	for i := 0; i < 3; i++ {
		if d := lim.check(ip); !d.allowed {
			t.Fatalf("attempt %d: got %+v, want allowed", i+1, d)
		}
	}

	for i := 0; i < 5; i++ {
		d := lim.check(ip)
		if d.allowed || d.banned {
			t.Fatalf("blocked attempt %d: got %+v, want rejected-not-banned", i+1, d)
		}
		if d.retryAfter <= 0 || d.retryAfter > time.Hour {
			t.Errorf("blocked attempt %d: retryAfter = %v, want in (0, 1h]", i+1, d.retryAfter)
		}
		if wantReset := now.Add(time.Hour); !d.resetAt.Equal(wantReset) {
			t.Errorf("blocked attempt %d: resetAt = %v, want %v", i+1, d.resetAt, wantReset)
		}
	}

	if d := lim.check(ip); !d.banned {
		t.Fatalf("6th blocked attempt: got %+v, want banned", d)
	}

	now = now.Add(2 * time.Hour)
	if d := lim.check(ip); !d.banned {
		t.Fatalf("banned ip after window: got %+v, want banned", d)
	}

	ip2 := "198.51.100.9"
	now = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	lim2 := newRateLimiter(2, time.Hour, 5)
	lim2.now = func() time.Time { return now }
	if d := lim2.check(ip2); !d.allowed {
		t.Fatalf("ip2 attempt 1: %+v, want allowed", d)
	}
	if d := lim2.check(ip2); !d.allowed {
		t.Fatalf("ip2 attempt 2: %+v, want allowed", d)
	}
	if d := lim2.check(ip2); d.allowed {
		t.Fatalf("ip2 attempt 3: %+v, want blocked", d)
	}
	now = now.Add(2 * time.Hour)
	if d := lim2.check(ip2); !d.allowed {
		t.Fatalf("ip2 after window expiry: %+v, want allowed again", d)
	}
}

func TestRateLimitMiddleware(t *testing.T) {
	enableTrustProxyHeaders(t)
	lim := newRateLimiter(2, time.Hour, 2)
	called := 0
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	})
	h := withRateLimit(inner, lim)

	do := func(method, path, xff string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://test"+path, nil)
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	ip := "203.0.113.7"
	wantCodes := []int{200, 200, 429, 429, 403}
	for i, want := range wantCodes {
		rec := do(http.MethodPost, "/validate/email", ip)
		if rec.Code != want {
			t.Fatalf("request %d: status = %d, want %d (body: %s)", i+1, rec.Code, want, rec.Body.String())
		}
		if want == 429 && rec.Header().Get("Retry-After") == "" {
			t.Errorf("request %d: missing Retry-After header", i+1)
		}
		if want == 403 && !strings.Contains(rec.Body.String(), "permanently blocked") {
			t.Errorf("request %d: 403 body should carry the ban message, got %s", i+1, rec.Body.String())
		}
	}
	if called != 2 {
		t.Errorf("inner handler called %d times, want 2 (only allowed requests)", called)
	}

	if rec := do(http.MethodPost, "/validate/email", "198.51.100.9"); rec.Code != 200 {
		t.Errorf("different ip: status = %d, want 200", rec.Code)
	}
	if rec := do(http.MethodGet, "/validate/email", ip); rec.Code != 200 {
		t.Errorf("GET (not counted): status = %d, want 200 passthrough", rec.Code)
	}
	if rec := do(http.MethodPost, "/health", ip); rec.Code != 200 {
		t.Errorf("POST /health (not counted): status = %d, want 200 passthrough", rec.Code)
	}
}

func TestRedisBanChecker(t *testing.T) {
	enableTrustProxyHeaders(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "203.0.113.9") {
			_, _ = io.WriteString(w, `{"result":"banned"}`)
		} else {
			_, _ = io.WriteString(w, `{"result":null}`)
		}
	}))
	defer srv.Close()

	c := &redisBanChecker{baseURL: srv.URL, token: "test-token", client: srv.Client()}
	banned, err := c.isBanned(context.Background(), "203.0.113.9")
	if err != nil || !banned {
		t.Fatalf("isBanned(203.0.113.9) = %v, %v; want true, nil", banned, err)
	}
	banned, err = c.isBanned(context.Background(), "198.51.100.9")
	if err != nil || banned {
		t.Fatalf("isBanned(198.51.100.9) = %v, %v; want false, nil", banned, err)
	}

	orig := sharedBanChecker
	sharedBanChecker = c
	t.Cleanup(func() { sharedBanChecker = orig })
	called := false
	h := withRedisBanCheck(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/validate/email", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || called {
		t.Errorf("banned ip via redis: status=%d called=%v, want 403/false (body: %s)", rec.Code, called, rec.Body.String())
	}
}

func TestSMTPHandshakeCheckContextCancel(t *testing.T) {

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(conn, "220 fake.local ready\r\n")
		r := bufio.NewReader(conn)
		_, _ = r.ReadString('\n')
		time.Sleep(5 * time.Second)
	}()

	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	cfg := smtpConfig{Enabled: true, Host: host, Port: port, Timeout: 30 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	res := smtpHandshakeCheck(ctx, cfg, "user@example.com")
	if res.Status != "error" {
		t.Fatalf("smtpHandshakeCheck = %+v, want error on ctx cancel", res)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("took %v despite 200ms context cancel, want <3s", elapsed)
	}
}

func TestIsBounce(t *testing.T) {
	cases := []struct {
		name        string
		formatValid bool
		nullMX      bool
		host        string
		mxStatus    string
		smtpStatus  string
		wantBounce  bool
	}{
		{"invalid format", false, false, "", "skipped", "skipped", true},
		{"null MX", true, true, "", "skipped", "rejected", true},
		{"no mail host", true, false, "", "skipped", "rejected", true},
		{"mx rejects recipient", true, false, "mx.example.com", "rejected", "accepted", true},
		{"mx accepts, relay rejects (direct wins)", true, false, "mx.example.com", "accepted", "rejected", false},
		{"mx probe error, relay rejects", true, false, "mx.example.com", "error", "rejected", true},
		{"mx probe error, relay skipped", true, false, "mx.example.com", "error", "skipped", false},
		{"mx probe disabled, relay accepts", true, false, "mx.example.com", "skipped", "accepted", false},
		{"mx probe disabled, relay skipped, mx present", true, false, "mx.example.com", "skipped", "skipped", false},
		{"all accept", true, false, "mx.example.com", "accepted", "accepted", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := isBounce(tc.formatValid, tc.nullMX, tc.host,
				mxCheckResult{Status: tc.mxStatus}, smtpCheckResult{Status: tc.smtpStatus})
			if got != tc.wantBounce {
				t.Errorf("isBounce = %v, want %v", got, tc.wantBounce)
			}
		})
	}
}

func TestProbeMXHostAcceptedAndRejected(t *testing.T) {
	for _, tc := range []struct {
		rcptCode   int
		wantStatus string
	}{
		{250, "accepted"},
		{550, "rejected"},
	} {
		t.Run(fmt.Sprintf("rcpt-%d", tc.rcptCode), func(t *testing.T) {
			origAllow := allowPrivateProbeHosts
			allowPrivateProbeHosts = true
			t.Cleanup(func() { allowPrivateProbeHosts = origAllow })
			srv := startFakeSMTPServer(t, tc.rcptCode)
			host, port, err := net.SplitHostPort(srv.addr)
			if err != nil {
				t.Fatalf("split fake addr: %v", err)
			}
			res := probeMXHost(context.Background(), host, port, "user@example.com", "probe@localhost", 5*time.Second)
			if res.Status != tc.wantStatus || res.Code != tc.rcptCode || res.Host != host {
				t.Fatalf("probeMXHost = %+v, want %s/%d host=%s", res, tc.wantStatus, tc.rcptCode, host)
			}
			srv.wait(t)
			cmds := srv.joinedCommands()
			find := func(prefix string) bool {
				for _, c := range cmds {
					if strings.HasPrefix(c, prefix) {
						return true
					}
				}
				return false
			}
			for _, prefix := range []string{"EHLO", "MAIL FROM:<probe@localhost>", "RCPT TO:<user@example.com>", "QUIT"} {
				if !find(prefix) {
					t.Errorf("missing command %q; got %v", prefix, cmds)
				}
			}
			if find("DATA") {
				t.Errorf("probe sent DATA (must disconnect before sending email); got %v", cmds)
			}
		})
	}
}

func TestValidateEmailHandlerDirectConclusiveSkipsRelay(t *testing.T) {
	stubMXResolver(t, fakeMXResolver{records: []*net.MX{{Host: "mx1.example.com.", Pref: 10}}})

	stubDirectProbe(t, mxCheckResult{Status: "accepted", Code: 250, Host: "mx1.example.com"})
	srv := startFakeSMTPServer(t, 250)

	orig := smtpSettings
	smtpSettings = fakeSMTPConfig(t, srv)
	t.Cleanup(func() { smtpSettings = orig })

	req := httptest.NewRequest("POST", "/validate/email", strings.NewReader(`{"email":"user@example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	validateEmailHandler(rec, req)

	var resp validateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v (body: %s)", err, rec.Body.String())
	}
	if resp.SMTPCheck.Status != "skipped" || !strings.Contains(resp.SMTPCheck.Detail, "conclusive") {
		t.Errorf("smtp_check = %+v, want skipped/conclusive", resp.SMTPCheck)
	}
	if cmds := srv.joinedCommands(); len(cmds) != 0 {
		t.Errorf("relay was contacted even though direct probe was conclusive: %v", cmds)
	}
}

func TestValidateEmailHandlerBusySkipsSMTP(t *testing.T) {
	stubMXResolver(t, fakeMXResolver{records: []*net.MX{{Host: "mx1.example.com.", Pref: 10}}})
	probeCalled := false
	origProbe := directProbeFunc
	directProbeFunc = func(context.Context, string, string, string, string, time.Duration) mxCheckResult {
		probeCalled = true
		return mxCheckResult{Status: "accepted", Code: 250}
	}
	t.Cleanup(func() { directProbeFunc = origProbe })

	for i := 0; i < maxConcurrentSMTPChecks; i++ {
		smtpStageSem <- struct{}{}
	}
	t.Cleanup(func() {
		for i := 0; i < maxConcurrentSMTPChecks; i++ {
			<-smtpStageSem
		}
	})

	req := httptest.NewRequest("POST", "/validate/email", strings.NewReader(`{"email":"user@example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	validateEmailHandler(rec, req)

	var resp validateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v (body: %s)", err, rec.Body.String())
	}
	if !resp.Valid || resp.Bounce != "no" {
		t.Errorf("busy fallback should still be valid from MX presence: %+v", resp)
	}
	if resp.MXCheck.Status != "skipped" || !strings.Contains(resp.MXCheck.Detail, "busy") {
		t.Errorf("mx_check = %+v, want skipped/busy", resp.MXCheck)
	}
	if resp.SMTPCheck.Status != "skipped" || !strings.Contains(resp.SMTPCheck.Detail, "busy") {
		t.Errorf("smtp_check = %+v, want skipped/busy", resp.SMTPCheck)
	}
	if probeCalled {
		t.Error("direct probe ran even though the stage was saturated")
	}
}

func TestMXCache(t *testing.T) {
	cr := &countingMXResolver{records: []*net.MX{{Host: "mx1.example.com.", Pref: 10}}}
	stubMXResolver(t, cr)

	lookupMXRecords(context.Background(), "cache-test.example.com")
	if got := cr.callCount(); got != 1 {
		t.Fatalf("after first lookup calls=%d, want 1", got)
	}
	lookupMXRecords(context.Background(), "cache-test.example.com")
	if got := cr.callCount(); got != 1 {
		t.Fatalf("second lookup should hit cache, calls=%d, want 1", got)
	}
	lookupMXRecords(context.Background(), "other-cache.example.com")
	if got := cr.callCount(); got != 2 {
		t.Fatalf("new domain should miss cache, calls=%d, want 2", got)
	}
}

func TestIsPublicIP(t *testing.T) {
	public := []string{"1.1.1.1", "8.8.8.8", "87.232.72.4", "2606:4700:4700::1111"}
	for _, s := range public {
		if !isPublicIP(net.ParseIP(s)) {
			t.Errorf("%s: got non-public, want public", s)
		}
	}
	nonPublic := []string{
		"192.168.1.1", "10.0.0.5", "172.16.0.1",
		"127.0.0.1", "::1",
		"fe80::1", "169.254.1.1",
		"100.64.0.1",
		"224.0.0.1",
		"0.0.0.0", "::",
	}
	for _, s := range nonPublic {
		if isPublicIP(net.ParseIP(s)) {
			t.Errorf("%s: got public, want non-public", s)
		}
	}
}

func TestProbeMXHostBlocksPrivateIPs(t *testing.T) {
	origAllow := allowPrivateProbeHosts
	allowPrivateProbeHosts = false
	t.Cleanup(func() { allowPrivateProbeHosts = origAllow })

	srv := startFakeSMTPServer(t, 250)
	host, port, err := net.SplitHostPort(srv.addr)
	if err != nil {
		t.Fatalf("split fake addr: %v", err)
	}
	res := probeMXHost(context.Background(), host, port, "user@example.com", "probe@localhost", 5*time.Second)
	if res.Status != "skipped" || !strings.Contains(res.Detail, "non-public") {
		t.Fatalf("probeMXHost(loopback) = %+v, want skipped/non-public", res)
	}
	if cmds := srv.joinedCommands(); len(cmds) != 0 {
		t.Errorf("non-public mail host was contacted: %v", cmds)
	}
}

func TestClientIPUntrustedIgnoresProxyHeaders(t *testing.T) {
	orig := trustProxyHeaders
	trustProxyHeaders = false
	t.Cleanup(func() { trustProxyHeaders = orig })

	req := httptest.NewRequest(http.MethodPost, "/validate/email", nil)
	req.RemoteAddr = "192.0.2.9:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	req.Header.Set("X-Real-IP", "203.0.113.8")
	if got := clientIP(req); got != "192.0.2.9" {
		t.Errorf("untrusted clientIP = %q, want TCP peer 192.0.2.9", got)
	}
}

func TestWithAPIKeyAuth(t *testing.T) {
	called := 0
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	})
	h := withAPIKeyAuth(inner, "s3cret-key")

	do := func(path, key string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		if key != "" {
			req.Header.Set("X-API-Key", key)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := do("/validate/email", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("no key: status=%d, want 401", rec.Code)
	}
	if rec := do("/validate/email", "wrong"); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong key: status=%d, want 401", rec.Code)
	}
	if called != 0 {
		t.Errorf("inner called %d times on rejected requests, want 0", called)
	}
	if rec := do("/validate/email", "s3cret-key"); rec.Code != http.StatusOK {
		t.Errorf("correct key: status=%d, want 200", rec.Code)
	}
	if rec := do("/health", ""); rec.Code != http.StatusOK {
		t.Errorf("health without key: status=%d, want 200", rec.Code)
	}

	rec := httptest.NewRecorder()
	withAPIKeyAuth(inner, "").ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/validate/email", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("empty key config: status=%d, want 200 passthrough", rec.Code)
	}
}

func TestWithSecurityHeaders(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	rec := httptest.NewRecorder()
	withSecurityHeaders(inner).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control=%q, want no-store", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options=%q, want nosniff", got)
	}
}

func TestCORSAllowlist(t *testing.T) {
	origOrigins, origConfigured := corsAllowedOrigins, corsOriginsConfigured
	t.Cleanup(func() { corsAllowedOrigins, corsOriginsConfigured = origOrigins, origConfigured })

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	do := func(origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		withCORS(inner).ServeHTTP(rec, req)
		return rec
	}

	corsOriginsConfigured = false
	if got := do("https://evil.example.com").Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("unconfigured default: ACAO=%q, want *", got)
	}

	corsOriginsConfigured = true
	corsAllowedOrigins = []string{"https://app.example.com"}
	if got := do("https://app.example.com").Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Errorf("allowlisted origin: ACAO=%q, want echoed origin", got)
	}
	if got := do("https://evil.example.com").Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("non-allowlisted origin: ACAO=%q, want empty", got)
	}

	corsAllowedOrigins = nil
	if got := do("https://app.example.com").Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("empty allowlist: ACAO=%q, want empty", got)
	}
}

func TestRedisBanCheckerRequiresHTTPS(t *testing.T) {
	t.Setenv("UPSTASH_REDIS_REST_TOKEN", "tok")

	t.Setenv("UPSTASH_REDIS_REST_URL", "http://redis.example.com")
	if c := newRedisBanCheckerFromEnv(); c != nil {
		t.Error("http:// non-loopback Upstash URL should be rejected (token would leak)")
	}
	t.Setenv("UPSTASH_REDIS_REST_URL", "https://redis.example.com")
	if c := newRedisBanCheckerFromEnv(); c == nil {
		t.Error("https:// Upstash URL should be accepted")
	}
	t.Setenv("UPSTASH_REDIS_REST_URL", "http://127.0.0.1:8080")
	if c := newRedisBanCheckerFromEnv(); c == nil {
		t.Error("http:// loopback (local proxy/tests) should be accepted")
	}
}

func TestRedisBanCache(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		if strings.Contains(r.URL.Path, "203.0.113.9") {
			_, _ = io.WriteString(w, `{"result":"banned"}`)
		} else {
			_, _ = io.WriteString(w, `{"result":null}`)
		}
	}))
	defer srv.Close()

	c := &redisBanChecker{baseURL: srv.URL, token: "tok", client: srv.Client()}
	for i := 0; i < 2; i++ {
		banned, err := c.isBanned(context.Background(), "203.0.113.5")
		if err != nil || banned {
			t.Fatalf("call %d: isBanned=%v err=%v, want false,nil", i+1, banned, err)
		}
	}
	for i := 0; i < 2; i++ {
		banned, err := c.isBanned(context.Background(), "203.0.113.9")
		if err != nil || !banned {
			t.Fatalf("call %d: isBanned=%v err=%v, want true,nil", i+1, banned, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 2 {
		t.Errorf("upstash hits=%d, want 2 (one per IP, repeats served from cache)", hits)
	}
}

func TestValidateEmailHandlerBodyTooLarge(t *testing.T) {
	stubMXResolver(t, fakeMXResolver{})
	big := `{"email":"` + strings.Repeat("a", 1<<20) + `"}`
	req := httptest.NewRequest("POST", "/validate/email", strings.NewReader(big))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	validateEmailHandler(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d, want 413 (body: %.120s)", rec.Code, rec.Body.String())
	}
}

func TestReadSMTPReplyLineTooLong(t *testing.T) {
	r := bufio.NewReader(strings.NewReader(strings.Repeat("a", 9000) + "\r\n250 OK\r\n"))
	if _, _, err := readSMTPReply(r); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("err=%v, want line-too-long error", err)
	}
	r2 := bufio.NewReader(strings.NewReader("250-fake\r\n250 OK\r\n"))
	code, lines, err := readSMTPReply(r2)
	if err != nil || code != 250 || len(lines) != 2 {
		t.Fatalf("code=%d lines=%v err=%v, want 250/2 lines/nil", code, lines, err)
	}
}

func TestProbeMXHostResolutionFailureDoesNotDial(t *testing.T) {
	srv := startFakeSMTPServer(t, 250)
	host, port, err := net.SplitHostPort(srv.addr)
	if err != nil {
		t.Fatalf("split fake addr: %v", err)
	}
	origLookup := probeLookupIP
	probeLookupIP = func(context.Context, string) ([]net.IP, error) { return nil, errors.New("dns failure") }
	t.Cleanup(func() { probeLookupIP = origLookup })
	res := probeMXHost(context.Background(), host, port, "user@example.com", "probe@localhost", 5*time.Second)
	if res.Status != "error" || !strings.Contains(res.Detail, "connect:") {
		t.Fatalf("probeMXHost = %+v, want connect error", res)
	}
	if cmds := srv.joinedCommands(); len(cmds) != 0 {
		t.Errorf("host was dialled despite resolution failure: %v", cmds)
	}
}

func TestValidateEmailHandlerTrailingJSONAndNilBody(t *testing.T) {
	stubMXResolver(t, fakeMXResolver{})
	req := httptest.NewRequest("POST", "/validate/email", strings.NewReader(`{"email":"user@mailinator.com"} {"email":"x@y.io"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	validateEmailHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("trailing data: status=%d, want 400 (body: %s)", rec.Code, rec.Body.String())
	}
	req2 := httptest.NewRequest("POST", "/validate/email", strings.NewReader(`{"email":"user@mailinator.com"}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Body = nil
	rec2 := httptest.NewRecorder()
	validateEmailHandler(rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("nil body: status=%d, want 400, no panic (body: %s)", rec2.Code, rec2.Body.String())
	}
}

func TestWithAPIKeyAuthHashMode(t *testing.T) {
	called := 0
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	})
	sum := sha256.Sum256([]byte("s3cret-key"))
	hashHex := hex.EncodeToString(sum[:])
	h := withAPIKeyAuth(inner, "sha256:"+hashHex)
	do := func(key string) int {
		req := httptest.NewRequest(http.MethodPost, "/validate/email", nil)
		if key != "" {
			req.Header.Set("X-API-Key", key)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := do("s3cret-key"); code != http.StatusOK {
		t.Errorf("raw key in hash mode: status=%d, want 200", code)
	}
	if code := do(hashHex); code != http.StatusUnauthorized {
		t.Errorf("presenting the hash itself: status=%d, want 401", code)
	}
	if code := do("wrong"); code != http.StatusUnauthorized {
		t.Errorf("wrong key: status=%d, want 401", code)
	}
	if code := do(""); code != http.StatusUnauthorized {
		t.Errorf("no key: status=%d, want 401", code)
	}
	if called != 1 {
		t.Errorf("inner called %d times, want 1", called)
	}
}

func encryptJWEForTest(t *testing.T, pub *rsa.PublicKey, email string, genTime time.Time) string {
	t.Helper()
	payload, err := json.Marshal(map[string]string{
		"email":          email,
		"generationtime": genTime.Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RSA-OAEP-256","enc":"A256GCM","version":"1"}`))
	cek := make([]byte, 32)
	if _, err := rand.Read(cek); err != nil {
		t.Fatalf("rand cek: %v", err)
	}
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, cek, nil)
	if err != nil {
		t.Fatalf("wrap cek: %v", err)
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	iv := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		t.Fatalf("rand iv: %v", err)
	}
	sealed := gcm.Seal(nil, iv, payload, []byte(header))
	ciphertext, tag := sealed[:len(sealed)-16], sealed[len(sealed)-16:]
	enc := base64.RawURLEncoding.EncodeToString
	return strings.Join([]string{
		header,
		enc(wrapped),
		enc(iv),
		enc(ciphertext),
		enc(tag),
	}, ".")
}

func TestDecryptEmailPayloadRoundtrip(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	orig := validatorEncryptionKey
	validatorEncryptionKey = key
	t.Cleanup(func() { validatorEncryptionKey = orig })

	now := time.Now()
	token := encryptJWEForTest(t, &key.PublicKey, "user@mailinator.com", now)
	got, err := decryptEmailPayload(token)
	if err != nil || got != "user@mailinator.com" {
		t.Fatalf("decrypt = %q, %v; want user@mailinator.com, nil", got, err)
	}

	stale := encryptJWEForTest(t, &key.PublicKey, "user@mailinator.com", now.Add(-time.Hour))
	if _, err := decryptEmailPayload(stale); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("stale token err=%v, want expired", err)
	}

	parts := strings.Split(token, ".")
	if parts[3][0] == 'A' {
		parts[3] = "B" + parts[3][1:]
	} else {
		parts[3] = "A" + parts[3][1:]
	}
	if _, err := decryptEmailPayload(strings.Join(parts, ".")); err == nil {
		t.Fatal("tampered token: want error, got nil")
	}

	validatorEncryptionKey = nil
	if _, err := decryptEmailPayload(token); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("no key configured err=%v, want not-configured error", err)
	}
}

func TestValidateEmailHandlerJWE(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	orig := validatorEncryptionKey
	validatorEncryptionKey = key
	t.Cleanup(func() { validatorEncryptionKey = orig })

	stubMXResolver(t, fakeMXResolver{records: []*net.MX{{Host: "mx1.example.com.", Pref: 10}}})
	stubLookupHost(t, []string{"192.0.2.1"}, nil)

	post := func(emailField string) (int, validateResponse) {
		req := httptest.NewRequest("POST", "/validate/email", strings.NewReader(`{"email":"`+emailField+`"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		validateEmailHandler(rec, req)
		var resp validateResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		return rec.Code, resp
	}

	token := encryptJWEForTest(t, &key.PublicKey, "user@mailinator.com", time.Now())
	code, resp := post(token)
	if code != http.StatusOK {
		t.Fatalf("JWE request status=%d, want 200 (resp: %+v)", code, resp)
	}
	if resp.Email != "user@mailinator.com" || resp.Disposable != "yes" {
		t.Errorf("JWE response email/disposable = %q/%q, want user@mailinator.com/yes", resp.Email, resp.Disposable)
	}

	stale := encryptJWEForTest(t, &key.PublicKey, "user@mailinator.com", time.Now().Add(-time.Hour))
	if code, _ := post(stale); code != http.StatusBadRequest {
		t.Errorf("stale JWE status=%d, want 400", code)
	}
}

type fakeHostResolver struct {
	mu    sync.Mutex
	calls int
	ips   []string
	err   error
}

func (f *fakeHostResolver) LookupMX(context.Context, string) ([]*net.MX, error) {
	return nil, f.err
}

func (f *fakeHostResolver) LookupHost(context.Context, string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.ips, f.err
}

func (f *fakeHostResolver) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func TestHostResolveCache(t *testing.T) {
	fr := &fakeHostResolver{ips: []string{"203.0.113.4"}}
	stubMXResolver(t, fr)
	for i := 0; i < 2; i++ {
		ips, err := lookupHostFunc(context.Background(), "cache-host.example.com")
		if err != nil || len(ips) == 0 {
			t.Fatalf("positive call %d: ips=%v err=%v", i+1, ips, err)
		}
	}
	if got := fr.callCount(); got != 1 {
		t.Fatalf("positive: resolver calls=%d, want 1 (second from cache)", got)
	}
	fr2 := &fakeHostResolver{err: errors.New("nxdomain")}
	stubMXResolver(t, fr2)
	for i := 0; i < 2; i++ {
		if _, err := lookupHostFunc(context.Background(), "missing-host.example.com"); err == nil {
			t.Fatalf("negative call %d: want error", i+1)
		}
	}
	if got := fr2.callCount(); got != 1 {
		t.Fatalf("negative: resolver calls=%d, want 1 (second from cache)", got)
	}
}

func TestLoadMXProbeTimeout(t *testing.T) {
	cases := []struct {
		val  string
		want time.Duration
	}{
		{"", 4 * time.Second},
		{"9", 9 * time.Second},
		{"abc", 4 * time.Second},
		{"-3", 4 * time.Second},
		{"0", 4 * time.Second},
	}
	for _, tc := range cases {
		t.Setenv("MX_PROBE_TIMEOUT", tc.val)
		if got := loadMXProbeTimeout(); got != tc.want {
			t.Errorf("MX_PROBE_TIMEOUT=%q: got %s, want %s", tc.val, got, tc.want)
		}
	}
}

func TestValidateEmailHandlerUsesMXProbeTimeout(t *testing.T) {
	stubMXResolver(t, fakeMXResolver{records: []*net.MX{{Host: "mx1.example.com.", Pref: 10}}})
	stubLookupHost(t, []string{"192.0.2.1"}, nil)
	origTimeout := mxProbeTimeout
	mxProbeTimeout = 7 * time.Second
	t.Cleanup(func() { mxProbeTimeout = origTimeout })
	var gotTimeout time.Duration
	origProbe := directProbeFunc
	directProbeFunc = func(_ context.Context, _, _, _, _ string, timeout time.Duration) mxCheckResult {
		gotTimeout = timeout
		return mxCheckResult{Status: "accepted", Code: 250, Host: "mx1.example.com"}
	}
	t.Cleanup(func() { directProbeFunc = origProbe })
	req := httptest.NewRequest("POST", "/validate/email", strings.NewReader(`{"email":"user@example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	validateEmailHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	if gotTimeout != 7*time.Second {
		t.Errorf("direct probe timeout=%s, want 7s (mxProbeTimeout)", gotTimeout)
	}
}

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ai-endpoint-pat/internal/access"
	"ai-endpoint-pat/internal/proxy"
	"ai-endpoint-pat/internal/store"
	"ai-endpoint-pat/internal/webhook"
	"ai-endpoint-pat/internal/zalo"
)

const (
	appID  = "1000000000000000001"
	secret = "test-secret"
)

type fixture struct {
	http.Handler
	store     *store.Store
	tokens    *zalo.Tokens
	upstream  atomic.Pointer[http.Request] // last proxied request
	body      atomic.Value                 // its body
	reply     atomic.Value                 // what the fake upstream returns
	details   atomic.Int32                 // number of user/detail calls
	detailTok atomic.Value
}

// newFixture runs the whole application against one fake upstream.
func newFixture(t *testing.T, secret, apiKey string) *fixture {
	t.Helper()
	f := &fixture{}
	f.reply.Store(`{"error":0}`)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v3.0/oa/user/detail" {
			f.details.Add(1)
			f.detailTok.Store(r.Header.Get("access_token"))
			io.WriteString(w, `{"error":0,"data":{"display_name":"Khoa","avatar":"https://a/1.jpg"}}`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		f.body.Store(string(b))
		f.upstream.Store(r)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Set-Cookie", "session=1")
		if r.URL.Path == "/teapot" {
			w.WriteHeader(http.StatusTeapot)
		}
		io.WriteString(w, f.reply.Load().(string))
	}))
	t.Cleanup(up.Close)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(filepath.Join(t.TempDir(), "sub", "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f.store, f.tokens = st, zalo.NewTokens("env-token", "", st)
	profiles := webhook.NewProfiles(zalo.NewClient(up.URL, f.tokens, 5*time.Second), st, logger)
	t.Cleanup(profiles.Close)
	px, err := proxy.New(proxy.Config{ZaloAPIURL: up.URL, ZaloOAuthURL: up.URL, OdooURL: up.URL + "/jsonrpc",
		Timeout: 5 * time.Second, AppID: appID, Tokens: f.tokens, Logger: logger,
		BackendToken: func(r *http.Request) string {
			if !access.ValidKey(r, apiKey) {
				return ""
			}
			token, _ := f.tokens.Current(r.Context())
			return token
		}})
	if err != nil {
		t.Fatal(err)
	}
	f.Handler = New(Config{Store: st, Webhook: webhook.NewHandler(appID, secret, st, profiles, logger), Proxy: px,
		APIKey: apiKey, AllowedOrigins: []string{"https://admin.patsoft.io.vn"}, Logger: logger})
	return f
}

// do sends a request that looks like it comes from this machine. headers are key, value pairs.
func (f *fixture) do(method, target, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.RemoteAddr, r.Host = "127.0.0.1:5000", "localhost:8080"
	for i := 0; i < len(headers); i += 2 {
		if headers[i] == "Host" {
			r.Host = headers[i+1]
		} else {
			r.Header.Set(headers[i], headers[i+1])
		}
	}
	w := httptest.NewRecorder()
	f.ServeHTTP(w, r)
	return w
}

func wantStatus(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("status = %d, want %d (body %s)", w.Code, want, w.Body)
	}
}

func event(name, sender, recipient, msgID, text string, ts int) string {
	return fmt.Sprintf(`{"app_id":%q,  "event_name":%q,"timestamp":"%d","sender":{"id":%q},"recipient":{"id":%q},"message":{"msg_id":%q,"text":%q}}`,
		appID, name, ts, sender, recipient, msgID, text)
}

func mac(body string, ts int) string {
	sum := sha256.Sum256([]byte(appID + body + fmt.Sprint(ts) + secret))
	return "mac=" + hex.EncodeToString(sum[:])
}

func TestWebhookSignature(t *testing.T) {
	f := newFixture(t, secret, "")
	body := event("user_send_text", "u1", "oa", "m1", "Xin chào", 1000)
	otherApp := strings.Replace(body, appID, "999", 1)
	sum := sha256.Sum256([]byte("999" + otherApp + "1000" + secret))

	wantStatus(t, f.do("POST", "/webhook/zalo", body), http.StatusUnauthorized)
	wantStatus(t, f.do("POST", "/webhook/zalo", body, "X-ZEvent-Signature", "mac=bad"), http.StatusUnauthorized)
	wantStatus(t, f.do("POST", "/webhook/zalo", body+" ", "X-ZEvent-Signature", mac(body, 1000)), http.StatusUnauthorized)
	wantStatus(t, f.do("POST", "/webhook/zalo", otherApp, "X-ZEvent-Signature", "mac="+hex.EncodeToString(sum[:])), http.StatusForbidden)
	wantStatus(t, f.do("POST", "/webhook/zalo", "{bad"), http.StatusBadRequest)
	wantStatus(t, f.do("POST", "/webhook/zalo", strings.Repeat(" ", 1<<20+1)), http.StatusRequestEntityTooLarge)
	wantStatus(t, f.do("GET", "/webhook/zalo", ""), http.StatusMethodNotAllowed)
	if n, _ := f.store.CountMessages(context.Background()); n != 0 {
		t.Fatalf("refused requests stored %d messages", n)
	}

	w := f.do("POST", "/webhook/zalo", body, "X-ZEvent-Signature", mac(body, 1000), "Host", "zalo.example.com")
	wantStatus(t, w, http.StatusOK)
	if got := strings.TrimSpace(w.Body.String()); got != `{"status":"received"}` {
		t.Errorf("body = %s", got)
	}
}

func TestWebhookWithoutSecretIsLocalOnly(t *testing.T) {
	f := newFixture(t, "", "")
	body := event("user_send_text", "u1", "oa", "m1", "hi", 1000)
	wantStatus(t, f.do("POST", "/webhook/zalo", body, "Host", "zalo.example.com"), http.StatusServiceUnavailable)
	wantStatus(t, f.do("POST", "/webhook/zalo", body, "Cf-Connecting-Ip", "1.2.3.4"), http.StatusServiceUnavailable)
	wantStatus(t, f.do("POST", "/webhook/zalo", body), http.StatusOK)
}

func TestChatFlow(t *testing.T) {
	f := newFixture(t, "", "")
	noID := event("user_send_sticker", "u2", "oa", "", "", 1500)
	for _, body := range []string{
		event("user_send_text", "u1", "oa", "m1", "Xin chào", 1000),
		event("user_send_text", "u1", "oa", "m1", "Xin chào", 1000), // retry
		noID, noID, // retry without msg_id
		event("oa_send_text", "oa", "u1", "m2", "Chào bạn", 2000),
		strings.Replace(event("user_send_image", "u1", "oa", "m3", "", 3000), `"text":""`, `"attachments":[{"type":"image"}]`, 1),
		event("user_send_group_text", "u1", "group", "m4", "group", 4000), // not one-to-one
		`{"app_id":"` + appID + `","event_name":"follow","timestamp":"5000","follower":{"id":"u1"}}`,
	} {
		wantStatus(t, f.do("POST", "/webhook/zalo", body), http.StatusOK)
	}
	wantStatus(t, f.do("POST", "/webhook/zalo", event("user_send_text", "", "oa", "m5", "x", 1)), http.StatusBadRequest)

	get := func(target string, v any) {
		t.Helper()
		w := f.do("GET", target, "")
		wantStatus(t, w, http.StatusOK)
		if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
			t.Fatal(err)
		}
	}
	ids := func(ms []store.Message) string {
		var out []string
		for _, m := range ms {
			out = append(out, m.MsgID)
		}
		return strings.Join(out, ",")
	}

	var health struct {
		Status, Service string
		Events          int `json:"events_buffered"`
	}
	get("/health", &health)
	if health.Status != "ok" || health.Service != "paia-webhook" || health.Events != 4 {
		t.Errorf("health = %+v", health)
	}

	var ev struct{ Events []store.Message }
	get("/api/zalo/events?since_ts=1500", &ev)
	if ids(ev.Events) != "m2,m3" || string(ev.Events[0].Attachments) != "[]" ||
		string(ev.Events[1].Attachments) != `[{"type":"image"}]` || ev.Events[0].Timestamp != 2000 {
		t.Errorf("events = %+v", ev.Events)
	}
	if w := f.do("GET", "/api/zalo/events?since_ts=9999", ""); strings.TrimSpace(w.Body.String()) != `{"events":[]}` {
		t.Errorf("empty events = %s", w.Body)
	}
	wantStatus(t, f.do("GET", "/api/zalo/events?since_ts=abc", ""), http.StatusBadRequest)

	var ms struct{ Messages []store.Message }
	get("/api/zalo/threads/u1/messages", &ms)
	if ids(ms.Messages) != "m1,m2,m3" {
		t.Errorf("messages = %s", ids(ms.Messages))
	}
	get("/api/zalo/threads/u1/messages?limit=1&before_ts=3000", &ms)
	if ids(ms.Messages) != "m2" {
		t.Errorf("page = %s, want m2", ids(ms.Messages))
	}

	// Names arrive in the background, once per customer.
	var th struct{ Threads []store.Thread }
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		get("/api/zalo/threads", &th)
		if len(th.Threads) == 2 && th.Threads[0].DisplayName != "" && th.Threads[1].DisplayName != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("profiles missing: %+v", th.Threads)
		}
	}
	want := store.Thread{UserID: "u1", DisplayName: "Khoa", Avatar: "https://a/1.jpg", LastEventName: "user_send_image", LastTimestamp: 3000}
	if th.Threads[0] != want || th.Threads[1].UserID != "u2" {
		t.Errorf("threads = %+v", th.Threads)
	}
	if n := f.details.Load(); n != 2 {
		t.Errorf("user/detail called %d times, want 2", n)
	}
}

func TestPrivateEndpoints(t *testing.T) {
	for _, path := range []string{"/api/zalo/events", "/api/zalo/threads", "/api/zalo/threads/u1/messages"} {
		open, keyed := newFixture(t, "", ""), newFixture(t, "", "key")
		wantStatus(t, open.do("GET", path, ""), http.StatusOK)
		wantStatus(t, open.do("GET", path, "", "Host", "zalo.example.com"), http.StatusServiceUnavailable)
		wantStatus(t, open.do("GET", path, "", "X-Forwarded-For", "1.2.3.4"), http.StatusServiceUnavailable)
		wantStatus(t, keyed.do("GET", path, ""), http.StatusUnauthorized)
		wantStatus(t, keyed.do("GET", path, "", "X-API-Key", "bad"), http.StatusUnauthorized)
		wantStatus(t, keyed.do("GET", path, "", "X-API-Key", "key", "Host", "zalo.example.com"), http.StatusOK)
	}
}

func TestCORS(t *testing.T) {
	f := newFixture(t, "", "key")
	for _, origin := range []string{"https://admin.patsoft.io.vn", "http://localhost:5173"} {
		w := f.do("OPTIONS", "/api/zalo/events", "", "Origin", origin, "Access-Control-Request-Method", "GET")
		wantStatus(t, w, http.StatusNoContent)
		if w.Header().Get("Access-Control-Allow-Origin") != origin {
			t.Errorf("origin %s was not allowed", origin)
		}
		w = f.do("POST", "/jsonrpc", "{}", "Origin", origin)
		if got := w.Header().Values("Access-Control-Allow-Origin"); len(got) != 1 || got[0] != origin {
			t.Errorf("proxied Allow-Origin = %v, want only %s", got, origin)
		}
	}
	for _, origin := range []string{"https://evil.test", "http://localhost.evil.test", "null"} {
		wantStatus(t, f.do("POST", "/jsonrpc", "{}", "Origin", origin), http.StatusForbidden)
	}
}

func TestZaloProxy(t *testing.T) {
	f := newFixture(t, "", "")
	w := f.do("POST", "/zalo-proxy", `{"path":"/v2.0/oa/conversation?data={\"offset\":0, \"count\":10}","accessToken":"tok"}`)
	wantStatus(t, w, http.StatusOK)
	r := f.upstream.Load()
	if r.Method != "GET" || r.URL.Path != "/v2.0/oa/conversation" || r.URL.Query().Get("data") != `{"offset":0, "count":10}` || r.Header.Get("access_token") != "tok" {
		t.Errorf("upstream got %s %s", r.Method, r.URL)
	}
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("response headers = %v", w.Header())
	}
	wantStatus(t, f.do("POST", "/zalo-proxy", `{"path":"/teapot","accessToken":"tok"}`), http.StatusTeapot)
	// Already encoded queries are not encoded twice.
	f.do("POST", "/zalo-proxy", `{"path":"/x?data=%7B%22a%22%3A1%7D","accessToken":"tok"}`)
	if got := f.upstream.Load().URL.Query().Get("data"); got != `{"a":1}` {
		t.Errorf("data = %s", got)
	}

	f.upstream.Store(nil)
	for _, bad := range []string{`{bad`, `{"path":"v2.0","accessToken":"t"}`, `{"path":"https://evil.test/","accessToken":"t"}`,
		`{"path":"@evil.test/","accessToken":"t"}`, `{"path":"/x","accessToken":" "}`} {
		wantStatus(t, f.do("POST", "/zalo-proxy", bad), http.StatusBadRequest)
	}
	if f.upstream.Load() != nil {
		t.Error("an invalid request reached the upstream")
	}
}

func TestZaloAPI(t *testing.T) {
	f := newFixture(t, "", "")
	body := `{"recipient":{"user_id":"u1"},"message":{"text":"Dạ"}}`
	wantStatus(t, f.do("POST", "/zalo-api/v3.0/oa/message/cs?a=1", body, "Content-Type", "application/json",
		"Authorization", "Bearer tok", "Cookie", "private=1", "X-API-Key", "private"), http.StatusOK)
	r := f.upstream.Load()
	if r.Method != "POST" || r.URL.String() != "/v3.0/oa/message/cs?a=1" || f.body.Load() != body ||
		r.Header.Get("access_token") != "tok" || r.Header.Get("Content-Type") != "application/json" {
		t.Errorf("upstream got %s %s %v", r.Method, r.URL, r.Header)
	}
	for _, name := range []string{"Authorization", "Cookie", "X-API-Key"} {
		if r.Header.Get(name) != "" {
			t.Errorf("%s leaked to the upstream", name)
		}
	}
	f.do("GET", "/zalo-api/x", "", "access_token", "own", "Authorization", "Bearer other")
	if got := f.upstream.Load().Header.Get("access_token"); got != "own" {
		t.Errorf("access_token = %q, want own", got)
	}
}

func TestBackendTokenNeedsAPIKey(t *testing.T) {
	sent := func(f *fixture) string { return f.upstream.Load().Header.Get("access_token") }
	open, keyed := newFixture(t, "", ""), newFixture(t, "", "key")
	open.do("GET", "/zalo-api/x", "", "X-API-Key", "")
	if got := sent(open); got != "" {
		t.Errorf("without API_KEY the backend lent %q", got)
	}
	keyed.do("GET", "/zalo-api/x", "", "X-API-Key", "bad")
	if got := sent(keyed); got != "" {
		t.Errorf("a wrong key was lent %q", got)
	}
	wantStatus(t, keyed.do("POST", "/zalo-proxy", `{"path":"/x"}`, "X-API-Key", "bad"), http.StatusBadRequest)

	keyed.do("GET", "/zalo-api/x", "", "X-API-Key", "key")
	if got := sent(keyed); got != "env-token" {
		t.Errorf("access_token = %q, want env-token", got)
	}
	keyed.do("GET", "/zalo-api/x", "", "X-API-Key", "key", "access_token", "own")
	if got := sent(keyed); got != "own" {
		t.Errorf("access_token = %q, want own", got)
	}
	wantStatus(t, keyed.do("POST", "/zalo-proxy", `{"path":"/x"}`, "X-API-Key", "key"), http.StatusOK)
	if got := sent(keyed); got != "env-token" {
		t.Errorf("access_token = %q, want env-token", got)
	}
}

func TestOAuthSavesNewestToken(t *testing.T) {
	f := newFixture(t, "", "")
	ctx := context.Background()
	refresh := func(app, reply string) {
		t.Helper()
		f.reply.Store(reply)
		body := "refresh_token=old&app_id=" + app + "&grant_type=refresh_token"
		w := f.do("POST", "/zalo-oauth/v4/oa/access_token", body, "secret_key", "sk", "Content-Type", "application/x-www-form-urlencoded")
		wantStatus(t, w, http.StatusOK)
		r := f.upstream.Load()
		if w.Body.String() != reply || f.body.Load() != body || r.URL.Path != "/v4/oa/access_token" || r.Header.Get("secret_key") != "sk" {
			t.Errorf("not forwarded unchanged: %s %v %s", r.URL, r.Header, w.Body)
		}
	}
	current := func(tokens *zalo.Tokens, want string) {
		t.Helper()
		if got, err := tokens.Current(ctx); err != nil || got != want {
			t.Errorf("current token = %q, %v; want %q", got, err, want)
		}
	}

	refresh("other-app", `{"access_token":"foreign","refresh_token":"r","expires_in":"90000"}`)
	refresh(appID, `{"error":-14014,"error_name":"Invalid refresh token"}`)
	current(f.tokens, "env-token")

	refresh(appID, `{"access_token":"a1","refresh_token":"r1","expires_in":"90000"}`)
	refresh(appID, `{"access_token":"a2","refresh_token":"r2","expires_in":90000}`)
	current(f.tokens, "a2")
	if saved, _ := f.store.Token(ctx); saved.RefreshToken != "r2" {
		t.Errorf("refresh token = %q, want r2", saved.RefreshToken)
	}
	current(zalo.NewTokens("newer-env-token", "", f.store), "newer-env-token")

	if err := f.tokens.Save(ctx, zalo.Pair{Access: "expired", Refresh: "r3", ExpiresIn: -time.Second}); err != nil {
		t.Fatal(err)
	}
	current(f.tokens, "env-token")
}

func TestOdooProxy(t *testing.T) {
	f := newFixture(t, "", "")
	body := `{"jsonrpc":"2.0","method":"call"}`
	wantStatus(t, f.do("POST", "/jsonrpc", body, "Content-Type", "application/json"), http.StatusOK)
	if r := f.upstream.Load(); r.URL.Path != "/jsonrpc" || f.body.Load() != body {
		t.Errorf("upstream got %s", r.URL)
	}
	wantStatus(t, f.do("GET", "/jsonrpc", ""), http.StatusMethodNotAllowed)
	wantStatus(t, f.do("POST", "/jsonrpc", strings.Repeat(" ", 20<<20+1)), http.StatusRequestEntityTooLarge)
}

func TestMessagesSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a b?.db")
	ctx := context.Background()
	for i, wantNew := range []bool{true, false} {
		st, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		isNew, err := st.SaveMessage(ctx, "m1", "u1", store.Message{Attachments: json.RawMessage("[]")})
		if err != nil || isNew != wantNew {
			t.Errorf("open %d: new = %v, %v", i, isNew, err)
		}
		st.Close()
	}
}

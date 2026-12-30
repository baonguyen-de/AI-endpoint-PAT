package zalo

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"ai-endpoint-pat/internal/store"
)

// fakeOAuth accepts each refresh token once, like Zalo.
type fakeOAuth struct {
	*httptest.Server
	mu        sync.Mutex
	valid     string
	calls     int
	expiresIn int
	down      bool
}

func newFakeOAuth(t *testing.T, valid string) *fakeOAuth {
	f := &fakeOAuth{valid: valid, expiresIn: 90000}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls++
		if f.down {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/v4/oa/access_token" || r.Header.Get("secret_key") != "sk" ||
			r.FormValue("app_id") != "app" || r.FormValue("grant_type") != "refresh_token" || r.FormValue("refresh_token") != f.valid {
			io.WriteString(w, `{"error":-14014,"error_name":"Invalid refresh token"}`)
			return
		}
		f.valid = fmt.Sprintf("refresh-%d", f.calls)
		fmt.Fprintf(w, `{"access_token":"access-%d","refresh_token":%q,"expires_in":"%d"}`, f.calls, f.valid, f.expiresIn)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeOAuth) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func openStore(t *testing.T, path string) *store.Store {
	t.Helper()
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func refresherFor(f *fakeOAuth, tokens *Tokens) *Refresher {
	return NewRefresher(f.URL, "app", "sk", tokens, 5*time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func wantCurrent(t *testing.T, tokens *Tokens, want string) {
	t.Helper()
	if got, err := tokens.Current(context.Background()); err != nil || got != want {
		t.Fatalf("current token = %q, %v; want %q", got, err, want)
	}
}

func TestRefreshRotatesAndSurvivesRestart(t *testing.T) {
	f := newFakeOAuth(t, "first")
	path := filepath.Join(t.TempDir(), "t.db")
	st := openStore(t, path)
	tokens := NewTokens("env", "first", st)
	r := refresherFor(f, tokens)

	for range 2 { // The second check finds a fresh token and must not call Zalo.
		if err := r.check(); err != nil {
			t.Fatal(err)
		}
	}
	if f.count() != 1 {
		t.Fatalf("%d refreshes, want 1", f.count())
	}
	wantCurrent(t, tokens, "access-1")

	// After a restart .env still holds the spent token; the saved one must be used.
	st.Close()
	st = openStore(t, path)
	tokens = NewTokens("env", "first", st)
	wantCurrent(t, tokens, "access-1")
	nearExpiry := Pair{Access: "access-1", Refresh: "refresh-1", ExpiresIn: refreshBefore - time.Minute}
	if err := tokens.Save(context.Background(), nearExpiry); err != nil {
		t.Fatal(err)
	}
	if err := refresherFor(f, tokens).check(); err != nil {
		t.Fatal(err)
	}
	wantCurrent(t, tokens, "access-2")

	// Changing only the .env access token does not discard the working pair,
	// but a new .env refresh token replaces it.
	wantCurrent(t, NewTokens("env2", "first", st), "access-2")
	f.mu.Lock()
	f.valid = "reissued"
	f.mu.Unlock()
	tokens = NewTokens("env", "reissued", st)
	wantCurrent(t, tokens, "env")
	if err := refresherFor(f, tokens).check(); err != nil {
		t.Fatal(err)
	}
	wantCurrent(t, tokens, "access-3")
}

func TestRefreshFailureKeepsOldToken(t *testing.T) {
	f := newFakeOAuth(t, "good")
	tokens := NewTokens("env", "bad", openStore(t, filepath.Join(t.TempDir(), "t.db")))
	r := refresherFor(f, tokens)
	if err := r.check(); err == nil {
		t.Fatal("want an error for a rejected refresh token")
	}
	f.down = true
	if err := r.check(); err == nil {
		t.Fatal("want an error when Zalo is down")
	}
	wantCurrent(t, tokens, "env")
}

func TestNewPairIsNotLostWhenSavingFails(t *testing.T) {
	f := newFakeOAuth(t, "first")
	path := filepath.Join(t.TempDir(), "t.db")
	st := openStore(t, path)
	tokens := NewTokens("", "first", st)
	r := refresherFor(f, tokens)

	pair, err := r.request(context.Background(), "first")
	if err != nil {
		t.Fatal(err)
	}
	r.unsaved = &pair
	st.Close()
	if err := r.check(); err == nil {
		t.Fatal("want an error while the database is closed")
	}
	tokens.store = openStore(t, path)
	if err := r.check(); err != nil {
		t.Fatal(err)
	}
	if f.count() != 1 {
		t.Errorf("%d refreshes, want 1", f.count())
	}
	wantCurrent(t, tokens, "access-1")
}

func TestStartRetriesUntilZaloIsBack(t *testing.T) {
	f := newFakeOAuth(t, "first")
	f.down = true
	tokens := NewTokens("", "first", openStore(t, filepath.Join(t.TempDir(), "t.db")))
	r := refresherFor(f, tokens)
	r.interval = 2 * time.Millisecond
	r.Start()
	defer r.Close()
	wait := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for " + what)
			}
		}
	}
	wait("a failed attempt", func() bool { return f.count() > 0 })
	f.mu.Lock()
	f.down = false
	f.mu.Unlock()
	wait("the new token", func() bool { _, err := tokens.Current(context.Background()); return err == nil })
}

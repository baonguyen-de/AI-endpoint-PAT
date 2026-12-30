// Package api wires all routes and serves stored chats to the frontend.
package api

import (
	"encoding/json"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"ai-endpoint-pat/internal/access"
	"ai-endpoint-pat/internal/proxy"
	"ai-endpoint-pat/internal/store"
)

type Config struct {
	Store          *store.Store
	Webhook        http.Handler
	Proxy          *proxy.Proxy
	APIKey         string
	AllowedOrigins []string
	Logger         *slog.Logger
}

type server struct{ Config }

// New returns the HTTP handler for every endpoint.
func New(cfg Config) http.Handler {
	s := &server{cfg}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.health)
	mux.Handle("POST /webhook/zalo", cfg.Webhook)

	mux.HandleFunc("GET /api/zalo/events", s.private(s.events))
	mux.HandleFunc("GET /api/zalo/threads", s.private(s.threads))
	mux.HandleFunc("GET /api/zalo/threads/{user_id}/messages", s.private(s.threadMessages))

	mux.HandleFunc("POST /zalo-proxy", cfg.Proxy.ZaloProxy)
	mux.HandleFunc("/zalo-api/", cfg.Proxy.ZaloAPI)
	mux.HandleFunc("/zalo-oauth/", cfg.Proxy.ZaloOAuth)
	mux.HandleFunc("POST /jsonrpc", cfg.Proxy.Odoo)
	return s.log(s.cors(mux))
}

func (s *server) health(w http.ResponseWriter, r *http.Request) {
	n, err := s.Store.CountMessages(r.Context())
	if err != nil {
		s.storageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "service": "paia-webhook", "events_buffered": n})
}

func (s *server) events(w http.ResponseWriter, r *http.Request) {
	since, ok := intParam(w, r, "since_ts", 0, math.MaxInt64)
	if !ok {
		return
	}
	events, err := s.Store.MessagesSince(r.Context(), since, 1000)
	if err != nil {
		s.storageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *server) threads(w http.ResponseWriter, r *http.Request) {
	limit, ok := intParam(w, r, "limit", 50, 200)
	if !ok {
		return
	}
	threads, err := s.Store.Threads(r.Context(), int(limit))
	if err != nil {
		s.storageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"threads": threads})
}

func (s *server) threadMessages(w http.ResponseWriter, r *http.Request) {
	limit, ok := intParam(w, r, "limit", 50, 200)
	if !ok {
		return
	}
	before, ok := intParam(w, r, "before_ts", math.MaxInt64, math.MaxInt64)
	if !ok {
		return
	}
	msgs, err := s.Store.UserMessages(r.Context(), r.PathValue("user_id"), before, int(limit))
	if err != nil {
		s.storageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": msgs})
}

// intParam reads a non-negative integer, capped at max.
func intParam(w http.ResponseWriter, r *http.Request, name string, def, max int64) (int64, bool) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return def, true
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		writeError(w, http.StatusBadRequest, "INVALID_PARAMETER", name+" must be a non-negative integer")
		return 0, false
	}
	return min(n, max), true
}

// private protects customer conversations: X-API-Key must match API_KEY.
// Without API_KEY, only direct requests from this machine are allowed.
func (s *server) private(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.APIKey == "" {
			if !access.DirectLocal(r) {
				writeError(w, http.StatusServiceUnavailable, "API_KEY_NOT_CONFIGURED", "set API_KEY to allow remote access")
				return
			}
		} else if !access.ValidKey(r, s.APIKey) {
			writeError(w, http.StatusUnauthorized, "INVALID_API_KEY", "missing or wrong X-API-Key header")
			return
		}
		next(w, r)
	}
}

// cors answers preflights and refuses browser requests from unknown sites.
// Requests without an Origin header (Zalo, Bruno, curl) are not affected.
func (s *server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		if origin := r.Header.Get("Origin"); origin != "" {
			if !s.originAllowed(origin) {
				writeError(w, http.StatusForbidden, "ORIGIN_NOT_ALLOWED", "this origin is not allowed")
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, access_token, secret_key, X-API-Key")
				w.Header().Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) originAllowed(origin string) bool {
	if slices.Contains(s.AllowedOrigins, origin) {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && u.Scheme == "http" && u.Hostname() == "localhost"
}

func (s *server) storageError(w http.ResponseWriter, err error) {
	s.Logger.Error("database query failed", "error", err)
	writeError(w, http.StatusInternalServerError, "STORAGE_ERROR", "could not read stored data")
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// log records only method and path; queries, headers and bodies may hold secrets.
func (s *server) log(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start, path := time.Now(), r.URL.Path
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.Logger.Info("http request", "method", r.Method, "path", path, "status", rec.status, "duration_ms", time.Since(start).Milliseconds())
	})
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"code": code, "message": message})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

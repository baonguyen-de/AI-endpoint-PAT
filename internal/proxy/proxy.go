// Package proxy forwards frontend calls to Zalo OA, Zalo OAuth and Odoo.
// Callers supply their own credentials. The backend lends its own Zalo token only
// to callers accepted by Config.BackendToken.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"ai-endpoint-pat/internal/zalo"
)

const (
	maxBodyBytes  = 20 << 20 // 20 MiB, enough for file uploads
	maxTokenBytes = 1 << 20
	oauthPath     = "/v4/oa/access_token"
)

// TokenSaver keeps the newest token pair. Zalo refresh tokens work only once.
type TokenSaver interface {
	Save(ctx context.Context, pair zalo.Pair) error
}

type Config struct {
	ZaloAPIURL   string
	ZaloOAuthURL string
	OdooURL      string // full JSON-RPC URL; empty disables /jsonrpc
	Timeout      time.Duration
	AppID        string // token pairs are saved only for this app; empty disables saving
	Tokens       TokenSaver
	// BackendToken returns the backend's access token if r may use it, or "".
	BackendToken func(r *http.Request) string
	Logger       *slog.Logger
}

type Proxy struct {
	cfg    Config
	api    http.Handler
	oauth  http.Handler
	odoo   http.Handler
	logger *slog.Logger
}

func New(cfg Config) (*Proxy, error) {
	p := &Proxy{cfg: cfg, logger: cfg.Logger}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = cfg.Timeout
	transport.DisableCompression = true

	build := func(raw string, headers []string, modify func(*http.Response) error) (*httputil.ReverseProxy, *url.URL, error) {
		target, err := url.Parse(raw)
		if err != nil || target.Host == "" || (target.Scheme != "http" && target.Scheme != "https") {
			return nil, nil, fmt.Errorf("invalid upstream URL %q", raw)
		}
		return &httputil.ReverseProxy{
			Transport: transport,
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.Out.URL.Scheme, pr.Out.URL.Host, pr.Out.Host = target.Scheme, target.Host, ""
				pr.Out.URL.RawQuery = pr.In.URL.RawQuery
				pr.Out.Header = http.Header{}
				for _, name := range headers {
					if v := pr.In.Header.Get(name); v != "" {
						pr.Out.Header.Set(name, v)
					}
				}
			},
			ModifyResponse: func(resp *http.Response) error {
				// CORS is decided by this server, and upstream cookies are not ours to set.
				for name := range resp.Header {
					if strings.HasPrefix(name, "Access-Control-") || name == "Set-Cookie" {
						delete(resp.Header, name)
					}
				}
				if modify != nil {
					return modify(resp)
				}
				return nil
			},
			ErrorHandler: p.upstreamError,
		}, target, nil
	}

	api, _, err := build(cfg.ZaloAPIURL, []string{"Content-Type", "access_token"}, nil)
	if err != nil {
		return nil, err
	}
	oauth, _, err := build(cfg.ZaloOAuthURL, []string{"Content-Type", "secret_key"}, p.captureToken)
	if err != nil {
		return nil, err
	}
	p.api = http.StripPrefix("/zalo-api", api)
	p.oauth = http.StripPrefix("/zalo-oauth", oauth)
	if cfg.OdooURL == "" {
		p.odoo = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeError(w, http.StatusServiceUnavailable, "ODOO_NOT_CONFIGURED", "set ODOO_JSONRPC_URL to use /jsonrpc")
		})
		return p, nil
	}
	odoo, odooURL, err := build(cfg.OdooURL, []string{"Content-Type"}, nil)
	if err != nil {
		return nil, err
	}
	p.odoo = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.Clone(r.Context())
		r.URL.Path, r.URL.RawPath = odooURL.Path, odooURL.RawPath
		odoo.ServeHTTP(w, r)
	})
	return p, nil
}

// ZaloAPI serves /zalo-api/{path}.
func (p *Proxy) ZaloAPI(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("access_token") == "" {
		if scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " "); ok && strings.EqualFold(scheme, "Bearer") {
			r.Header.Set("access_token", strings.TrimSpace(token))
		} else if token := p.cfg.BackendToken(r); token != "" {
			r.Header.Set("access_token", token)
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	p.api.ServeHTTP(w, r)
}

// ZaloProxy serves POST /zalo-proxy, which turns a JSON body into a GET request to Zalo.
func (p *Proxy) ZaloProxy(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Path        string `json:"path"`
		AccessToken string `json:"accessToken"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "request body must be JSON with path and accessToken")
		return
	}
	if !strings.HasPrefix(in.Path, "/") {
		writeError(w, http.StatusBadRequest, "INVALID_PATH", "path must start with /")
		return
	}
	token := strings.TrimSpace(in.AccessToken)
	if token == "" {
		token = p.cfg.BackendToken(r)
	}
	if token == "" {
		writeError(w, http.StatusBadRequest, "MISSING_ACCESS_TOKEN", "accessToken is required")
		return
	}
	path, query, _ := strings.Cut(in.Path, "?")
	out, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://proxy/zalo-api"+path, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_PATH", "path is not a valid URL path")
		return
	}
	out.URL.RawQuery = escapeQuery(query)
	out.Header.Set("access_token", token)
	p.api.ServeHTTP(w, out)
}

// escapeQuery encodes characters such as { " and spaces that are not allowed in a URL,
// because callers may send data={"offset":0} as is. Existing %XX escapes are kept.
func escapeQuery(q string) string {
	var b strings.Builder
	for i := 0; i < len(q); i++ {
		if c := q[i]; c <= ' ' || c >= 0x7f || strings.IndexByte("\"#<>\\^`{|}", c) >= 0 {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

type appIDKey struct{}

// ZaloOAuth serves /zalo-oauth/{path}.
func (p *Proxy) ZaloOAuth(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxTokenBytes)
	if r.Method == http.MethodPost && r.URL.Path == "/zalo-oauth"+oauthPath {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			p.upstreamError(w, r, err)
			return
		}
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		if form, err := url.ParseQuery(string(body)); err == nil {
			r = r.WithContext(context.WithValue(r.Context(), appIDKey{}, form.Get("app_id")))
		}
	}
	p.oauth.ServeHTTP(w, r)
}

// captureToken saves the pair returned by a successful refresh for our own app.
func (p *Proxy) captureToken(resp *http.Response) error {
	appID, _ := resp.Request.Context().Value(appIDKey{}).(string)
	if p.cfg.AppID == "" || appID != p.cfg.AppID || resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenBytes))
	resp.Body.Close()
	if err != nil {
		return err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))

	pair, err := zalo.ParsePair(body)
	if err != nil {
		return nil // Not a token pair, for example an error; the caller still receives it.
	}
	// The refresh token is already spent, so save even if the client has gone away.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(resp.Request.Context()), 5*time.Second)
	defer cancel()
	if err := p.cfg.Tokens.Save(ctx, pair); err != nil {
		p.logger.Error("refreshed OA token not saved", "error", err)
	} else {
		p.logger.Info("refreshed OA token saved")
	}
	return nil
}

// Odoo serves POST /jsonrpc.
func (p *Proxy) Odoo(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	p.odoo.ServeHTTP(w, r)
}

func (p *Proxy) upstreamError(w http.ResponseWriter, r *http.Request, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "request body is too large")
		return
	}
	p.logger.Error("proxy request failed", "host", r.URL.Host, "error", err)
	writeError(w, http.StatusBadGateway, "UPSTREAM_ERROR", "could not reach the upstream server")
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "message": message})
}

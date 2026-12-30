package config

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultPort           = "8080"
	defaultZaloBaseURL    = "https://openapi.zalo.me"
	defaultZaloOAuthURL   = "https://oauth.zaloapp.com"
	defaultAllowedOrigins = "https://admin.patsoft.io.vn"
	defaultDatabasePath   = "data/paia.db"
	defaultHTTPTimeout    = 15
)

// Config holds the runtime configuration. .env.example describes each setting.
type Config struct {
	Port            string
	DatabasePath    string
	APIKey          string
	AllowedOrigins  []string
	ZaloAppID       string
	ZaloOASecret    string
	ZaloAccessToken string
	// ZaloRefreshToken and ZaloAppSecret turn on automatic token refresh.
	ZaloRefreshToken string
	ZaloAppSecret    string
	ZaloBaseURL      string
	ZaloOAuthURL     string
	OdooURL          string
	HTTPTimeout      time.Duration
}

// LoadDotEnv loads environment variables from a .env file if it exists.
// Existing process environment variables take precedence and are not overwritten.
func LoadDotEnv(path string) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}

		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}

		key := strings.TrimSpace(line[:idx])
		if key == "" {
			continue
		}

		val := strings.TrimSpace(line[idx+1:])
		if len(val) >= 2 {
			first, last := val[0], val[len(val)-1]
			if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
				val = val[1 : len(val)-1]
			}
		}

		if _, exists := os.LookupEnv(key); !exists {
			if err := os.Setenv(key, val); err != nil {
				return err
			}
		}
	}

	return scanner.Err()
}

// Load reads .env (if present) and returns the application Config with defaults.
func Load() Config {
	_ = LoadDotEnv(".env")

	timeoutSeconds, err := strconv.Atoi(env("ZALO_HTTP_TIMEOUT_SECONDS", ""))
	if err != nil || timeoutSeconds <= 0 {
		timeoutSeconds = defaultHTTPTimeout
	}
	var origins []string
	for _, o := range strings.Split(env("CORS_ALLOWED_ORIGINS", defaultAllowedOrigins), ",") {
		if o = strings.TrimRight(strings.TrimSpace(o), "/"); o != "" {
			origins = append(origins, o)
		}
	}

	return Config{
		Port:           env("PORT", defaultPort),
		DatabasePath:   env("DATABASE_PATH", defaultDatabasePath),
		APIKey:         env("API_KEY", ""),
		AllowedOrigins: origins,
		ZaloAppID:      env("ZALO_APP_ID", ""),
		// ZALO_OA_SECRET_KEY is the name used before the PAIA spec.
		ZaloOASecret:     env("ZALO_OA_SECRET", env("ZALO_OA_SECRET_KEY", "")),
		ZaloAccessToken:  env("ZALO_OA_ACCESS_TOKEN", ""),
		ZaloRefreshToken: env("ZALO_OA_REFRESH_TOKEN", ""),
		ZaloAppSecret:    env("ZALO_APP_SECRET", ""),
		ZaloBaseURL:      strings.TrimRight(env("ZALO_OA_BASE_URL", defaultZaloBaseURL), "/"),
		ZaloOAuthURL:     strings.TrimRight(env("ZALO_OAUTH_BASE_URL", defaultZaloOAuthURL), "/"),
		OdooURL:          env("ODOO_JSONRPC_URL", ""),
		HTTPTimeout:      time.Duration(timeoutSeconds) * time.Second,
	}
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

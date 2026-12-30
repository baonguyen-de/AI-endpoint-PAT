package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func unsetForTest(t *testing.T, key string) {
	t.Helper()
	prev, existed := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("unset %s: %v", key, err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv(key, prev)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

func TestLoadDotEnv(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")

	content := `
# Comment line
   
PLAIN_KEY=hello_world
DOUBLE_QUOTED="quoted value"
SINGLE_QUOTED='single value'
export EXPORTED_KEY=from_export
EXISTING_KEY=from_dotenv
INVALID_LINE_NO_EQUALS
=missing_key
EMPTY_VAL=
`
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp .env: %v", err)
	}

	keys := []string{"PLAIN_KEY", "DOUBLE_QUOTED", "SINGLE_QUOTED", "EXPORTED_KEY", "EMPTY_VAL"}
	for _, k := range keys {
		unsetForTest(t, k)
	}
	t.Setenv("EXISTING_KEY", "from_env")

	if err := LoadDotEnv(envPath); err != nil {
		t.Fatalf("LoadDotEnv returned error: %v", err)
	}

	cases := map[string]string{
		"PLAIN_KEY":     "hello_world",
		"DOUBLE_QUOTED": "quoted value",
		"SINGLE_QUOTED": "single value",
		"EXPORTED_KEY":  "from_export",
		"EXISTING_KEY":  "from_env",
		"EMPTY_VAL":     "",
	}

	for k, want := range cases {
		if got := os.Getenv(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

func TestLoadDotEnvMissingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.env")
	if err := LoadDotEnv(missing); err != nil {
		t.Fatalf("expected nil for missing file, got: %v", err)
	}
}

func TestLoad(t *testing.T) {
	t.Chdir(t.TempDir()) // A local .env must not affect the test.
	for _, k := range []string{"PORT", "DATABASE_PATH", "API_KEY", "CORS_ALLOWED_ORIGINS", "ZALO_APP_ID", "ZALO_OA_SECRET",
		"ZALO_OA_SECRET_KEY", "ZALO_OA_ACCESS_TOKEN", "ZALO_OA_REFRESH_TOKEN", "ZALO_APP_SECRET", "ZALO_OA_BASE_URL", "ZALO_OAUTH_BASE_URL", "ODOO_JSONRPC_URL", "ZALO_HTTP_TIMEOUT_SECONDS"} {
		unsetForTest(t, k)
	}

	want := Config{
		Port: "8080", DatabasePath: "data/paia.db", AllowedOrigins: []string{"https://admin.patsoft.io.vn"},
		ZaloBaseURL: "https://openapi.zalo.me", ZaloOAuthURL: "https://oauth.zaloapp.com",
		HTTPTimeout: 15 * time.Second,
	}
	if got := Load(); !reflect.DeepEqual(got, want) {
		t.Errorf("defaults = %+v, want %+v", got, want)
	}

	t.Setenv("PORT", "9090")
	t.Setenv("API_KEY", " key ")
	t.Setenv("CORS_ALLOWED_ORIGINS", "https://a.test/, https://b.test")
	t.Setenv("ZALO_OA_SECRET_KEY", "old-name")
	t.Setenv("ZALO_OA_REFRESH_TOKEN", "refresh")
	t.Setenv("ZALO_APP_SECRET", "app-secret")
	t.Setenv("ODOO_JSONRPC_URL", "https://odoo.test/jsonrpc")
	want.OdooURL = "https://odoo.test/jsonrpc"
	want.ZaloRefreshToken, want.ZaloAppSecret = "refresh", "app-secret"
	t.Setenv("ZALO_OA_BASE_URL", "https://zalo.test/")
	t.Setenv("ZALO_HTTP_TIMEOUT_SECONDS", "30")
	want.Port, want.APIKey, want.ZaloOASecret = "9090", "key", "old-name"
	want.AllowedOrigins = []string{"https://a.test", "https://b.test"}
	want.ZaloBaseURL, want.HTTPTimeout = "https://zalo.test", 30*time.Second
	if got := Load(); !reflect.DeepEqual(got, want) {
		t.Errorf("overrides = %+v, want %+v", got, want)
	}

	t.Setenv("ZALO_OA_SECRET", "new-name")
	if got := Load().ZaloOASecret; got != "new-name" {
		t.Errorf("ZaloOASecret = %q, want new-name", got)
	}
}

package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"ai-endpoint-pat/internal/access"
	"ai-endpoint-pat/internal/api"
	"ai-endpoint-pat/internal/config"
	"ai-endpoint-pat/internal/proxy"
	"ai-endpoint-pat/internal/store"
	"ai-endpoint-pat/internal/webhook"
	"ai-endpoint-pat/internal/zalo"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(logger); err != nil {
		logger.Error("server failed", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg := config.Load()
	if cfg.ZaloOASecret == "" {
		logger.Warn("ZALO_OA_SECRET is empty; the webhook accepts only unsigned test requests from this machine")
	}
	if cfg.APIKey == "" {
		logger.Warn("API_KEY is empty; /api/zalo/* is available only from this machine")
	}

	st, err := store.Open(cfg.DatabasePath)
	if err != nil {
		return err
	}
	defer st.Close()

	tokens := zalo.NewTokens(cfg.ZaloAccessToken, cfg.ZaloRefreshToken, st)
	backendToken := func(r *http.Request) string {
		if !access.ValidKey(r, cfg.APIKey) {
			return ""
		}
		token, err := tokens.Current(r.Context())
		if err != nil {
			logger.Error("backend OA token unavailable", "error", err)
		}
		return token
	}
	profiles := webhook.NewProfiles(zalo.NewClient(cfg.ZaloBaseURL, tokens, cfg.HTTPTimeout), st, logger)
	defer profiles.Close()

	px, err := proxy.New(proxy.Config{
		ZaloAPIURL:   cfg.ZaloBaseURL,
		ZaloOAuthURL: cfg.ZaloOAuthURL,
		OdooURL:      cfg.OdooURL,
		Timeout:      cfg.HTTPTimeout,
		AppID:        cfg.ZaloAppID,
		Tokens:       tokens,
		BackendToken: backendToken,
		Logger:       logger,
	})
	if err != nil {
		return err
	}

	switch {
	case cfg.ZaloRefreshToken == "":
		logger.Info("automatic OA token refresh is off; set ZALO_OA_REFRESH_TOKEN to turn it on")
	case cfg.ZaloAppID == "" || cfg.ZaloAppSecret == "":
		return errors.New("ZALO_OA_REFRESH_TOKEN also needs ZALO_APP_ID and ZALO_APP_SECRET")
	default:
		refresher := zalo.NewRefresher(cfg.ZaloOAuthURL, cfg.ZaloAppID, cfg.ZaloAppSecret, tokens, cfg.HTTPTimeout, logger)
		refresher.Start()
		defer refresher.Close()
	}

	srv := &http.Server{
		Addr: ":" + cfg.Port,
		Handler: api.New(api.Config{
			Store:          st,
			Webhook:        webhook.NewHandler(cfg.ZaloAppID, cfg.ZaloOASecret, st, profiles, logger),
			Proxy:          px,
			APIKey:         cfg.APIKey,
			AllowedOrigins: cfg.AllowedOrigins,
			Logger:         logger,
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      cfg.HTTPTimeout + 45*time.Second, // reading the body, then waiting for the upstream
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	failed := make(chan error, 1)
	go func() {
		logger.Info("starting server", "port", cfg.Port)
		if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			failed <- err
		}
	}()

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	logger.Info("shutting down server")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}

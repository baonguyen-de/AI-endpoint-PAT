package zalo

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	refreshBefore = time.Hour
	checkInterval = time.Minute
	maxRetryDelay = 30 * time.Minute
)

// Refresher renews the OA access token before it expires. Each refresh token works
// only once, so no other program may refresh the same token pair.
type Refresher struct {
	oauthURL, appID, appSecret string
	tokens                     *Tokens
	http                       *http.Client
	logger                     *slog.Logger
	interval                   time.Duration

	unsaved *Pair // received from Zalo but not yet written to the database
	cancel  context.CancelFunc
	done    chan struct{}
}

func NewRefresher(oauthURL, appID, appSecret string, tokens *Tokens, timeout time.Duration, logger *slog.Logger) *Refresher {
	return &Refresher{
		oauthURL: oauthURL, appID: appID, appSecret: appSecret, tokens: tokens, logger: logger, interval: checkInterval,
		http: &http.Client{
			Timeout: timeout,
			// Never carry the secret_key header to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// Start checks the token now and then every minute. Polling the wall clock, rather than
// sleeping until the expiry, keeps this correct after the computer has been suspended.
func (r *Refresher) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel, r.done = cancel, make(chan struct{})
	go func() {
		defer close(r.done)
		ticker := time.NewTicker(r.interval)
		defer ticker.Stop()
		var retryAt time.Time
		delay := r.interval
		for {
			if !time.Now().Before(retryAt) {
				if err := r.check(); err != nil {
					r.logger.Error("OA token refresh failed", "error", err, "retry_in", delay.String())
					retryAt = time.Now().Add(delay).Round(0) // Round drops the monotonic clock.
					delay = min(delay*2, maxRetryDelay)
				} else {
					retryAt, delay = time.Time{}, r.interval
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

// Close waits for a running refresh: interrupting it could lose the new refresh token.
func (r *Refresher) Close() {
	r.cancel()
	<-r.done
}

func (r *Refresher) check() error {
	ctx := context.Background()
	if r.unsaved == nil {
		refresh, expiresAt, err := r.tokens.refreshState(ctx)
		if err != nil {
			return err
		}
		if time.Until(expiresAt) > refreshBefore {
			return nil
		}
		pair, err := r.request(ctx, refresh)
		if err != nil {
			return err
		}
		r.unsaved = &pair
	}
	if err := r.tokens.Save(ctx, *r.unsaved); err != nil {
		return fmt.Errorf("save new token pair: %w", err)
	}
	r.logger.Info("OA access token refreshed", "valid_for", r.unsaved.ExpiresIn.String())
	r.unsaved = nil
	return nil
}

func (r *Refresher) request(ctx context.Context, refresh string) (Pair, error) {
	form := url.Values{"refresh_token": {refresh}, "app_id": {r.appID}, "grant_type": {"refresh_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.oauthURL+"/v4/oa/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return Pair{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("secret_key", r.appSecret)
	resp, err := r.http.Do(req)
	if err != nil {
		return Pair{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Pair{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return Pair{}, fmt.Errorf("zalo oauth returned http %d", resp.StatusCode)
	}
	return ParsePair(body)
}

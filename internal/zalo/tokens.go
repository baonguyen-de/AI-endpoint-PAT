package zalo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"ai-endpoint-pat/internal/store"
)

// ErrNoToken means that no OA access token is configured or saved.
var ErrNoToken = errors.New("no OA access token available")

// Pair is the result of a successful OAuth refresh.
type Pair struct {
	Access, Refresh string
	ExpiresIn       time.Duration
}

// ParsePair reads an OAuth token response. Zalo reports errors with HTTP 200.
func ParsePair(body []byte) (Pair, error) {
	var out struct {
		AccessToken  string          `json:"access_token"`
		RefreshToken string          `json:"refresh_token"`
		ExpiresIn    json.RawMessage `json:"expires_in"` // a string or a number
		Error        int             `json:"error"`
		ErrorName    string          `json:"error_name"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return Pair{}, errors.New("token response is not valid JSON")
	}
	if out.Error != 0 || out.AccessToken == "" || out.RefreshToken == "" {
		return Pair{}, fmt.Errorf("zalo refused the token request: error %d %s", out.Error, out.ErrorName)
	}
	seconds, err := strconv.Atoi(strings.Trim(string(out.ExpiresIn), `"`))
	if err != nil || seconds <= 0 {
		seconds = 3600 // The refresh token is already replaced, so keep the pair and renew it soon.
	}
	return Pair{Access: out.AccessToken, Refresh: out.RefreshToken, ExpiresIn: time.Duration(seconds) * time.Second}, nil
}

// Tokens chooses between the tokens in .env and the newest pair in the database.
// A saved pair is used until the matching .env value is changed.
type Tokens struct {
	access, refresh string // from .env
	store           *store.Store
}

func NewTokens(access, refresh string, st *store.Store) *Tokens {
	return &Tokens{access: access, refresh: refresh, store: st}
}

func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (t *Tokens) Save(ctx context.Context, p Pair) error {
	return t.store.SaveToken(ctx, store.Token{
		AccessToken:    p.Access,
		RefreshToken:   p.Refresh,
		ExpiresAt:      time.Now().Add(p.ExpiresIn),
		ConfiguredHash: hash(t.access) + ":" + hash(t.refresh),
	})
}

// saved returns the stored pair, or the zero Token if .env has changed since.
func (t *Tokens) saved(ctx context.Context) (store.Token, error) {
	s, err := t.store.Token(ctx)
	if err != nil {
		return store.Token{}, err
	}
	accessHash, refreshHash, _ := strings.Cut(s.ConfiguredHash, ":")
	same := accessHash == hash(t.access)
	if t.refresh != "" {
		same = refreshHash == hash(t.refresh)
	}
	if !same {
		return store.Token{}, nil
	}
	return s, nil
}

// Current returns the access token for the backend's own calls.
func (t *Tokens) Current(ctx context.Context) (string, error) {
	s, err := t.saved(ctx)
	if err != nil {
		return "", err
	}
	if s.AccessToken != "" && time.Now().Before(s.ExpiresAt) {
		return s.AccessToken, nil
	}
	if t.access == "" {
		return "", ErrNoToken
	}
	return t.access, nil
}

// refreshState returns the refresh token to use next and when the access token expires.
func (t *Tokens) refreshState(ctx context.Context) (refresh string, expiresAt time.Time, err error) {
	s, err := t.saved(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	if s.RefreshToken == "" {
		return t.refresh, time.Time{}, nil // The expiry of the .env token is unknown.
	}
	return s.RefreshToken, s.ExpiresAt, nil
}

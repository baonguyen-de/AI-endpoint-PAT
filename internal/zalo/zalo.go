// Package zalo holds the calls that the backend itself makes to Zalo OA.
package zalo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Client calls the Zalo OA OpenAPI.
type Client struct {
	baseURL string
	tokens  *Tokens
	http    *http.Client
}

func NewClient(baseURL string, tokens *Tokens, timeout time.Duration) *Client {
	return &Client{baseURL: baseURL, tokens: tokens, http: &http.Client{
		Timeout: timeout,
		// Never carry the access_token header to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// UserDetail returns a customer's display name and avatar.
func (c *Client) UserDetail(ctx context.Context, userID string) (name, avatar string, err error) {
	token, err := c.tokens.Current(ctx)
	if err != nil {
		return "", "", err
	}
	data, err := json.Marshal(map[string]string{"user_id": userID})
	if err != nil {
		return "", "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.baseURL+"/v3.0/oa/user/detail?data="+url.QueryEscape(string(data)), nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("access_token", token)
	resp, err := c.http.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()

	var out struct {
		Error   int    `json:"error"`
		Message string `json:"message"`
		Data    struct {
			DisplayName string `json:"display_name"`
			Avatar      string `json:"avatar"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return "", "", fmt.Errorf("zalo user/detail: http %d: %w", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK || out.Error != 0 {
		return "", "", fmt.Errorf("zalo user/detail: http %d, error %d: %s", resp.StatusCode, out.Error, out.Message)
	}
	return out.Data.DisplayName, out.Data.Avatar, nil
}

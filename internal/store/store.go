// Package store keeps Zalo messages, customer profiles and the latest OA token in SQLite.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS messages (
	id           INTEGER PRIMARY KEY,
	dedup_key    TEXT NOT NULL UNIQUE,
	user_id      TEXT NOT NULL,
	event_name   TEXT NOT NULL,
	sender_id    TEXT NOT NULL,
	recipient_id TEXT NOT NULL,
	msg_id       TEXT NOT NULL,
	text         TEXT NOT NULL,
	attachments  TEXT NOT NULL,
	ts           INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS messages_ts ON messages (ts);
CREATE INDEX IF NOT EXISTS messages_user_ts ON messages (user_id, ts);
CREATE TABLE IF NOT EXISTS profiles (
	user_id      TEXT PRIMARY KEY,
	display_name TEXT NOT NULL,
	avatar       TEXT NOT NULL,
	updated_at   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oa_token (
	id              INTEGER PRIMARY KEY CHECK (id = 1),
	access_token    TEXT NOT NULL,
	refresh_token   TEXT NOT NULL,
	expires_at      INTEGER NOT NULL,
	configured_hash TEXT NOT NULL
);`

// Message is one chat message, in the shape returned to the frontend.
type Message struct {
	EventName   string          `json:"event_name"`
	SenderID    string          `json:"sender_id"`
	RecipientID string          `json:"recipient_id"`
	MsgID       string          `json:"msg_id"`
	Text        string          `json:"text"`
	Attachments json.RawMessage `json:"attachments"`
	Timestamp   int64           `json:"timestamp"` // Unix milliseconds
}

// Thread summarises the conversation with one customer.
type Thread struct {
	UserID        string `json:"user_id"`
	DisplayName   string `json:"display_name"`
	Avatar        string `json:"avatar"`
	LastMessage   string `json:"last_message"`
	LastEventName string `json:"last_event_name"`
	LastTimestamp int64  `json:"last_timestamp"`
}

// Token is an OA token pair. ConfiguredHash identifies the .env tokens that were
// in use when it was saved, so that newer .env tokens can take precedence.
type Token struct {
	AccessToken    string
	RefreshToken   string
	ExpiresAt      time.Time
	ConfiguredHash string
}

type Store struct{ db *sql.DB }

// Open opens or creates the database, readable only by the current user.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()

	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dsn := (&url.URL{Scheme: "file", Path: abs}).String() + "?_pragma=busy_timeout(1500)&_pragma=journal_mode(WAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// SaveMessage stores m once per dedupKey and reports whether it was new.
func (s *Store) SaveMessage(ctx context.Context, dedupKey, userID string, m Message) (bool, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO messages
		(dedup_key, user_id, event_name, sender_id, recipient_id, msg_id, text, attachments, ts)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (dedup_key) DO NOTHING`,
		dedupKey, userID, m.EventName, m.SenderID, m.RecipientID, m.MsgID, m.Text, string(m.Attachments), m.Timestamp)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *Store) CountMessages(ctx context.Context) (n int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT count(*) FROM messages`).Scan(&n)
	return n, err
}

const messageColumns = `event_name, sender_id, recipient_id, msg_id, text, attachments, ts`

// MessagesSince returns messages newer than sinceTS, oldest first.
func (s *Store) MessagesSince(ctx context.Context, sinceTS int64, limit int) ([]Message, error) {
	return s.messages(ctx, `SELECT `+messageColumns+` FROM messages WHERE ts > ? ORDER BY ts, id LIMIT ?`, sinceTS, limit)
}

// UserMessages returns the latest messages of one customer before beforeTS, oldest first.
func (s *Store) UserMessages(ctx context.Context, userID string, beforeTS int64, limit int) ([]Message, error) {
	msgs, err := s.messages(ctx, `SELECT `+messageColumns+` FROM messages
		WHERE user_id = ? AND ts < ? ORDER BY ts DESC, id DESC LIMIT ?`, userID, beforeTS, limit)
	slices.Reverse(msgs)
	return msgs, err
}

func (s *Store) messages(ctx context.Context, query string, args ...any) ([]Message, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Message{}
	for rows.Next() {
		var m Message
		var attachments string
		if err := rows.Scan(&m.EventName, &m.SenderID, &m.RecipientID, &m.MsgID, &m.Text, &attachments, &m.Timestamp); err != nil {
			return nil, err
		}
		m.Attachments = json.RawMessage(attachments)
		out = append(out, m)
	}
	return out, rows.Err()
}

// Threads returns conversations, most recently active first.
func (s *Store) Threads(ctx context.Context, limit int) ([]Thread, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT m.user_id, coalesce(p.display_name, ''), coalesce(p.avatar, ''), m.text, m.event_name, m.ts
		FROM messages m LEFT JOIN profiles p ON p.user_id = m.user_id
		WHERE m.id = (SELECT id FROM messages WHERE user_id = m.user_id ORDER BY ts DESC, id DESC LIMIT 1)
		ORDER BY m.ts DESC, m.id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Thread{}
	for rows.Next() {
		var t Thread
		if err := rows.Scan(&t.UserID, &t.DisplayName, &t.Avatar, &t.LastMessage, &t.LastEventName, &t.LastTimestamp); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) SaveProfile(ctx context.Context, userID, displayName, avatar string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO profiles (user_id, display_name, avatar, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (user_id) DO UPDATE SET display_name = excluded.display_name, avatar = excluded.avatar, updated_at = excluded.updated_at`,
		userID, displayName, avatar, at.UnixMilli())
	return err
}

// ProfileUpdatedAt returns the zero time when the profile is unknown.
func (s *Store) ProfileUpdatedAt(ctx context.Context, userID string) (time.Time, error) {
	var ms int64
	err := s.db.QueryRowContext(ctx, `SELECT updated_at FROM profiles WHERE user_id = ?`, userID).Scan(&ms)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	return time.UnixMilli(ms), err
}

func (s *Store) SaveToken(ctx context.Context, t Token) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO oa_token
		(id, access_token, refresh_token, expires_at, configured_hash) VALUES (1, ?, ?, ?, ?)`,
		t.AccessToken, t.RefreshToken, t.ExpiresAt.UnixMilli(), t.ConfiguredHash)
	return err
}

// Token returns the zero Token when none has been saved.
func (s *Store) Token(ctx context.Context) (Token, error) {
	var t Token
	var ms int64
	err := s.db.QueryRowContext(ctx, `SELECT access_token, refresh_token, expires_at, configured_hash FROM oa_token WHERE id = 1`).
		Scan(&t.AccessToken, &t.RefreshToken, &ms, &t.ConfiguredHash)
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, nil
	}
	t.ExpiresAt = time.UnixMilli(ms)
	return t, err
}

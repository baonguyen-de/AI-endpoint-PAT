// Package webhook receives events that Zalo OA pushes to this server.
package webhook

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"ai-endpoint-pat/internal/access"
	"ai-endpoint-pat/internal/store"
)

const maxBodyBytes = 1 << 20 // 1 MiB

type event struct {
	Sender struct {
		ID string `json:"id"`
	} `json:"sender"`
	Recipient struct {
		ID string `json:"id"`
	} `json:"recipient"`
	Message struct {
		MsgID       string          `json:"msg_id"`
		Text        string          `json:"text"`
		Attachments json.RawMessage `json:"attachments"`
	} `json:"message"`
}

// Handler serves POST /webhook/zalo.
type Handler struct {
	appID    string
	secret   string
	store    *store.Store
	profiles *Profiles
	logger   *slog.Logger
}

// NewHandler creates the endpoint. appID is optional; when set, events from other apps
// are refused. With an empty secret only unsigned test requests from this machine are accepted.
func NewHandler(appID, secret string, st *store.Store, profiles *Profiles, logger *slog.Logger) *Handler {
	return &Handler{appID: appID, secret: secret, store: st, profiles: profiles, logger: logger}
}

// ServeHTTP stores the message before replying, so a 200 means it is safely on disk.
// Everything slower runs in the background: Zalo requires a reply within 2 seconds.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.secret == "" && !access.DirectLocal(r) {
		h.logger.Error("webhook refused: ZALO_OA_SECRET is not set")
		fail(w, http.StatusServiceUnavailable, "WEBHOOK_NOT_CONFIGURED")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE")
			return
		}
		fail(w, http.StatusBadRequest, "INVALID_BODY")
		return
	}
	var head struct {
		AppID     string `json:"app_id"`
		EventName string `json:"event_name"`
		Timestamp string `json:"timestamp"`
	}
	if err := json.Unmarshal(body, &head); err != nil {
		h.logger.Warn("webhook refused: invalid JSON", "error", err)
		fail(w, http.StatusBadRequest, "INVALID_JSON")
		return
	}
	if h.secret != "" && !validSignature(r.Header.Get("X-ZEvent-Signature"), sign(head.AppID, body, head.Timestamp, h.secret)) {
		h.logger.Warn("webhook refused: invalid signature")
		fail(w, http.StatusUnauthorized, "INVALID_SIGNATURE")
		return
	}
	if h.appID != "" && head.AppID != h.appID {
		h.logger.Warn("webhook refused: unexpected app_id", "app_id", head.AppID)
		fail(w, http.StatusForbidden, "UNEXPECTED_APP_ID")
		return
	}

	fromOA, isMessage := messageDirection(head.EventName)
	if !isMessage {
		h.logger.Info("webhook event ignored", "event_name", head.EventName)
		received(w)
		return
	}
	var ev event
	ts, tsErr := strconv.ParseInt(head.Timestamp, 10, 64)
	if err := errors.Join(json.Unmarshal(body, &ev), tsErr); err != nil {
		h.logger.Error("webhook refused: unsupported message format", "event_name", head.EventName, "error", err)
		fail(w, http.StatusBadRequest, "UNSUPPORTED_FORMAT")
		return
	}
	userID := ev.Sender.ID
	if fromOA {
		userID = ev.Recipient.ID
	}
	if userID == "" {
		h.logger.Error("webhook refused: message has no user id", "event_name", head.EventName)
		fail(w, http.StatusBadRequest, "UNSUPPORTED_FORMAT")
		return
	}

	// Zalo retries with an identical body, so its hash identifies messages without an id.
	key := ev.Message.MsgID
	if key == "" {
		sum := sha256.Sum256(body)
		key = "sha256:" + hex.EncodeToString(sum[:])
	}
	attachments := ev.Message.Attachments
	if len(attachments) == 0 || string(attachments) == "null" {
		attachments = json.RawMessage("[]")
	}
	isNew, err := h.store.SaveMessage(r.Context(), key, userID, store.Message{
		EventName:   head.EventName,
		SenderID:    ev.Sender.ID,
		RecipientID: ev.Recipient.ID,
		MsgID:       ev.Message.MsgID,
		Text:        ev.Message.Text,
		Attachments: attachments,
		Timestamp:   ts,
	})
	if err != nil {
		h.logger.Error("webhook message not saved", "event_name", head.EventName, "msg_id", ev.Message.MsgID, "error", err)
		fail(w, http.StatusInternalServerError, "STORAGE_ERROR")
		return
	}
	h.logger.Info("webhook message received", "event_name", head.EventName, "msg_id", ev.Message.MsgID, "duplicate", !isNew)
	if isNew {
		h.profiles.Request(userID)
	}
	received(w)
}

// messageDirection recognises one-to-one messages: user_send_text, user_send_image,
// user_send_file, oa_send_text and the other media types. Group messages are not included.
func messageDirection(eventName string) (fromOA, ok bool) {
	if strings.Contains(eventName, "_send_group_") {
		return false, false
	}
	if strings.HasPrefix(eventName, "oa_send_") {
		return true, true
	}
	return false, strings.HasPrefix(eventName, "user_send_")
}

// sign returns hex(sha256(appId + data + timeStamp + OAsecretKey)). See
// https://docs.zaloplatforms.com/docs/OA/webhook/nhom-chat-gmf/message_webhook
// data must be the body exactly as received, not re-encoded JSON.
func sign(appID string, body []byte, timestamp, secret string) string {
	hash := sha256.New()
	io.WriteString(hash, appID)
	hash.Write(body)
	io.WriteString(hash, timestamp)
	io.WriteString(hash, secret)
	return hex.EncodeToString(hash.Sum(nil))
}

func validSignature(header, want string) bool {
	got := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(header), "mac="))
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func received(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "received"})
}

func fail(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"code": code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

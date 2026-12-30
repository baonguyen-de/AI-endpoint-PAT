package webhook

import (
	"context"
	"log/slog"
	"time"

	"ai-endpoint-pat/internal/store"
)

const profileTTL = 24 * time.Hour

// ProfileFetcher looks up a customer's name and avatar.
type ProfileFetcher interface {
	UserDetail(ctx context.Context, userID string) (name, avatar string, err error)
}

// Profiles fetches customer names and avatars in the background, so the webhook
// can answer Zalo at once. A skipped or failed lookup is retried on the next message.
type Profiles struct {
	fetcher ProfileFetcher
	store   *store.Store
	logger  *slog.Logger
	queue   chan string
	cancel  context.CancelFunc
	done    chan struct{}
}

func NewProfiles(fetcher ProfileFetcher, st *store.Store, logger *slog.Logger) *Profiles {
	ctx, cancel := context.WithCancel(context.Background())
	p := &Profiles{fetcher: fetcher, store: st, logger: logger, queue: make(chan string, 256), cancel: cancel, done: make(chan struct{})}
	go p.run(ctx)
	return p
}

// Request never blocks.
func (p *Profiles) Request(userID string) {
	select {
	case p.queue <- userID:
	default:
		p.logger.Warn("profile queue is full; lookup skipped")
	}
}

func (p *Profiles) run(ctx context.Context) {
	defer close(p.done)
	for {
		select {
		case <-ctx.Done():
			return
		case userID := <-p.queue:
			if err := p.refresh(ctx, userID); err != nil && ctx.Err() == nil {
				p.logger.Warn("profile lookup failed", "user_id", userID, "error", err)
			}
		}
	}
}

func (p *Profiles) refresh(ctx context.Context, userID string) error {
	at, err := p.store.ProfileUpdatedAt(ctx, userID)
	if err != nil || time.Since(at) < profileTTL {
		return err
	}
	name, avatar, err := p.fetcher.UserDetail(ctx, userID)
	if err != nil {
		return err
	}
	return p.store.SaveProfile(ctx, userID, name, avatar, time.Now())
}

// Close cancels any running lookup and waits for the worker to stop.
func (p *Profiles) Close() {
	p.cancel()
	<-p.done
}

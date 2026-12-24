package runtime

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/dex/bots/internal/models"
	"github.com/dex/bots/internal/store"
)

// Embedding a nil real store intentionally makes every unexpected call fail:
// a held lifecycle must use only the explicitly synthetic operations below.
type futuresHoldStore struct {
	*store.Store
	bot          models.Bot
	holdAttempts int
	failHold     bool
}

func (s *futuresHoldStore) Get(_ context.Context, id string) (*models.Bot, error) {
	if id != s.bot.ID {
		return nil, store.ErrNotFound
	}
	b := s.bot
	return &b, nil
}

func (s *futuresHoldStore) MarkFuturesHeld(_ context.Context, b *models.Bot) error {
	s.holdAttempts++
	if s.failHold || b.ID != s.bot.ID || b.UserID != s.bot.UserID || b.Market != s.bot.Market {
		return errors.New("synthetic hold persistence refused")
	}
	s.bot.Status = models.StatusError
	s.bot.Error = models.ErrNativeFuturesBotRequired.Error()
	return nil
}

func (s *futuresHoldStore) ListRunning(_ context.Context) ([]models.Bot, error) {
	if s.bot.Status == models.StatusRunning {
		return []models.Bot{s.bot}, nil
	}
	return nil, nil
}

func (s *futuresHoldStore) EnabledDesks(_ context.Context) ([]store.EnabledDesk, error) {
	return []store.EnabledDesk{{BotID: s.bot.ID, Symbol: s.bot.Symbol, Status: string(s.bot.Status), Error: s.bot.Error}}, nil
}

func TestFuturesMountedLifecycleHoldsAndPreservesState(t *testing.T) {
	ctx := context.Background()
	state := map[string]any{"openOrders": map[string]any{"synthetic": map[string]any{"orderId": "synthetic"}}, "initDone": true}
	wantState := map[string]any{"openOrders": map[string]any{"synthetic": map[string]any{"orderId": "synthetic"}}, "initDone": true}
	st := &futuresHoldStore{bot: models.Bot{ID: "bot", UserID: "owner", Market: models.Futures, Symbol: "BTC-BI2XUSD", Status: models.StatusRunning, State: state}}
	m := &Manager{store: st, workers: map[string]*worker{}, starting: map[string]struct{}{}}
	m.StartAll(ctx)
	if st.holdAttempts != 1 || st.bot.Status != models.StatusError || errorIsRetryable(st.bot.Error) || m.IsRunning(st.bot.ID) {
		t.Fatalf("startup did not durably hold once: attempts=%d status=%s", st.holdAttempts, st.bot.Status)
	}
	m.StartAll(ctx)
	if st.holdAttempts != 1 {
		t.Fatal("held enabled desk was automatically retried")
	}
	// Even an in-flight duplicate marker cannot cause false running success.
	m.starting[st.bot.ID] = struct{}{}
	if err := m.Start(ctx, st.bot.ID); !errors.Is(err, models.ErrNativeFuturesBotRequired) {
		t.Fatalf("duplicate start returned %v", err)
	}
	delete(m.starting, st.bot.ID)
	if err := m.Stop(ctx, st.bot.ID); !errors.Is(err, models.ErrNativeFuturesBotRequired) {
		t.Fatalf("stop returned %v", err)
	}
	if st.bot.Status != models.StatusError || m.IsRunning(st.bot.ID) || !reflect.DeepEqual(st.bot.State, wantState) || st.bot.StoppedAt != nil {
		t.Fatal("held lifecycle changed order evidence, worker or confirmed-stop state")
	}
	st.failHold = true
	if err := m.Start(ctx, st.bot.ID); !errors.Is(err, models.ErrNativeFuturesBotRequired) || err == models.ErrNativeFuturesBotRequired {
		t.Fatal("failed durable hold was not surfaced as a refusal")
	}
}

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/dex/bots/internal/futureslifecycle"
	"github.com/dex/bots/internal/models"
	"github.com/jackc/pgx/v5"
)

// The normal bot store owns this local journal, but no HTTP handler or
// runtime worker invokes these methods until a native authority is reviewed.
// A serializable row lock plus expected revision prevents competing local
// plans/advances. It is not the canonical wallet or matcher's commit fence.
func readFuturesJournal(ctx context.Context, tx pgx.Tx, id, owner string) (*models.Bot, *futureslifecycle.Journal, error) {
	b := &models.Bot{}
	var config, state []byte
	var market, status string
	err := tx.QueryRow(ctx, `SELECT id,user_id,market,symbol,strategy,investment,config,state,status,error,started_at,stopped_at
FROM bots WHERE id=$1 AND user_id=$2 FOR UPDATE`, id, owner).Scan(
		&b.ID, &b.UserID, &market, &b.Symbol, &b.Strategy, &b.Investment, &config, &state, &status, &b.Error, &b.StartedAt, &b.StoppedAt)
	if err != nil {
		return nil, nil, err
	}
	b.Market, b.Status = models.Market(market), models.Status(status)
	if b.Market != models.Futures || (b.Status != models.StatusDraft && b.Status != models.StatusError) ||
		json.Unmarshal(config, &b.Config) != nil || b.Config == nil {
		return nil, nil, futureslifecycle.ErrConflict
	}
	var data map[string]json.RawMessage
	if json.Unmarshal(state, &data) != nil || data == nil {
		return nil, nil, futureslifecycle.ErrConflict
	}
	// Existing legacy runtime state may refer to real unretired obligations.
	// Never overwrite, normalize or infer a clean start from it.
	if len(data) == 0 {
		if !freshFuturesDraft(b) {
			return nil, nil, futureslifecycle.ErrConflict
		}
		return b, nil, nil
	}
	raw, ok := data[futureslifecycle.StateKey]
	if !ok || len(data) != 1 || b.Status != models.StatusError {
		return nil, nil, futureslifecycle.ErrConflict
	}
	var j futureslifecycle.Journal
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&j) != nil || !errors.Is(dec.Decode(new(any)), io.EOF) || j.Validate(b) != nil {
		return nil, nil, futureslifecycle.ErrConflict
	}
	return b, &j, nil
}

func freshFuturesDraft(b *models.Bot) bool {
	return b != nil && b.Market == models.Futures && b.Status == models.StatusDraft &&
		b.Error == "" && b.StartedAt == nil && b.StoppedAt == nil
}

func writeFuturesJournal(ctx context.Context, tx pgx.Tx, b *models.Bot, j futureslifecycle.Journal) error {
	if j.Validate(b) != nil {
		return futureslifecycle.ErrConflict
	}
	encoded, err := json.Marshal(map[string]any{futureslifecycle.StateKey: j})
	if err != nil {
		return err
	}
	// The read locked exactly this bot. The revision has already been
	// compared while locked; retain an exact owner/market/status predicate.
	tag, err := tx.Exec(ctx, `UPDATE bots SET state=$4,status='error',error=$5,updated_at=now()
WHERE id=$1 AND user_id=$2 AND market='FUTURES' AND status=$3`,
		b.ID, b.UserID, string(b.Status), encoded, models.ErrNativeFuturesBotRequired.Error())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return futureslifecycle.ErrConflict
	}
	return nil
}

// PrepareFuturesLifecycle records one immutable proposed start. Exact replay
// returns the existing journal, not an authorization to submit new orders.
// A different plan conflicts; an uncertain commit is never a fresh success.
func (s *Store) PrepareFuturesLifecycle(ctx context.Context, id, owner, specSHA, release string, epoch int64, orders []futureslifecycle.OrderSpec) (futureslifecycle.Journal, error) {
	var zero futureslifecycle.Journal
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback(ctx)
	b, current, err := readFuturesJournal(ctx, tx, id, owner)
	if err != nil {
		return zero, err
	}
	if specSHA != futureslifecycle.SpecDigest(b) {
		return zero, futureslifecycle.ErrConflict
	}
	proposed, err := futureslifecycle.New(b, release, epoch, orders)
	if err != nil {
		return zero, err
	}
	if current != nil {
		if !futureslifecycle.SamePlan(*current, proposed) {
			return zero, futureslifecycle.ErrConflict
		}
		proposed = *current
	} else if err := writeFuturesJournal(ctx, tx, b, proposed); err != nil {
		return zero, err
	}
	if tx.Commit(ctx) != nil {
		return zero, futureslifecycle.ErrUnknown
	}
	return proposed, nil
}

// AdvanceFuturesLifecycle is an exact expected-revision CAS. A caller that
// loses the result must reread the same proposed plan, never invent a new
// client/order/intent identity. It cannot mark a bot running or stopped.
func (s *Store) AdvanceFuturesLifecycle(ctx context.Context, id, owner, planID string, expected int64, change futureslifecycle.Change) (futureslifecycle.Journal, error) {
	var zero futureslifecycle.Journal
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback(ctx)
	b, current, err := readFuturesJournal(ctx, tx, id, owner)
	if err != nil {
		return zero, err
	}
	if current == nil || current.PlanID != planID || current.Revision != expected {
		return zero, futureslifecycle.ErrConflict
	}
	next, err := futureslifecycle.Advance(b, *current, change)
	if err != nil {
		return zero, err
	}
	if next.Revision != current.Revision {
		if err := writeFuturesJournal(ctx, tx, b, next); err != nil {
			return zero, err
		}
	}
	if tx.Commit(ctx) != nil {
		return zero, futureslifecycle.ErrUnknown
	}
	return next, nil
}

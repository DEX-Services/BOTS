package store

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"time"

	f "github.com/dex/bots/internal/futureslifecycle"
	"github.com/dex/bots/internal/models"
	"github.com/jackc/pgx/v5"
)

// Exact mutually exclusive new dynamic root. No conversion of fixed-plan,
// GTC or historical strategy states; no deletion, role or DDL.
func readDynamicV1(ctx context.Context, tx pgx.Tx, id, owner string) (*models.Bot, *f.DynamicStrategyJournalV1, error) {
	b := &models.Bot{}
	var market, status string
	var config, state []byte
	e := tx.QueryRow(ctx, `SELECT id,user_id,market,symbol,strategy,investment,config,state,status,error,started_at,stopped_at
FROM bots WHERE id=$1 AND user_id=$2 FOR UPDATE`, id, owner).Scan(&b.ID, &b.UserID, &market, &b.Symbol, &b.Strategy, &b.Investment, &config, &state, &status, &b.Error, &b.StartedAt, &b.StoppedAt)
	if e != nil {
		return nil, nil, e
	}
	b.Market, b.Status = models.Market(market), models.Status(status)
	if b.Market != models.Futures || (b.Status != models.StatusError && b.Status != models.StatusDraft && b.Status != models.StatusStopped) || len(config) > 65536 || len(state) > 8<<20 || json.Unmarshal(config, &b.Config) != nil || b.Config == nil {
		return nil, nil, f.ErrConflict
	}
	var data map[string]json.RawMessage
	if json.Unmarshal(state, &data) != nil || data == nil {
		return nil, nil, f.ErrConflict
	}
	if len(data) == 0 {
		if !freshFuturesDraft(b) {
			return nil, nil, f.ErrConflict
		}
		return b, nil, nil
	}
	raw, ok := data[f.DynamicStateKeyV1]
	if !ok || len(data) != 1 || (b.Status != models.StatusError && b.Status != models.StatusStopped) {
		return nil, nil, f.ErrConflict
	}
	var j f.DynamicStrategyJournalV1
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&j) != nil || dec.Decode(new(any)) != io.EOF || j.Validate(b) != nil || (b.Status == models.StatusStopped) != (j.TerminalClosure != nil) {
		return nil, nil, f.ErrConflict
	}
	return b, &j, nil
}
func writeDynamicV1(ctx context.Context, tx pgx.Tx, b *models.Bot, j f.DynamicStrategyJournalV1) error {
	if j.Validate(b) != nil || j.TerminalClosure != nil || b.Status == models.StatusStopped {
		return f.ErrConflict
	}
	raw, e := json.Marshal(map[string]any{f.DynamicStateKeyV1: j})
	if e != nil || len(raw) > 8<<20 {
		return f.ErrConflict
	}
	res, e := tx.Exec(ctx, `UPDATE bots SET state=$4,status='error',error=$5,updated_at=now()
 WHERE id=$1 AND user_id=$2 AND market='FUTURES' AND status=$3`, b.ID, b.UserID, string(b.Status), raw, models.ErrNativeFuturesBotRequired.Error())
	if e != nil {
		return e
	}
	if res.RowsAffected() != 1 {
		return f.ErrConflict
	}
	return nil
}
func (s *Store) PrepareFuturesDynamicV1(ctx context.Context, id, owner, spec, rel string, epoch int64) (f.DynamicStrategyJournalV1, error) {
	var z f.DynamicStrategyJournalV1
	if ctx == nil || ctx.Err() != nil {
		return z, f.ErrConflict
	}
	tx, e := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if e != nil {
		return z, e
	}
	defer tx.Rollback(ctx)
	b, existing, e := readDynamicV1(ctx, tx, id, owner)
	if e != nil {
		return z, e
	}
	j, e := f.NewDynamicStrategyJournalV1(b, rel, epoch)
	if e != nil || j.SpecSHA != spec {
		return z, f.ErrConflict
	}
	if existing != nil {
		if existing.ID != j.ID {
			return z, f.ErrConflict
		}
		j = *existing
	} else if e = writeDynamicV1(ctx, tx, b, j); e != nil {
		return z, e
	}
	if tx.Commit(ctx) != nil {
		return z, f.ErrUnknown
	}
	return j, nil
}

// Same concrete Store and transaction boundary, scoped to one signed
// worker-generation identity. Not a cross-bot or generic native client.
type DynamicNativeAdapterV1 struct {
	store *Store
	scope f.DynamicStoreScopeV1
}

func (s *Store) NewDynamicNativeAdapterV1(scope f.DynamicStoreScopeV1) (*DynamicNativeAdapterV1, error) {
	if s == nil || !scope.Valid() {
		return nil, f.ErrConflict
	}
	return &DynamicNativeAdapterV1{s, scope}, nil
}
func (s *DynamicNativeAdapterV1) DynamicScopeV1() f.DynamicStoreScopeV1 {
	if s == nil {
		return f.DynamicStoreScopeV1{}
	}
	return s.scope
}
func (s *DynamicNativeAdapterV1) rootV1(ctx context.Context, fn func(*models.Bot, f.DynamicStrategyJournalV1) (f.DynamicStrategyJournalV1, error)) (f.DynamicStrategyJournalV1, error) {
	var z f.DynamicStrategyJournalV1
	if ctx == nil || ctx.Err() != nil || s == nil || s.store == nil || !s.scope.Valid() {
		return z, f.ErrConflict
	}
	tx, e := s.store.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if e != nil {
		return z, e
	}
	defer tx.Rollback(ctx)
	b, j, e := readDynamicV1(ctx, tx, s.scope.BotID, s.scope.Owner)
	if e != nil {
		return z, e
	}
	if j == nil || !s.scope.MatchesRoot(*j) {
		return z, f.ErrConflict
	}
	next, e := fn(b, *j)
	if e != nil {
		return z, e
	}
	if next.ID != j.ID || next.Revision < j.Revision {
		return z, f.ErrConflict
	}
	if next.Revision != j.Revision {
		if j.TerminalClosure != nil {
			return z, f.ErrConflict
		}
		if e = writeDynamicV1(ctx, tx, b, next); e != nil {
			return z, e
		}
	}
	if tx.Commit(ctx) != nil {
		return z, f.ErrUnknown
	}
	return next, nil
}
func (s *DynamicNativeAdapterV1) ReadDynamicV1(ctx context.Context) (f.DynamicStrategyJournalV1, error) {
	return s.rootV1(ctx, func(_ *models.Bot, j f.DynamicStrategyJournalV1) (f.DynamicStrategyJournalV1, error) { return j, nil })
}
func (s *DynamicNativeAdapterV1) WorkerDynamicV1(ctx context.Context, revision int64, t f.DynamicWorkerTransitionV1) (f.DynamicStrategyJournalV1, error) {
	return s.rootV1(ctx, func(b *models.Bot, j f.DynamicStrategyJournalV1) (f.DynamicStrategyJournalV1, error) {
		if j.Revision != revision {
			return f.DynamicStrategyJournalV1{}, f.ErrConflict
		}
		return f.ApplyDynamicWorkerTransitionV1(b, j, s.scope, t, time.Now().UTC())
	})
}
func (s *DynamicNativeAdapterV1) PrepareDynamicCycleV1(ctx context.Context, revision int64, p f.DynamicCandidateV1) (f.DynamicStrategyJournalV1, error) {
	return s.rootV1(ctx, func(b *models.Bot, j f.DynamicStrategyJournalV1) (f.DynamicStrategyJournalV1, error) {
		if j.Revision != revision || !s.scope.MatchesWorker(j) {
			return f.DynamicStrategyJournalV1{}, f.ErrConflict
		}
		return f.ApplyDynamicCandidateV1(b, j, p, time.Now().UTC())
	})
}
func (s *DynamicNativeAdapterV1) FinalizeDynamicCycleV1(ctx context.Context, revision int64, p f.DynamicCycleFinalV1) (f.DynamicStrategyJournalV1, error) {
	return s.rootV1(ctx, func(b *models.Bot, j f.DynamicStrategyJournalV1) (f.DynamicStrategyJournalV1, error) {
		if j.Revision != revision || !s.scope.MatchesWorker(j) {
			return f.DynamicStrategyJournalV1{}, f.ErrConflict
		}
		return f.ApplyDynamicCycleFinalV1(b, j, p, time.Now().UTC())
	})
}
func (s *DynamicNativeAdapterV1) childV1(ctx context.Context, id, owner string, fn func(*models.Bot, f.DynamicStrategyJournalV1) (f.DynamicStrategyJournalV1, f.ModeJournalV3, error)) (f.ModeJournalV3, error) {
	var z f.ModeJournalV3
	if s == nil || id != s.scope.BotID || owner != s.scope.Owner {
		return z, f.ErrConflict
	}
	var child f.ModeJournalV3
	_, e := s.rootV1(ctx, func(b *models.Bot, j f.DynamicStrategyJournalV1) (f.DynamicStrategyJournalV1, error) {
		next, c, e := fn(b, j)
		if e == nil {
			child = c
		}
		return next, e
	})
	if e != nil {
		return z, e
	}
	return child, nil
}
func (s *DynamicNativeAdapterV1) ClaimFuturesNativeV3(ctx context.Context, id, owner, plan string, rev int64, index int, d f.NativeDispatchV3, ov f.OpeningGrantVerifierV1, cv f.CancelGrantVerifierV1) (f.ModeJournalV3, error) {
	return s.childV1(ctx, id, owner, func(b *models.Bot, j f.DynamicStrategyJournalV1) (f.DynamicStrategyJournalV1, f.ModeJournalV3, error) {
		return f.ApplyDynamicNativeClaimV1(b, j, s.scope, plan, rev, index, d, ov, cv, time.Now().UTC())
	})
}
func (s *DynamicNativeAdapterV1) RecordFuturesNativeV3(ctx context.Context, id, owner, plan string, rev int64, index int, d f.NativeDirectV3) (f.ModeJournalV3, error) {
	return s.childV1(ctx, id, owner, func(b *models.Bot, j f.DynamicStrategyJournalV1) (f.DynamicStrategyJournalV1, f.ModeJournalV3, error) {
		return f.ApplyDynamicNativeDirectV1(b, j, s.scope, plan, rev, index, d, time.Now().UTC())
	})
}
func (s *DynamicNativeAdapterV1) RecordFuturesNativeRecoveryV3(ctx context.Context, id, owner, plan string, rev int64, index int, d f.NativeRecoveryEvidenceV3) (f.ModeJournalV3, error) {
	return s.childV1(ctx, id, owner, func(b *models.Bot, j f.DynamicStrategyJournalV1) (f.DynamicStrategyJournalV1, f.ModeJournalV3, error) {
		return f.ApplyDynamicNativeRecoveryV1(b, j, s.scope, plan, rev, index, d, time.Now().UTC())
	})
}
func (s *DynamicNativeAdapterV1) RecordFuturesNativeConsumptionV1(ctx context.Context, id, owner, plan string, rev int64, index int, d f.NativeConsumptionEvidenceV1) (f.ModeJournalV3, error) {
	return s.childV1(ctx, id, owner, func(b *models.Bot, j f.DynamicStrategyJournalV1) (f.DynamicStrategyJournalV1, f.ModeJournalV3, error) {
		return f.ApplyDynamicNativeConsumptionV1(b, j, s.scope, plan, rev, index, d, time.Now().UTC())
	})
}

var _ f.DynamicStrategyStoreV1 = (*DynamicNativeAdapterV1)(nil)

// The sole positive dynamic terminal status writer. The transition is
// opaque outside the protected lifecycle package; complete evidence
// and expiry are rechecked under the exact locked owner row. No order,
// wallet, position, history or worker record is removed.
func (s *DynamicNativeAdapterV1) CompleteDynamicTerminalV1(ctx context.Context, revision int64, t f.DynamicTerminalClosureTransitionV1) (f.DynamicStrategyJournalV1, error) {
	var z f.DynamicStrategyJournalV1
	if ctx == nil || ctx.Err() != nil || s == nil || s.store == nil || !s.scope.Valid() {
		return z, f.ErrConflict
	}
	tx, e := s.store.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if e != nil {
		return z, e
	}
	defer tx.Rollback(ctx)
	b, j, e := readDynamicV1(ctx, tx, s.scope.BotID, s.scope.Owner)
	if e != nil {
		return z, e
	}
	if j == nil || j.Revision != revision || b.Status != models.StatusError || !s.scope.MatchesWorker(*j) || j.TerminalClosure != nil {
		return z, f.ErrConflict
	}
	next, e := f.ApplyDynamicTerminalClosureV1(b, *j, s.scope, t, time.Now().UTC())
	if e != nil || next.TerminalClosure == nil || next.Revision != revision+1 {
		return z, f.ErrConflict
	}
	raw, e := json.Marshal(map[string]any{f.DynamicStateKeyV1: next})
	if e != nil || len(raw) > 8<<20 || ctx.Err() != nil || next.TerminalClosure.ExpiresUnix <= time.Now().Unix() {
		return z, f.ErrUnknown
	}
	res, e := tx.Exec(ctx, `UPDATE bots SET state=$4,status='stopped',error='',updated_at=now(),stopped_at=now()
 WHERE id=$1 AND user_id=$2 AND market='FUTURES' AND status=$3 AND clock_timestamp()<to_timestamp($5)`,
		b.ID, b.UserID, string(b.Status), raw, next.TerminalClosure.ExpiresUnix)
	if e != nil {
		return z, e
	}
	if res.RowsAffected() != 1 || ctx.Err() != nil || next.TerminalClosure.ExpiresUnix <= time.Now().Unix() {
		return z, f.ErrUnknown
	}
	if tx.Commit(ctx) != nil {
		return z, f.ErrUnknown
	}
	return next, nil
}

var _ f.DynamicTerminalClosureStoreV1 = (*DynamicNativeAdapterV1)(nil)

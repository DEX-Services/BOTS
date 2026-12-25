package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/dex/bots/internal/futureslifecycle"
	"github.com/dex/bots/internal/models"
	"github.com/jackc/pgx/v5"
)

// Existing held GTC and V3 mode journals have mutually exclusive state keys
// and immutable ID namespaces. No old or existing journal is converted.
func readModeV3Journal(ctx context.Context, tx pgx.Tx, id, owner string) (*models.Bot, *futureslifecycle.ModeJournalV3, error) {
	b := &models.Bot{}
	var market, status string
	var config, state []byte
	err := tx.QueryRow(ctx, `SELECT id,user_id,market,symbol,strategy,investment,config,state,status,error,started_at,stopped_at
FROM bots WHERE id=$1 AND user_id=$2 FOR UPDATE`, id, owner).Scan(
		&b.ID, &b.UserID, &market, &b.Symbol, &b.Strategy, &b.Investment, &config, &state, &status, &b.Error, &b.StartedAt, &b.StoppedAt)
	if err != nil {
		return nil, nil, err
	}
	b.Market, b.Status = models.Market(market), models.Status(status)
	if b.Market != models.Futures || (b.Status != models.StatusDraft && b.Status != models.StatusError &&
		b.Status != models.StatusRunning && b.Status != models.StatusStopped) ||
		json.Unmarshal(config, &b.Config) != nil || b.Config == nil {
		return nil, nil, futureslifecycle.ErrConflict
	}
	var data map[string]json.RawMessage
	if json.Unmarshal(state, &data) != nil || data == nil {
		return nil, nil, futureslifecycle.ErrConflict
	}
	if len(data) == 0 {
		if !freshFuturesDraft(b) {
			return nil, nil, futureslifecycle.ErrConflict
		}
		return b, nil, nil
	}
	raw, ok := data[futureslifecycle.ModeV3StateKey]
	if !ok || len(data) != 1 {
		return nil, nil, futureslifecycle.ErrConflict
	}
	var j futureslifecycle.ModeJournalV3
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&j) != nil || !errors.Is(dec.Decode(new(any)), io.EOF) || j.Validate(b) != nil || !futureslifecycle.WorkerStatusCompatibleV1(j, b.Status) {
		return nil, nil, futureslifecycle.ErrConflict
	}
	return b, &j, nil
}

func writeModeV3Journal(ctx context.Context, tx pgx.Tx, b *models.Bot, j futureslifecycle.ModeJournalV3) error {
	if j.Validate(b) != nil || b.Status == models.StatusStopped {
		return futureslifecycle.ErrConflict
	}
	raw, err := json.Marshal(map[string]any{futureslifecycle.ModeV3StateKey: j})
	if err != nil {
		return err
	}
	res, err := tx.Exec(ctx, `UPDATE bots SET state=$4,status='error',error=$5,updated_at=now()
WHERE id=$1 AND user_id=$2 AND market='FUTURES' AND status=$3`,
		b.ID, b.UserID, string(b.Status), raw, models.ErrNativeFuturesBotRequired.Error())
	if err != nil {
		return err
	}
	if res.RowsAffected() != 1 {
		return futureslifecycle.ErrConflict
	}
	return nil
}

// PrepareFuturesModeV3 is a local proposed intent identity and owner-bound
// durable CAS. No endpoint or worker mounts it. Exact retry of the same
// immutable plan returns its existing journal. No authorization is returned.
func (s *Store) PrepareFuturesModeV3(ctx context.Context, id, owner, specSHA, release string, epoch int64, specs []futureslifecycle.ModeSpecV3) (futureslifecycle.ModeJournalV3, error) {
	var zero futureslifecycle.ModeJournalV3
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback(ctx)
	b, current, err := readModeV3Journal(ctx, tx, id, owner)
	if err != nil {
		return zero, err
	}
	if specSHA != futureslifecycle.SpecDigest(b) {
		return zero, futureslifecycle.ErrConflict
	}
	proposed, err := futureslifecycle.NewModeJournalV3(b, release, epoch, specs)
	if err != nil {
		return zero, err
	}
	if current != nil {
		if current.PlanID != proposed.PlanID {
			return zero, futureslifecycle.ErrConflict
		}
		proposed = *current
	} else if err := writeModeV3Journal(ctx, tx, b, proposed); err != nil {
		return zero, err
	}
	if tx.Commit(ctx) != nil {
		return zero, futureslifecycle.ErrUnknown
	}
	return proposed, nil
}

// ObserveFuturesModeV3 preserves only exact canonical wire shape hashes.
// The original protected receipt bytes remain under native authority,
// never the public-facing bot state. The independently verified native
// issuer/readback gate is not implemented and no positive state is possible.
func (s *Store) ObserveFuturesModeV3(ctx context.Context, id, owner, planID string, revision int64, index int, planBytes, outcomeBytes []byte) (futureslifecycle.ModeJournalV3, error) {
	var zero futureslifecycle.ModeJournalV3
	snapshot, err := futureslifecycle.SnapshotModeEvidenceV3(planBytes, outcomeBytes)
	if err != nil {
		return zero, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback(ctx)
	b, current, err := readModeV3Journal(ctx, tx, id, owner)
	if err != nil {
		return zero, err
	}
	if current == nil || current.PlanID != planID || current.Revision != revision {
		return zero, futureslifecycle.ErrConflict
	}
	next, err := futureslifecycle.ObserveModeV3Snapshot(b, *current, index, snapshot)
	if err != nil {
		return zero, err
	}
	if next.Revision != current.Revision {
		if err := writeModeV3Journal(ctx, tx, b, next); err != nil {
			return zero, err
		}
	}
	if tx.Commit(ctx) != nil {
		return zero, futureslifecycle.ErrUnknown
	}
	return next, nil
}

// BindFuturesModeOpeningGrantV1 records the signed additional bot-grant
// evidence under the same owner/revision CAS. It is not the global native
// nonce consumption, actual writer fence or wallet effect; no caller mounts
// it until those separate native roles and current proof are implemented.
func (s *Store) BindFuturesModeOpeningGrantV1(ctx context.Context, id, owner, planID string, revision int64, index int,
	grantBytes, signature, planBytes []byte, verifier futureslifecycle.OpeningGrantVerifierV1,
	fence futureslifecycle.OpeningCurrentFenceV1) (futureslifecycle.ModeJournalV3, error) {
	var zero futureslifecycle.ModeJournalV3
	snapshot, err := futureslifecycle.SnapshotOpeningGrantV1(grantBytes, signature, planBytes)
	if err != nil {
		return zero, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback(ctx)
	b, current, err := readModeV3Journal(ctx, tx, id, owner)
	if err != nil {
		return zero, err
	}
	if current == nil || current.PlanID != planID || current.Revision != revision {
		return zero, futureslifecycle.ErrConflict
	}
	next, err := futureslifecycle.BindModeOpeningGrantV1(b, *current, index, snapshot, verifier, fence, time.Now().UTC())
	if err != nil {
		return zero, err
	}
	if next.Revision != current.Revision {
		if err := writeModeV3Journal(ctx, tx, b, next); err != nil {
			return zero, err
		}
	}
	if tx.Commit(ctx) != nil {
		return zero, futureslifecycle.ErrUnknown
	}
	return next, nil
}

// BindFuturesModeCancelGrantV1 is the separate local signed cancel grant
// evidence CAS. Both original opening bytes and exact exit scope are
// snapshotted before locking. It cannot authorize native cancellation.
func (s *Store) BindFuturesModeCancelGrantV1(ctx context.Context, id, owner, planID string, revision int64, index int,
	grant, signature, openingPlan, openingOutcome, exitPlan []byte, verifier futureslifecycle.CancelGrantVerifierV1,
	fence futureslifecycle.CancelCurrentFenceV1) (futureslifecycle.ModeJournalV3, error) {
	var zero futureslifecycle.ModeJournalV3
	snapshot, err := futureslifecycle.SnapshotCancelGrantV1(grant, signature, openingPlan, openingOutcome, exitPlan)
	if err != nil {
		return zero, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback(ctx)
	b, current, err := readModeV3Journal(ctx, tx, id, owner)
	if err != nil {
		return zero, err
	}
	if current == nil || current.PlanID != planID || current.Revision != revision {
		return zero, futureslifecycle.ErrConflict
	}
	next, err := futureslifecycle.BindModeCancelGrantV1(b, *current, index, snapshot, verifier, fence, time.Now().UTC())
	if err != nil {
		return zero, err
	}
	if next.Revision != current.Revision {
		if err := writeModeV3Journal(ctx, tx, b, next); err != nil {
			return zero, err
		}
	}
	if tx.Commit(ctx) != nil {
		return zero, futureslifecycle.ErrUnknown
	}
	return next, nil
}

// ObserveFuturesModeCancelReceiptV1 compares original bounded exit bytes
// under the owner/revision CAS. It records only the shape digest; no raw
// receipt or terminal stop/cleanup claim is published to bot state.
func (s *Store) ObserveFuturesModeCancelReceiptV1(ctx context.Context, id, owner, planID string, revision int64, index int,
	exitPlan, receipt []byte) (futureslifecycle.ModeJournalV3, error) {
	var zero futureslifecycle.ModeJournalV3
	snapshot, err := futureslifecycle.SnapshotCancelReceiptV1(exitPlan, receipt)
	if err != nil {
		return zero, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback(ctx)
	b, current, err := readModeV3Journal(ctx, tx, id, owner)
	if err != nil {
		return zero, err
	}
	if current == nil || current.PlanID != planID || current.Revision != revision {
		return zero, futureslifecycle.ErrConflict
	}
	next, err := futureslifecycle.ObserveModeCancelReceiptV1(b, *current, index, snapshot)
	if err != nil {
		return zero, err
	}
	if next.Revision != current.Revision {
		if err := writeModeV3Journal(ctx, tx, b, next); err != nil {
			return zero, err
		}
	}
	if tx.Commit(ctx) != nil {
		return zero, futureslifecycle.ErrUnknown
	}
	return next, nil
}

// Native dispatch, direct reply and independent current recovery each share
// the exact existing owner/revision CAS. A committed dispatch is a one-use
// local claim, not a retriable queue. Every unknown remains held.
func (s *Store) transitionFuturesNativeV3(ctx context.Context, id, owner, planID string, revision int64,
	transition func(*models.Bot, futureslifecycle.ModeJournalV3) (futureslifecycle.ModeJournalV3, error)) (futureslifecycle.ModeJournalV3, error) {
	var zero futureslifecycle.ModeJournalV3
	if ctx == nil || ctx.Err() != nil {
		return zero, futureslifecycle.ErrConflict
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback(ctx)
	b, current, err := readModeV3Journal(ctx, tx, id, owner)
	if err != nil {
		return zero, err
	}
	if current == nil || current.PlanID != planID || current.Revision != revision || b.Status != models.StatusError {
		return zero, futureslifecycle.ErrConflict
	}
	next, err := transition(b, *current)
	if err != nil {
		return zero, err
	}
	if next.Revision != current.Revision {
		if err = writeModeV3Journal(ctx, tx, b, next); err != nil {
			return zero, err
		}
	}
	if tx.Commit(ctx) != nil {
		return zero, futureslifecycle.ErrUnknown
	}
	return next, nil
}
func (s *Store) ClaimFuturesNativeV3(ctx context.Context, id, owner, planID string, revision int64, index int, d futureslifecycle.NativeDispatchV3,
	ov futureslifecycle.OpeningGrantVerifierV1, cv futureslifecycle.CancelGrantVerifierV1) (futureslifecycle.ModeJournalV3, error) {
	return s.transitionFuturesNativeV3(ctx, id, owner, planID, revision, func(b *models.Bot, j futureslifecycle.ModeJournalV3) (futureslifecycle.ModeJournalV3, error) {
		return futureslifecycle.ClaimNativeDispatchV3(b, j, index, d, ov, cv, time.Now().UTC())
	})
}
func (s *Store) RecordFuturesNativeV3(ctx context.Context, id, owner, planID string, revision int64, index int, r futureslifecycle.NativeDirectV3) (futureslifecycle.ModeJournalV3, error) {
	return s.transitionFuturesNativeV3(ctx, id, owner, planID, revision, func(b *models.Bot, j futureslifecycle.ModeJournalV3) (futureslifecycle.ModeJournalV3, error) {
		return futureslifecycle.RecordNativeDirectV3(b, j, index, r)
	})
}
func (s *Store) RecordFuturesNativeRecoveryV3(ctx context.Context, id, owner, planID string, revision int64, index int, r futureslifecycle.NativeRecoveryEvidenceV3) (futureslifecycle.ModeJournalV3, error) {
	return s.transitionFuturesNativeV3(ctx, id, owner, planID, revision, func(b *models.Bot, j futureslifecycle.ModeJournalV3) (futureslifecycle.ModeJournalV3, error) {
		return futureslifecycle.RecordNativeRecoveryV3(b, j, index, r, time.Now().UTC())
	})
}

var _ futureslifecycle.NativeModeStoreV3 = (*Store)(nil)
var _ futureslifecycle.NativeRecoveryStoreV3 = (*Store)(nil)

func (s *Store) RecordFuturesNativeConsumptionV1(ctx context.Context, id, owner, planID string, revision int64, index int, r futureslifecycle.NativeConsumptionEvidenceV1) (futureslifecycle.ModeJournalV3, error) {
	return s.transitionFuturesNativeV3(ctx, id, owner, planID, revision, func(b *models.Bot, j futureslifecycle.ModeJournalV3) (futureslifecycle.ModeJournalV3, error) {
		return futureslifecycle.RecordNativeConsumptionV1(b, j, index, r, time.Now().UTC())
	})
}

var _ futureslifecycle.NativeConsumptionStoreV1 = (*Store)(nil)

// Protected worker read is exact owner/plan metadata, not an assertion of
// live native effect or worker ownership. The supervisor must independently
// verify its actual current signed admission and readiness evidence.
func (s *Store) ReadFuturesWorkerV1(ctx context.Context, id, owner string) (futureslifecycle.ModeJournalV3, models.Status, error) {
	var zero futureslifecycle.ModeJournalV3
	if ctx == nil || ctx.Err() != nil {
		return zero, models.StatusError, futureslifecycle.ErrConflict
	}
	tx, e := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if e != nil {
		return zero, models.StatusError, e
	}
	defer tx.Rollback(ctx)
	b, j, e := readModeV3Journal(ctx, tx, id, owner)
	if e != nil {
		return zero, models.StatusError, e
	}
	if j == nil {
		return zero, models.StatusError, futureslifecycle.ErrConflict
	}
	if tx.Commit(ctx) != nil {
		return zero, models.StatusError, futureslifecycle.ErrUnknown
	}
	return *j, b.Status, nil
}

// Sole positive worker status writer. The opaque transition comes only
// from the actual protected supervisor and retains append-only run and
// native evidence. All unknown commits stay unknown; no implicit retry.
func (s *Store) TransitionFuturesWorkerV1(ctx context.Context, id, owner, planID string, revision int64, t futureslifecycle.WorkerTransitionV1) (futureslifecycle.ModeJournalV3, error) {
	var zero futureslifecycle.ModeJournalV3
	if ctx == nil || ctx.Err() != nil {
		return zero, futureslifecycle.ErrConflict
	}
	tx, e := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if e != nil {
		return zero, e
	}
	defer tx.Rollback(ctx)
	b, j, e := readModeV3Journal(ctx, tx, id, owner)
	if e != nil {
		return zero, e
	}
	if j == nil || j.PlanID != planID || j.Revision != revision || b.Status == models.StatusStopped {
		return zero, futureslifecycle.ErrConflict
	}
	next, status, e := futureslifecycle.ApplyWorkerTransitionV1(b, *j, t, time.Now().UTC())
	if e != nil {
		return zero, e
	}
	if !futureslifecycle.WorkerStatusCompatibleV1(next, status) || next.Revision <= j.Revision {
		return zero, futureslifecycle.ErrConflict
	}
	raw, e := json.Marshal(map[string]any{futureslifecycle.ModeV3StateKey: next})
	if e != nil {
		return zero, e
	}
	msg := models.ErrNativeFuturesBotRequired.Error()
	if status == models.StatusRunning || status == models.StatusStopped {
		msg = ""
	}
	if status != models.StatusError && status != models.StatusRunning && status != models.StatusStopped {
		return zero, futureslifecycle.ErrConflict
	}
	res, e := tx.Exec(ctx, `UPDATE bots SET state=$4,status=$5,error=$6,updated_at=now(),
 started_at=CASE WHEN $5='running' THEN now() ELSE started_at END,
 stopped_at=CASE WHEN $5='stopped' THEN now() WHEN $5='running' THEN NULL ELSE stopped_at END
 WHERE id=$1 AND user_id=$2 AND market='FUTURES' AND status=$3`,
		b.ID, b.UserID, string(b.Status), raw, string(status), msg)
	if e != nil {
		return zero, e
	}
	if res.RowsAffected() != 1 {
		return zero, futureslifecycle.ErrConflict
	}
	if tx.Commit(ctx) != nil {
		return zero, futureslifecycle.ErrUnknown
	}
	return next, nil
}

var _ futureslifecycle.ProtectedWorkerStoreV1 = (*Store)(nil)

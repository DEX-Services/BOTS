package futureslifecycle

import (
	"context"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
	"github.com/dex/bots/internal/models"
)

// Protected per-worker storage adapter identity. A prior process cannot
// use its old adapter against a successor's local claim. Actual external
// prior-worker fencing is still mandatory and independently signed.
type DynamicStoreScopeV1 struct {
	BotID, Owner, RootID, WorkerID, WorkerLeaseSHA256 string
	WorkerGeneration                                  int64
}

func (s DynamicStoreScopeV1) Valid() bool {
	return identifier(s.BotID) && identifier(s.Owner) && validDigest(s.RootID) && identifier(s.WorkerID) && validDigest(s.WorkerLeaseSHA256) && s.WorkerGeneration >= 1
}
func (s DynamicStoreScopeV1) MatchesRoot(j DynamicStrategyJournalV1) bool {
	return s.Valid() && s.BotID == j.BotID && s.Owner == j.Owner && s.RootID == j.ID
}
func (s DynamicStoreScopeV1) MatchesWorker(j DynamicStrategyJournalV1) bool {
	r, ok := dynamicWorker(j)
	return s.MatchesRoot(j) && ok && r.WorkerID == s.WorkerID && r.Generation == s.WorkerGeneration && r.WorkerLeaseSHA256 == s.WorkerLeaseSHA256
}

type DynamicWorkerTransitionV1 struct {
	phase   string
	permit  workerPermitSnapshotV1
	holdRun ModeWorkerRunV1
}

func ApplyDynamicWorkerTransitionV1(b *models.Bot, j DynamicStrategyJournalV1, scope DynamicStoreScopeV1, t DynamicWorkerTransitionV1, now time.Time) (DynamicStrategyJournalV1, error) {
	var z DynamicStrategyJournalV1
	if j.Validate(b) != nil || j.TerminalClosure != nil || !scope.MatchesRoot(j) {
		return z, ErrConflict
	}
	n := j
	n.WorkerRuns = append([]ModeWorkerRunV1(nil), j.WorkerRuns...)
	r, has := dynamicWorker(j)
	if t.phase == "HOLD" {
		if !scope.MatchesWorker(j) || !has || r != t.holdRun || r.HeldSHA256 != "" {
			return z, ErrConflict
		}
		r.HeldSHA256 = digest([]any{"bitdx-dynamic-worker-hold-v1", r.ClaimSHA256, j.Revision})
		n.WorkerRuns[len(n.WorkerRuns)-1] = r
		n.Revision++
	} else {
		p := t.permit.p
		if len(t.permit.raw) == 0 || len(t.permit.sig) != 64 || p.Phase != t.phase || p.ExpiresUnix <= now.Unix() ||
			p.BotID != j.BotID || p.OwnerID != j.Owner || p.SpecSHA256 != j.SpecSHA || p.BotPlanID != j.ID || p.Symbol != j.Symbol ||
			p.ReleaseRef != j.ReleaseRef || p.ReleaseEpoch != j.ReleaseEpoch || p.WorkerID != scope.WorkerID || p.WorkerGeneration != scope.WorkerGeneration || p.WorkerLeaseSHA256 != scope.WorkerLeaseSHA256 {
			return z, ErrConflict
		}
		h := permitEvidenceV1(t.permit)
		switch t.phase {
		case "CLAIM", "CLAIM_DRAIN":
			if len(n.WorkerRuns) >= maxOrders || p.WorkerGeneration != int64(len(n.WorkerRuns))+1 || p.FencedThrough != p.WorkerGeneration-1 ||
				(dynamicStopIntent(j) && t.phase != "CLAIM_DRAIN") {
				return z, ErrConflict
			}
			if has && r.HeldSHA256 == "" {
				r.HeldSHA256 = digest([]any{"bitdx-dynamic-worker-superseded-v1", r.ClaimSHA256, h})
				n.WorkerRuns[len(n.WorkerRuns)-1] = r
				n.Revision++
			}
			n.WorkerRuns = append(n.WorkerRuns, ModeWorkerRunV1{WorkerID: p.WorkerID, Generation: p.WorkerGeneration, WorkerLeaseSHA256: p.WorkerLeaseSHA256, WriterID: p.WriterID,
				WriterGeneration: p.WriterGeneration, WriterLeaseSHA256: p.WriterLeaseSHA256, ClaimSHA256: h, ClaimDrain: t.phase == "CLAIM_DRAIN", ClaimExpiresUnix: p.ExpiresUnix})
			n.Revision++
		case "DRAIN":
			if !scope.MatchesWorker(j) || !has || !workerMatches(p, r) || r.HeldSHA256 != "" || r.DrainSHA256 != "" {
				return z, ErrConflict
			}
			r.DrainSHA256 = h
			n.WorkerRuns[len(n.WorkerRuns)-1] = r
			n.Revision++
		default:
			return z, ErrConflict
		}
	}
	if n.Validate(b) != nil {
		return z, ErrConflict
	}
	return n, nil
}
func dynamicChildTransitionV1(b *models.Bot, j DynamicStrategyJournalV1, scope DynamicStoreScopeV1, plan string, revision int64, now time.Time, fn func(ModeJournalV3) (ModeJournalV3, error)) (DynamicStrategyJournalV1, ModeJournalV3, error) {
	var z DynamicStrategyJournalV1
	var empty ModeJournalV3
	if j.Validate(b) != nil || j.TerminalClosure != nil || !scope.MatchesWorker(j) {
		return z, empty, ErrConflict
	}
	r, _ := dynamicWorker(j)
	if r.HeldSHA256 != "" || r.ClaimExpiresUnix <= now.Unix() {
		return z, empty, ErrConflict
	}
	i := -1
	for k, c := range j.Cycles {
		if c.Child.PlanID == plan {
			i = k
			break
		}
	}
	if i < 0 || j.Cycles[i].Child.Revision != revision {
		return z, empty, ErrConflict
	}
	c := j.Cycles[i]
	next, e := fn(c.Child)
	if e != nil {
		return z, empty, e
	}
	if next.PlanID != c.Child.PlanID || next.Revision < c.Child.Revision {
		return z, empty, ErrConflict
	}
	n := j
	n.Cycles = append([]DynamicCycleV1(nil), j.Cycles...)
	n.Revision += next.Revision - c.Child.Revision
	c.Child = next
	n.Cycles[i] = c
	if n.Validate(b) != nil {
		return z, empty, ErrConflict
	}
	return n, next, nil
}
func ApplyDynamicNativeClaimV1(b *models.Bot, j DynamicStrategyJournalV1, scope DynamicStoreScopeV1, plan string, revision int64, index int, d NativeDispatchV3, ov OpeningGrantVerifierV1, cv CancelGrantVerifierV1, now time.Time) (DynamicStrategyJournalV1, ModeJournalV3, error) {
	r, ok := dynamicWorker(j)
	if !ok || d.writer != r.WriterID || d.generation != r.WriterGeneration || d.leaseSHA != r.WriterLeaseSHA256 || len(j.Cycles) == 0 {
		return DynamicStrategyJournalV1{}, ModeJournalV3{}, ErrConflict
	}
	switch d.path {
	case w.AtomicV3BotOpenPath:
		last := j.Cycles[len(j.Cycles)-1]
		if dynamicStopIntent(j) || last.Child.PlanID != plan || last.FinalSHA != "" || last.ExpiresMillis <= now.UnixMilli() {
			return DynamicStrategyJournalV1{}, ModeJournalV3{}, ErrConflict
		}
	case w.AtomicV3BotCancelPath:
		if r.DrainSHA256 == "" {
			return DynamicStrategyJournalV1{}, ModeJournalV3{}, ErrConflict
		}
	default:
		return DynamicStrategyJournalV1{}, ModeJournalV3{}, ErrConflict
	}
	return dynamicChildTransitionV1(b, j, scope, plan, revision, now, func(child ModeJournalV3) (ModeJournalV3, error) {
		return ClaimNativeDispatchV3(b, child, index, d, ov, cv, now)
	})
}
func ApplyDynamicNativeDirectV1(b *models.Bot, j DynamicStrategyJournalV1, scope DynamicStoreScopeV1, plan string, revision int64, index int, d NativeDirectV3, now time.Time) (DynamicStrategyJournalV1, ModeJournalV3, error) {
	return dynamicChildTransitionV1(b, j, scope, plan, revision, now, func(child ModeJournalV3) (ModeJournalV3, error) { return RecordNativeDirectV3(b, child, index, d) })
}
func ApplyDynamicNativeRecoveryV1(b *models.Bot, j DynamicStrategyJournalV1, scope DynamicStoreScopeV1, plan string, revision int64, index int, d NativeRecoveryEvidenceV3, now time.Time) (DynamicStrategyJournalV1, ModeJournalV3, error) {
	return dynamicChildTransitionV1(b, j, scope, plan, revision, now, func(child ModeJournalV3) (ModeJournalV3, error) {
		return RecordNativeRecoveryV3(b, child, index, d, now)
	})
}
func ApplyDynamicNativeConsumptionV1(b *models.Bot, j DynamicStrategyJournalV1, scope DynamicStoreScopeV1, plan string, revision int64, index int, d NativeConsumptionEvidenceV1, now time.Time) (DynamicStrategyJournalV1, ModeJournalV3, error) {
	return dynamicChildTransitionV1(b, j, scope, plan, revision, now, func(child ModeJournalV3) (ModeJournalV3, error) {
		return RecordNativeConsumptionV1(b, child, index, d, now)
	})
}

// Only the concrete scoped dynamic store adapter implements this together
// with the existing typed NativeModeStore/Recovery/Consumption CAS methods.
type DynamicStrategyStoreV1 interface {
	NativeModeStoreV3
	NativeRecoveryStoreV3
	NativeConsumptionStoreV1
	DynamicScopeV1() DynamicStoreScopeV1
	ReadDynamicV1(context.Context) (DynamicStrategyJournalV1, error)
	WorkerDynamicV1(context.Context, int64, DynamicWorkerTransitionV1) (DynamicStrategyJournalV1, error)
	PrepareDynamicCycleV1(context.Context, int64, DynamicCandidateV1) (DynamicStrategyJournalV1, error)
	FinalizeDynamicCycleV1(context.Context, int64, DynamicCycleFinalV1) (DynamicStrategyJournalV1, error)
}

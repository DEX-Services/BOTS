package futureslifecycle

import (
	"bytes"
	"context"
	"errors"
	"math"
	"sync"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
)

type DynamicProtectedSlotV1 struct {
	Scope                                                                              DynamicStoreScopeV1
	SpecSHA, ReleaseRef, Symbol                                                        string
	ReleaseEpoch                                                                       int64
	Cycle                                                                              int
	CycleBindingSHA, TriggerSHA, MarketSHA, ChildPlanID, ClientID, OrderID, RequestSHA string
	Index, Level                                                                       int
	Spec                                                                               ModeSpecV3
}

// New explicit protected plan producer contract, not an existing route.
// A valid implementation independently admits the exact candidate/root
// cycle/worker/owner request and supplies native plan + grant/current proof.
// This worker does not mint a plan approval, key, quote or native receipt.
type DynamicProtectedProviderV1 interface {
	Market(context.Context, DynamicStoreScopeV1) (StrategyMarketInputV1, error)
	Opening(context.Context, DynamicProtectedSlotV1) (ProtectedNativeTaskV1, error)
	Cancel(context.Context, DynamicProtectedSlotV1) (ProtectedNativeTaskV1, error)
	ObserveOpening(context.Context, DynamicProtectedSlotV1) (ProtectedNativeObservationV1, error)
	ObserveCancel(context.Context, DynamicProtectedSlotV1) (ProtectedNativeObservationV1, error)
	Consumed(context.Context, DynamicProtectedSlotV1, string) (ProtectedBotConsumptionObservationV1, error)
	CycleCurrentRoster(context.Context, DynamicStoreScopeV1, string) ([]ProtectedNativeObservationV1, error)
	WorkerPhase(context.Context, DynamicStoreScopeV1, string, string) (WorkerPermitInputV1, error)
}
type ProtectedDynamicRunnerV1 struct {
	native         *NativeBotCoordinatorV3
	store          DynamicStrategyStoreV1
	provider       *ProtectedDynamicStockProviderV1
	workerVerifier WorkerPermitVerifierV1
	marketVerifier StrategyMarketVerifierV1
	terminal       *ProtectedDynamicTerminalClosureV1
	mu             sync.Mutex
	active         bool
}

func NewProtectedDynamicRunnerV1(native *NativeBotCoordinatorV3, p DynamicProtectedProviderV1, v WorkerPermitVerifierV1, m StrategyMarketVerifierV1) (*ProtectedDynamicRunnerV1, error) {
	if native == nil || !native.cfg.Enabled || nilWorkerDependency(p) || !workerSignerIndependentV1(native.cfg, v) ||
		!workerSignerIndependentV1(native.cfg, WorkerPermitVerifierV1{m.ref, m.key}) || m.ref == v.signerRef || bytes.Equal(m.key, v.key) {
		return nil, ErrConflict
	}
	// Opening must use the actual deterministic stock preparation and
	// independently verified final-approval adapter, not an arbitrary
	// provider that can return an otherwise well-shaped dispatch.
	protected, ok := p.(*ProtectedDynamicStockProviderV1)
	if !ok || protected == nil || protected.native != native || !protected.prestate.matchesNative(native) || nilWorkerDependency(protected.makerRoster) ||
		protected.workerRef != v.signerRef || protected.marketRef != m.ref ||
		protected.workerKeySHA != shaBytes(v.key) || protected.marketKeySHA != shaBytes(m.key) {
		return nil, ErrConflict
	}
	store, ok := native.store.(DynamicStrategyStoreV1)
	if !ok || nilWorkerDependency(store) {
		return nil, ErrConflict
	}
	s := store.DynamicScopeV1()
	if !s.Valid() || s.BotID != native.cfg.BotID || s.Owner != native.cfg.OwnerID {
		return nil, ErrConflict
	}
	return &ProtectedDynamicRunnerV1{native: native, store: store, provider: protected, workerVerifier: v, marketVerifier: m}, nil
}

// Separate explicit configuration for the complete terminal path. The
// old constructor remains held-only; an unmounted/missing independently
// admitted inventory/fence source is not substituted by a local callback.
func NewProtectedDynamicRunnerWithTerminalV1(native *NativeBotCoordinatorV3, p DynamicProtectedProviderV1, v WorkerPermitVerifierV1, m StrategyMarketVerifierV1, terminal *ProtectedDynamicTerminalClosureV1) (*ProtectedDynamicRunnerV1, error) {
	a, e := NewProtectedDynamicRunnerV1(native, p, v, m)
	if e != nil {
		return nil, e
	}
	if terminal == nil || terminal.root == nil || terminal.root.stock != a.provider || nilWorkerDependency(terminal.source) || nilWorkerDependency(terminal.store) {
		return nil, ErrConflict
	}
	a.terminal = terminal
	return a, nil
}
func (a *ProtectedDynamicRunnerV1) permit(j DynamicStrategyJournalV1, in WorkerPermitInputV1, phase string) (workerPermitSnapshotV1, error) {
	helper := ProtectedStrategySupervisorV1{native: a.native, verifier: a.workerVerifier}
	return helper.verifyPermit(dynamicIdentityView(j), in, phase, time.Now().Unix())
}
func (a *ProtectedDynamicRunnerV1) dynamicSlot(j DynamicStrategyJournalV1, cycle DynamicCycleV1, i int) DynamicProtectedSlotV1 {
	e := cycle.Child.Entries[i]
	return DynamicProtectedSlotV1{Scope: a.store.DynamicScopeV1(), SpecSHA: j.SpecSHA, ReleaseRef: j.ReleaseRef, Symbol: j.Symbol, ReleaseEpoch: j.ReleaseEpoch, Cycle: cycle.Sequence,
		CycleBindingSHA: cycle.Child.Plan.DynamicCycleSHA, TriggerSHA: cycle.TriggerSHA, MarketSHA: cycle.MarketSHA, ChildPlanID: cycle.Child.PlanID, ClientID: e.ClientID, OrderID: e.OrderID,
		RequestSHA: cycle.Child.Plan.RequestSHA[i], Index: i, Level: cycle.Levels[i], Spec: cycle.Specs[i]}
}
func (a *ProtectedDynamicRunnerV1) read(ctx context.Context) (DynamicStrategyJournalV1, ModeWorkerRunV1, error) {
	var empty ModeWorkerRunV1
	j, e := a.store.ReadDynamicV1(ctx)
	if e != nil || !a.store.DynamicScopeV1().MatchesWorker(j) || j.SpecSHA != a.native.cfg.SpecSHA256 ||
		j.ReleaseRef != a.native.cfg.ReleaseRef || j.ReleaseEpoch != a.native.cfg.ReleaseEpoch || j.Symbol != a.native.cfg.Symbol {
		return j, empty, ErrUnknown
	}
	r, ok := dynamicWorker(j)
	if !ok || r.HeldSHA256 != "" || r.ClaimExpiresUnix <= time.Now().Unix() {
		return j, empty, ErrUnknown
	}
	return j, r, nil
}
func (a *ProtectedDynamicRunnerV1) hold(ctx context.Context) {
	cc, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	j, e := a.store.ReadDynamicV1(cc)
	if e != nil || !a.store.DynamicScopeV1().MatchesWorker(j) {
		return
	}
	r, ok := dynamicWorker(j)
	if !ok || r.HeldSHA256 != "" || j.TerminalClosure != nil {
		return
	}
	_, _ = a.store.WorkerDynamicV1(cc, j.Revision, DynamicWorkerTransitionV1{phase: "HOLD", holdRun: r})
}
func (a *ProtectedDynamicRunnerV1) scopeDispatch(j DynamicStrategyJournalV1, r ModeWorkerRunV1, d NativeDispatchV3) bool {
	return d.botID == j.BotID && d.owner == j.Owner && d.specSHA == j.SpecSHA && d.symbol == j.Symbol && d.release == j.ReleaseRef && d.epoch == j.ReleaseEpoch &&
		d.writer == r.WriterID && d.generation == r.WriterGeneration && d.leaseSHA == r.WriterLeaseSHA256
}
func (a *ProtectedDynamicRunnerV1) market(ctx context.Context, j DynamicStrategyJournalV1, r ModeWorkerRunV1) (verifiedStrategyMarketV1, error) {
	in, e := a.provider.Market(ctx, a.store.DynamicScopeV1())
	if e != nil {
		return verifiedStrategyMarketV1{}, ErrUnknown
	}
	return verifyStrategyMarketV1(j, r, a.marketVerifier, a.native.cfg.CheckpointSigner, in, time.Now().UTC())
}

// The native consumption reader approval binds one exact child local plan,
// not the whole dynamic bot. For a different admitted cycle, require an
// independent worker-role signed READBACK scope for the exact new approval
// and same current source/lease. Never take a reader ref from the signed
// consumption reply itself as the expected pin.
func (a *ProtectedDynamicRunnerV1) recover(ctx context.Context, j DynamicStrategyJournalV1, r ModeWorkerRunV1, cy DynamicCycleV1, i int, o ProtectedBotConsumptionObservationV1) (ModeJournalV3, error) {
	c := a.native
	ref := o.Pin.ReaderApprovalRef
	if ref == c.cfg.ConsumptionReaderApprovalRef {
		return c.RecoverConsumed(ctx, cy.Child, i, o)
	}
	if !identifier(ref) || !validDigest(c.cfg.ConsumptionSignerSHA256) || o.Pin.ConsumptionSignerRef != c.cfg.ConsumptionSignerRef ||
		o.Pin.LocalPlanSHA256 != cy.Child.PlanID {
		return ModeJournalV3{}, ErrConflict
	}
	p := o.Pin.Current
	evidence := digest([]any{"bitdx-dynamic-exact-readback-scope-v1", j.ID, cy.Child.PlanID, ref, o.Dispatch.sha, p.WriterID, p.WriterGeneration, p.LeaseSHA256,
		p.CurrentCheckpointRef, p.CurrentSourceSHA256, p.CurrentBookSHA256})
	in, e := a.provider.WorkerPhase(ctx, a.store.DynamicScopeV1(), "READBACK", evidence)
	if e != nil {
		return ModeJournalV3{}, ErrUnknown
	}
	v, e := a.permit(j, in, "READBACK")
	if e != nil || !workerMatches(v.p, r) || v.p.EvidenceSHA256 != evidence || v.p.CurrentCheckpointRef != p.CurrentCheckpointRef ||
		v.p.CurrentSourceSequence != p.CurrentSourceSequence || v.p.CurrentBookSequence != p.CurrentBookSequence ||
		v.p.CurrentSourceSHA256 != p.CurrentSourceSHA256 || v.p.CurrentBookSHA256 != p.CurrentBookSHA256 ||
		v.p.WriterID != p.WriterID || v.p.WriterGeneration != p.WriterGeneration || v.p.WriterLeaseSHA256 != p.LeaseSHA256 {
		return ModeJournalV3{}, ErrConflict
	}
	// Same concrete client/store, keys and scope. Only exact separately
	// signed expected reader approval changes for this read-only proof.
	copyClient := *c
	copyClient.cfg.ConsumptionReaderApprovalRef = ref
	bounded, cancel := context.WithDeadline(ctx, time.Unix(v.p.ExpiresUnix, 0))
	defer cancel()
	return copyClient.RecoverConsumed(bounded, cy.Child, i, o)
}
func (a *ProtectedDynamicRunnerV1) finalCycle(j DynamicStrategyJournalV1, rows []ProtectedNativeObservationV1, now time.Time) (DynamicCycleFinalV1, error) {
	var z DynamicCycleFinalV1
	if len(j.Cycles) == 0 {
		return z, ErrConflict
	}
	c := j.Cycles[len(j.Cycles)-1]
	if len(rows) != len(c.Child.Entries) {
		return z, ErrUnknown
	}
	var pin w.OwnerModeRecoveryPinV3
	var book []w.OwnerModeRecoveryBookRowV3
	haveBook := false
	var minExpiry, decision, total int64
	parts := make([]string, 0, len(rows))
	for i, ob := range rows {
		en := c.Child.Entries[i]
		spec := c.Specs[i]
		if en.OpeningRecoverySHA == "" || observedNativeOriginal(en.OpeningDirectSHA, en.OpeningConsumptionSHA) == "" || ob.Dispatch.sha != en.OpeningDispatchSHA || shaBytes(ob.Dispatch.plan) != en.NativePlanSHA {
			return z, ErrUnknown
		}
		s, e := a.native.SnapshotRecovery(ob.Dispatch, ob.Pin, ob.Checkpoint, ob.CheckpointSignature, ob.Reply)
		if e != nil {
			return z, e
		}
		if i == 0 {
			pin = s.pin
		} else if !sameCurrentWorkerPin(pin, s.pin) {
			return z, ErrConflict
		}
		v, e := w.VerifyOwnerModeRecoveryV3(s.pin, s.plan, s.reader, s.manifest, s.signature, now.Unix())
		if e != nil {
			return z, ErrUnknown
		}
		raw, ok := v.OriginalOutcome()
		if !ok || shaBytes(raw) != en.NativeOutcomeSHA {
			return z, ErrConflict
		}
		p, e := w.DecodeOwnerModePlanV3(s.plan)
		if e != nil || p.Intent.OrderID != en.OrderID || modeSpecDigest(modeIntentSpec(p.Intent)) != modeSpecDigest(spec) {
			return z, ErrConflict
		}
		o, e := w.DecodeOwnerModeOutcomeV3(raw, p)
		if e != nil || o.Outcome != "COMMITTED" {
			return z, ErrUnknown
		}
		if spec.PostOnly {
			if o.RestingRaw != spec.QtyRaw || o.FilledRaw != 0 || o.CanceledRaw != 0 {
				return z, ErrUnknown
			}
		} else {
			// Actual full IOC execution only. Known partial execution is retained
			// in the child journal, but cannot advance schedule or create a new
			// slice from the requested quantity. No invented fills or retries.
			if o.FilledRaw != spec.QtyRaw || o.CanceledRaw != 0 || o.RestingRaw != 0 {
				return z, ErrUnknown
			}
			if total > math.MaxInt64-o.FilledRaw {
				return z, ErrConflict
			}
			total += o.FilledRaw
		}
		if o.DecisionUnix > math.MaxInt64/1000 {
			return z, ErrConflict
		}
		when := o.DecisionUnix * 1000
		if when > decision {
			decision = when
		}
		exp, ok := v.ObservationExpiresUnix()
		if !ok || exp > math.MaxInt64/1000 {
			return z, ErrConflict
		}
		exp *= 1000
		if minExpiry == 0 || exp < minExpiry {
			minExpiry = exp
		}
		if _, rows, ok := v.CurrentBook(); ok {
			book = rows
			haveBook = true
		}
		parts = append(parts, digest([]any{en.OrderID, shaBytes(raw), shaBytes(s.reader), shaBytes(s.manifest), shaBytes(s.signature)}))
	}
	if !haveBook || minExpiry <= now.UnixMilli() {
		return z, ErrUnknown
	}
	current := map[string]w.OwnerModeRecoveryBookRowV3{}
	for _, r := range book {
		current[r.ID] = r
	}
	for i, e := range c.Child.Entries {
		r, ok := current[e.OrderID]
		if c.Specs[i].PostOnly {
			if !ok || !dynamicRestingMatchesV1(c.Specs[i], j.Owner, e.ClientID, r) {
				return z, ErrUnknown
			}
		} else if ok {
			return z, ErrConflict
		}
	}
	return DynamicCycleFinalV1{rootID: j.ID, planID: c.Child.PlanID, sha: digest([]any{"bitdx-dynamic-cycle-complete-v1", c.Child.PlanID, parts, pin.CurrentSourceSHA256, pin.CurrentBookSHA256}),
		revision: j.Revision, childRevision: c.Child.Revision, decisionMillis: decision, filledRaw: total, expiresMillis: minExpiry}, nil
}
func dynamicRestingMatchesV1(s ModeSpecV3, owner, client string, r w.OwnerModeRecoveryBookRowV3) bool {
	return s.PostOnly && r.Account == owner && r.ClientID == client && r.Side == s.Side && r.PriceRaw == s.LimitPriceRaw && r.MaxPriceRaw == s.MaxPriceRaw &&
		r.QtyRaw == s.QtyRaw && r.Leverage == s.Leverage && r.FilledRaw == 0 && r.RemainingRaw == s.QtyRaw
}
func (a *ProtectedDynamicRunnerV1) executeCycle(ctx context.Context, stop <-chan struct{}) error {
	j, r, e := a.read(ctx)
	if e != nil || len(j.Cycles) == 0 || dynamicStopIntent(j) {
		return ErrUnknown
	}
	cycle := j.Cycles[len(j.Cycles)-1]
	if cycle.FinalSHA != "" {
		return ErrConflict
	}
	for i := range cycle.Child.Entries {
		if ctx.Err() != nil || stopPending(stop) {
			return ErrUnknown
		}
		en := cycle.Child.Entries[i]
		slot := a.dynamicSlot(j, cycle, i)
		if en.OpeningDispatchSHA == "" {
			if en.NativeOutcomeSHA != "" || cycle.ExpiresMillis <= time.Now().UnixMilli() {
				return ErrUnknown
			}
			// A fresh native grant cannot silently refresh stale economic
			// planning data. Bound both provider wait and first send by the
			// immutable verified market/terminal expiry persisted in cycle.
			openCtx, openCancel := context.WithDeadline(ctx, time.UnixMilli(cycle.ExpiresMillis))
			task, e := a.provider.Opening(openCtx, slot)
			if e != nil {
				openCancel()
				return ErrUnknown
			}
			if openCtx.Err() != nil || !a.scopeDispatch(j, r, task.Dispatch) || task.Dispatch.path != w.AtomicV3BotOpenPath || stopPending(stop) {
				openCancel()
				return ErrConflict
			}
			_, e = a.native.Execute(openCtx, cycle.Child, i, task.Dispatch, task.WriterLease)
			openCancel()
			if e != nil {
				return e
			}
			j, r, e = a.read(ctx)
			if e != nil {
				return e
			}
			cycle = j.Cycles[len(j.Cycles)-1]
			en = cycle.Child.Entries[i]
		}
		if observedNativeOriginal(en.OpeningDirectSHA, en.OpeningConsumptionSHA) == "" {
			ob, e := a.provider.Consumed(ctx, slot, "OPEN")
			if e != nil || ob.Dispatch.sha != en.OpeningDispatchSHA {
				return ErrUnknown
			}
			if _, e = a.recover(ctx, j, r, cycle, i, ob); e != nil {
				return e
			}
			j, r, e = a.read(ctx)
			if e != nil {
				return e
			}
			cycle = j.Cycles[len(j.Cycles)-1]
			en = cycle.Child.Entries[i]
		}
		if en.OpeningRecoverySHA == "" {
			ob, e := a.provider.ObserveOpening(ctx, slot)
			if e != nil || ob.Dispatch.sha != en.OpeningDispatchSHA || !a.scopeDispatch(j, r, ob.Dispatch) {
				return ErrUnknown
			}
			if _, e = a.native.ObserveCurrent(ctx, cycle.Child, i, ob.Dispatch, ob.Pin, ob.Checkpoint, ob.CheckpointSignature, ob.Reply); e != nil {
				return e
			}
			j, r, e = a.read(ctx)
			if e != nil {
				return e
			}
			cycle = j.Cycles[len(j.Cycles)-1]
		}
	}
	if stopPending(stop) {
		return ErrUnknown
	}
	rows, e := a.provider.CycleCurrentRoster(ctx, a.store.DynamicScopeV1(), cycle.Child.PlanID)
	if e != nil {
		return ErrUnknown
	}
	final, e := a.finalCycle(j, rows, time.Now().UTC())
	if e != nil {
		return e
	}
	_, e = a.store.FinalizeDynamicCycleV1(ctx, j.Revision, final)
	return e
}

// One protected fixed owner/cycle runner, actual native coordinator only.
// No status promotion here: dynamic aggregate live worker/readiness and
// separate producer deployment remain prerequisite. All steps hold on
// partial/refused/unknown and retain every child plan/receipt.
func (a *ProtectedDynamicRunnerV1) Run(ctx context.Context, claim WorkerPermitInputV1, stop <-chan struct{}) (ret error) {
	if a == nil || ctx == nil || ctx.Err() != nil || stop == nil {
		return ErrConflict
	}
	a.mu.Lock()
	if a.active {
		a.mu.Unlock()
		return ErrConflict
	}
	a.active = true
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.active = false; a.mu.Unlock() }()
	j, e := a.store.ReadDynamicV1(ctx)
	if e != nil || j.TerminalClosure != nil || !a.store.DynamicScopeV1().MatchesRoot(j) || j.SpecSHA != a.native.cfg.SpecSHA256 ||
		j.Symbol != a.native.cfg.Symbol || j.ReleaseRef != a.native.cfg.ReleaseRef || j.ReleaseEpoch != a.native.cfg.ReleaseEpoch {
		return ErrConflict
	}
	var choice WorkerPermitV1
	if !canonicalNativeRequest(claim.Permit, 8192, &choice) || (choice.Phase != "CLAIM" && choice.Phase != "CLAIM_DRAIN") {
		return ErrConflict
	}
	p, e := a.permit(j, claim, choice.Phase)
	if e != nil {
		return e
	}
	j, e = a.store.WorkerDynamicV1(ctx, j.Revision, DynamicWorkerTransitionV1{phase: choice.Phase, permit: p})
	if e != nil {
		return e
	}
	r, ok := dynamicWorker(j)
	if !ok {
		return ErrUnknown
	}
	defer a.hold(ctx)
	wc, cancel := context.WithDeadline(ctx, time.Unix(r.ClaimExpiresUnix, 0))
	defer cancel()
	if choice.Phase == "CLAIM_DRAIN" {
		return a.drain(wc)
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		if wc.Err() != nil {
			return ErrUnknown
		}
		if stopPending(stop) {
			return a.drain(wc)
		}
		j, r, e = a.read(wc)
		if e != nil {
			return e
		}
		if len(j.Cycles) > 0 && j.Cycles[len(j.Cycles)-1].FinalSHA == "" {
			if e = a.executeCycle(wc, stop); e != nil {
				if stopPending(stop) && wc.Err() == nil {
					return a.drain(wc)
				}
				return e
			}
		} else {
			m, e := a.market(wc, j, r)
			if e != nil {
				return e
			}
			var terminal VerifiedGridTerminalV1
			if j.Config.Strategy == "futures_grid" && len(j.Cycles) > 0 {
				used := map[string]bool{}
				for _, cy := range j.Cycles {
					if cy.ParentOrderID != "" {
						used[cy.ParentOrderID] = true
					}
				}
			scan:
				for _, cy := range j.Cycles {
					for _, en := range cy.Child.Entries {
						if used[en.OrderID] {
							continue
						}
						var pe error
						terminal, _, pe = a.provider.observeGridMakerOrder(wc, j, r, m, en.OrderID, true)
						if errors.Is(pe, ErrDynamicNotDueV1) {
							continue
						}
						if pe != nil {
							return ErrUnknown
						}
						break scan
					}
				}
			}
			cand, e := planDynamicCandidateV1(j, r, m, terminal)
			if e == nil {
				if stopPending(stop) {
					return a.drain(wc)
				}
				if _, e = a.store.PrepareDynamicCycleV1(wc, j.Revision, cand); e != nil {
					return e
				}
			} else if !errors.Is(e, ErrDynamicNotDueV1) {
				return e
			}
		}
		select {
		case <-wc.Done():
			return ErrUnknown
		case <-stop:
			return a.drain(wc)
		case <-ticker.C:
		}
	}
}
func (a *ProtectedDynamicRunnerV1) drain(ctx context.Context) error {
	j, r, e := a.read(ctx)
	if e != nil {
		return e
	}
	evidence := digest([]any{"bitdx-dynamic-owned-drain-v1", j.ID, r.ClaimSHA256, j.Revision})
	in, e := a.provider.WorkerPhase(ctx, a.store.DynamicScopeV1(), "DRAIN", evidence)
	if e != nil {
		return ErrUnknown
	}
	p, e := a.permit(j, in, "DRAIN")
	if e != nil || p.p.EvidenceSHA256 != evidence {
		return ErrConflict
	}
	j, e = a.store.WorkerDynamicV1(ctx, j.Revision, DynamicWorkerTransitionV1{phase: "DRAIN", permit: p})
	if e != nil {
		return e
	}
	dc, cancel := context.WithDeadline(ctx, time.Unix(p.p.ExpiresUnix, 0))
	defer cancel()
	for i := range j.Cycles {
		for k := range j.Cycles[i].Child.Entries {
			j, r, e = a.read(dc)
			if e != nil {
				return e
			}
			cy := j.Cycles[i]
			en := cy.Child.Entries[k]
			slot := a.dynamicSlot(j, cy, k)
			if en.OpeningDispatchSHA == "" {
				continue
			} // never dispatch a missing initial effect during stop
			if observedNativeOriginal(en.OpeningDirectSHA, en.OpeningConsumptionSHA) == "" {
				ob, e := a.provider.Consumed(dc, slot, "OPEN")
				if e != nil || ob.Dispatch.sha != en.OpeningDispatchSHA {
					return ErrUnknown
				}
				if _, e = a.recover(dc, j, r, cy, k, ob); e != nil {
					return e
				}
				j, r, e = a.read(dc)
				if e != nil {
					return e
				}
				cy = j.Cycles[i]
				en = cy.Child.Entries[k]
			}
			if en.OpeningRecoverySHA == "" {
				ob, e := a.provider.ObserveOpening(dc, slot)
				if e != nil || ob.Dispatch.sha != en.OpeningDispatchSHA {
					return ErrUnknown
				}
				if _, e = a.native.ObserveCurrent(dc, cy.Child, k, ob.Dispatch, ob.Pin, ob.Checkpoint, ob.CheckpointSignature, ob.Reply); e != nil {
					return e
				}
				j, r, e = a.read(dc)
				if e != nil {
					return e
				}
				cy = j.Cycles[i]
				en = cy.Child.Entries[k]
			}
			if !cy.Specs[k].PostOnly {
				continue
			} // original native MARKET IOC leaves no resting order; existing lots are preserved
			if en.CancelRecoverySHA != "" {
				continue
			} // exact original CANCEL already proven, no duplicate
			if en.CancelDispatchSHA == "" {
				// Fully filled grid parent may already have an actual terminal maker
				// proof. Never infer terminal absence from an unavailable roster.
				m, e := a.market(dc, j, r)
				if e != nil {
					return e
				}
				_, roster, e := a.provider.observeGridMakerOrder(dc, j, r, m, en.OrderID, false)
				if e == nil { // actual fully filled native maker terminal
					continue
				}
				if !errors.Is(e, ErrDynamicNotDueV1) || len(roster.rows) != 1 || roster.rows[0].State != "OPEN" {
					return ErrUnknown // missing/refused/unknown is not OPEN
				}
				task, e := a.provider.Cancel(dc, slot)
				if e != nil || !a.scopeDispatch(j, r, task.Dispatch) || !matchDynamicRosterCancelV1(roster, task.Dispatch, time.Now().UTC()) {
					return ErrUnknown
				}
				if _, e = a.native.Execute(dc, cy.Child, k, task.Dispatch, task.WriterLease); e != nil {
					return e
				}
				j, r, e = a.read(dc)
				if e != nil {
					return e
				}
				cy = j.Cycles[i]
				en = cy.Child.Entries[k]
			}
			if observedNativeOriginal(en.CancelDirectSHA, en.CancelConsumptionSHA) == "" {
				ob, e := a.provider.Consumed(dc, slot, "CANCEL")
				if e != nil || ob.Dispatch.sha != en.CancelDispatchSHA {
					return ErrUnknown
				}
				if _, e = a.recover(dc, j, r, cy, k, ob); e != nil {
					return e
				}
				j, r, e = a.read(dc)
				if e != nil {
					return e
				}
				cy = j.Cycles[i]
				en = cy.Child.Entries[k]
			}
			if en.CancelRecoverySHA == "" {
				ob, e := a.provider.ObserveCancel(dc, slot)
				if e != nil || ob.Dispatch.sha != en.CancelDispatchSHA {
					return ErrUnknown
				}
				if _, e = a.native.ObserveCurrent(dc, cy.Child, k, ob.Dispatch, ob.Pin, ob.Checkpoint, ob.CheckpointSignature, ob.Reply); e != nil {
					return e
				}
			}
		}
	}
	// Exact optional source-only terminal path. Default configuration
	// remains held; all confirmed CANCELs/lots remain durable regardless.
	if a.terminal == nil {
		return ErrUnknown
	}
	j, r, e = a.read(dc)
	if e != nil {
		return e
	}
	m, e := a.market(dc, j, r)
	if e != nil {
		return e
	}
	_, e = a.terminal.Complete(dc, j, r, m)
	return e
}

package futureslifecycle

import (
	"bytes"
	"context"
	w "github.com/dex/bots/internal/futuresv2wire"
	"math"
	"time"
)

// Exact committed native maker-roster verification input. An independently
// admitted provider must obtain actual scoped native reader/signer output,
// exact original canonical plans and their separate original recoveries.
// This is a typed private source boundary; no endpoint, signer or role
// is created or inferred from this source.
type DynamicStockMakerRosterRequestV1 struct {
	Scope                                                    DynamicStoreScopeV1
	SpecSHA, ReleaseRef, Symbol, WriterID, WriterLeaseSHA256 string
	ReleaseEpoch, WriterGeneration, Revision                 int64
	CheckpointRef, SourceSHA256, BookSHA256                  string
	SourceSequence, BookSequence, ExpiresUnix                int64
	Entries                                                  []w.BotMakerRosterExpectedV1
}
type DynamicStockMakerRosterReplyV1 struct {
	Scope               w.BotMakerRosterScopeV1
	Current             w.OwnerModeRecoveryPinV3
	Inputs              w.BotMakerRosterInputsV1
	Manifest, Signature []byte
	ReadAdmission       WorkerPermitInputV1
}
type DynamicStockMakerRosterSourceV1 interface {
	ObserveStockMakerRoster(context.Context, DynamicStockMakerRosterRequestV1) (DynamicStockMakerRosterReplyV1, error)
}
type dynamicMakerLocalEntryV1 struct {
	expected      w.BotMakerRosterExpectedV1
	order         ModeEntryV3
	spec          ModeSpecV3
	level         int
	cycleFinalSHA string
}
type verifiedDynamicMakerRosterV1 struct {
	rows     []w.VerifiedBotMakerOrderV1
	proofSHA string
	expiry   int64 // milliseconds
	request  DynamicStockMakerRosterRequestV1
}

func dynamicMakerRosterSignerPinV1(c NativeBotV3Config, p DynamicStockPreparationPinsV1, v WorkerPermitVerifierV1, m StrategyMarketVerifierV1, x DynamicStockSignerPinV1) (DynamicStockSignerPinV1, bool) {
	if len(x.Key) != 32 {
		return DynamicStockSignerPinV1{}, false
	}
	x.Key = bytes.Clone(x.Key)
	if !workerSignerIndependentV1(c, WorkerPermitVerifierV1{x.Ref, x.Key}) || x.Ref == v.signerRef || x.Ref == m.ref || bytes.Equal(x.Key, v.key) || bytes.Equal(x.Key, m.key) ||
		x.Ref == p.Preparation.Ref || x.Ref == p.Policy.Ref || bytes.Equal(x.Key, p.Preparation.Key) || bytes.Equal(x.Key, p.Policy.Key) {
		return DynamicStockSignerPinV1{}, false
	}
	for _, o := range p.Owners {
		if x.Ref == o.Ref || bytes.Equal(x.Key, o.Key) {
			return DynamicStockSignerPinV1{}, false
		}
	}
	return x, true
}
func dynamicMakerRosterRequestV1(j DynamicStrategyJournalV1, scope DynamicStoreScopeV1, r ModeWorkerRunV1, m verifiedStrategyMarketV1, ids []string, now time.Time) (DynamicStockMakerRosterRequestV1, []dynamicMakerLocalEntryV1, error) {
	var z DynamicStockMakerRosterRequestV1
	current, ok := dynamicWorker(j)
	if !scope.MatchesWorker(j) || !ok || current != r || r.HeldSHA256 != "" || r.ClaimExpiresUnix <= now.Unix() || j.Revision < 1 ||
		len(ids) == 0 || len(ids) > 64 || !validDigest(m.sha) || m.m.ExpiresMillis <= now.UnixMilli() ||
		m.m.BotID != j.BotID || m.m.OwnerID != j.Owner || m.m.SpecSHA256 != j.SpecSHA || m.m.DynamicID != j.ID ||
		m.m.WorkerID != r.WorkerID || m.m.WorkerGeneration != r.Generation || m.m.WorkerLeaseSHA256 != r.WorkerLeaseSHA256 ||
		m.m.ReleaseRef != j.ReleaseRef || m.m.ReleaseEpoch != j.ReleaseEpoch || m.m.Symbol != j.Symbol ||
		m.m.WriterID != r.WriterID || m.m.WriterGeneration != r.WriterGeneration || m.m.WriterLeaseSHA256 != r.WriterLeaseSHA256 ||
		!identifier(m.m.CheckpointRef) || !validDigest(m.m.SourceSHA256) || !validDigest(m.m.BookSHA256) || m.m.SourceSequence < 1 || m.m.BookSequence < 1 {
		return z, nil, ErrConflict
	}
	out := DynamicStockMakerRosterRequestV1{Scope: scope, SpecSHA: j.SpecSHA, ReleaseRef: j.ReleaseRef, Symbol: j.Symbol, WriterID: r.WriterID, WriterLeaseSHA256: r.WriterLeaseSHA256,
		ReleaseEpoch: j.ReleaseEpoch, WriterGeneration: r.WriterGeneration, Revision: j.Revision, CheckpointRef: m.m.CheckpointRef, SourceSHA256: m.m.SourceSHA256, BookSHA256: m.m.BookSHA256,
		SourceSequence: m.m.SourceSequence, BookSequence: m.m.BookSequence, ExpiresUnix: min(m.m.ExpiresMillis/1000, r.ClaimExpiresUnix), Entries: make([]w.BotMakerRosterExpectedV1, 0, len(ids))}
	if out.ExpiresUnix <= now.Unix() {
		return z, nil, ErrUnknown
	}
	local, e := dynamicMakerRosterLocalEntriesV1(j, ids)
	if e != nil {
		return z, nil, e
	}
	for _, x := range local {
		out.Entries = append(out.Entries, x.expected)
	}
	return out, local, nil
}

// Shared local-only identity selection. A concrete provider independently
// verifies the exact worker READBACK and current checkpoint separately;
// constructing this list from the durable journal is not native proof.
func dynamicMakerRosterLocalEntriesV1(j DynamicStrategyJournalV1, ids []string) ([]dynamicMakerLocalEntryV1, error) {
	if len(ids) < 1 || len(ids) > 64 {
		return nil, ErrConflict
	}
	seen := map[string]bool{}
	local := make([]dynamicMakerLocalEntryV1, 0, len(ids))
	for _, id := range ids {
		if !identifier(id) || seen[id] {
			return nil, ErrConflict
		}
		seen[id] = true
		var cy DynamicCycleV1
		index := -1
		for _, x := range j.Cycles {
			for k, en := range x.Child.Entries {
				if en.OrderID == id {
					if index != -1 {
						return nil, ErrConflict
					}
					cy = x
					index = k
				}
			}
		}
		if index < 0 || index >= len(cy.Specs) || index >= len(cy.Levels) || index >= len(cy.Child.Plan.RequestSHA) ||
			cycleBindingV1(j.ID, cy) != cy.Child.Plan.DynamicCycleSHA || modePlanID(cy.Child.Plan) != cy.Child.PlanID {
			return nil, ErrConflict
		}
		en, sp := cy.Child.Entries[index], cy.Specs[index]
		if !sp.valid() || sp.ReduceOnly || !validDigest(en.OpeningDispatchSHA) || !validDigest(en.NativePlanSHA) || !validDigest(en.NativeOutcomeSHA) || !validDigest(en.OpeningGrantSHA) ||
			!validDigest(observedNativeOriginal(en.OpeningDirectSHA, en.OpeningConsumptionSHA)) || !validDigest(en.OpeningRecoverySHA) ||
			en.ClientID != modeClientID(cy.Child.PlanID, index) || en.OrderID != w.OwnerModeOrderIDV3(j.Symbol, j.ReleaseRef, j.Owner, en.ClientID) ||
			cy.Child.Plan.RequestSHA[index] != modeSpecDigest(sp) {
			return nil, ErrUnknown
		}
		x := w.BotMakerRosterExpectedV1{Entry: w.BotMakerRosterEntryV1{OrderID: en.OrderID, ClientID: en.ClientID, ChildPlanID: cy.Child.PlanID, CycleBindingSHA256: cy.Child.Plan.DynamicCycleSHA, PlanSHA256: en.NativePlanSHA, GrantEvidenceSHA256: en.OpeningGrantSHA}}
		if en.CancelDispatchSHA != "" {
			if !validDigest(en.CancelDispatchSHA) || !validDigest(en.NativeExitPlanSHA) || !validDigest(en.CancelGrantSHA) {
				return nil, ErrUnknown
			}
			x.CancelPlanSHA256, x.CancelGrantSHA256 = en.NativeExitPlanSHA, en.CancelGrantSHA
		} else if en.NativeExitPlanSHA != "" || en.CancelGrantSHA != "" || en.CancelRecoverySHA != "" {
			return nil, ErrConflict
		}
		local = append(local, dynamicMakerLocalEntryV1{x, en, sp, cy.Levels[index], cy.FinalSHA})
	}
	return local, nil
}

// The independent worker READBACK authority must approve this exact local
// roster, native reader approval reference, and signed current head. A
// response's reader hash alone can never admit a new scope.
func DynamicStockMakerRosterAdmissionDigestV1(req DynamicStockMakerRosterRequestV1, scope w.BotMakerRosterScopeV1) string {
	return digest([]any{"bitdx-dynamic-native-maker-roster-readback-v1", req, scope})
}
func (a *ProtectedDynamicStockProviderV1) verifyStockMakerRosterV1(j DynamicStrategyJournalV1, r ModeWorkerRunV1, m verifiedStrategyMarketV1, req DynamicStockMakerRosterRequestV1, local []dynamicMakerLocalEntryV1, b DynamicStockMakerRosterReplyV1, now time.Time) (verifiedDynamicMakerRosterV1, error) {
	var z verifiedDynamicMakerRosterV1
	if a == nil || a.native == nil || !a.native.cfg.Enabled || len(a.rosterPin.Key) != 32 || len(a.rosterWorker.key) != 32 ||
		len(b.Manifest) == 0 || len(b.Manifest) > 8192 || len(b.Signature) != 64 || len(b.Current.RecoverySigner) != 32 || req.ExpiresUnix <= now.Unix() ||
		len(local) != len(req.Entries) || len(local) == 0 {
		return z, ErrConflict
	}
	// Scope must come from the actual fixed native read approval, then be
	// independently admitted by the already pinned worker authority.
	s := b.Scope
	p := b.Current
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	manifest, sig := bytes.Clone(b.Manifest), bytes.Clone(b.Signature)
	if !s.Valid() || s.BotID != req.Scope.BotID || s.OwnerID != req.Scope.Owner || s.BotSpecSHA256 != req.SpecSHA || s.RootSHA256 != req.Scope.RootID ||
		s.ReleaseRef != req.ReleaseRef || s.ReleaseEpoch != req.ReleaseEpoch || s.Symbol != req.Symbol || s.WriterID != req.WriterID || s.WriterGeneration != req.WriterGeneration || s.LeaseSHA256 != req.WriterLeaseSHA256 ||
		!marketRecoveryPinV1(a.native.cfg, m, p) || p.CurrentCheckpointRef != req.CheckpointRef || p.CurrentSourceSHA256 != req.SourceSHA256 || p.CurrentBookSHA256 != req.BookSHA256 ||
		p.CurrentSourceSequence != req.SourceSequence || p.CurrentBookSequence != req.BookSequence {
		return z, ErrConflict
	}
	helper := ProtectedStrategySupervisorV1{native: a.native, verifier: a.rosterWorker}
	admission, e := helper.verifyPermit(dynamicIdentityView(j), b.ReadAdmission, "READBACK", now.Unix())
	if e != nil || !workerMatches(admission.p, r) || admission.p.EvidenceSHA256 != DynamicStockMakerRosterAdmissionDigestV1(req, s) ||
		admission.p.CurrentCheckpointRef != req.CheckpointRef || admission.p.CurrentSourceSHA256 != req.SourceSHA256 || admission.p.CurrentBookSHA256 != req.BookSHA256 ||
		admission.p.CurrentSourceSequence != req.SourceSequence || admission.p.CurrentBookSequence != req.BookSequence {
		return z, ErrConflict
	}
	c := a.native.cfg
	other := []DynamicStockSignerPinV1{a.pins.Preparation, a.pins.Policy, {a.rosterWorker.signerRef, a.rosterWorker.key}, a.rosterMarket,
		{c.OpeningVerifier.issuerRef, c.OpeningVerifier.publicKey}, {c.CancelVerifier.issuerRef, c.CancelVerifier.publicKey}}
	pin := w.BotMakerRosterPinV1{Scope: s, Current: p, CheckpointKey: c.CheckpointSigner, RosterKey: a.rosterPin.Key, RosterSignerRef: a.rosterPin.Ref, Orders: append([]w.BotMakerRosterExpectedV1(nil), req.Entries...)}
	for _, x := range other {
		pin.OtherAuthorityRefs = append(pin.OtherAuthorityRefs, x.Ref)
		pin.OtherAuthorityKeys = append(pin.OtherAuthorityKeys, x.Key)
	}
	v, e := w.VerifyBotMakerRosterV1(pin, b.Inputs, manifest, sig, now.Unix())
	if e != nil {
		return z, ErrUnknown
	}
	rows, expiry, ok := v.ClosedOrders()
	if !ok || len(rows) != len(local) || expiry > math.MaxInt64/1000 {
		return z, ErrUnknown
	}
	resultRaw, _, ok := v.Reader()
	if !ok {
		return z, ErrUnknown
	}
	minExp := min(expiry, admission.p.ExpiresUnix, req.ExpiresUnix) * 1000
	if minExp <= now.UnixMilli() {
		return z, ErrUnknown
	}
	for k, row := range rows {
		x := local[k]
		if row.Entry != x.expected.Entry || row.OriginalOutcomeSHA256 != x.order.NativeOutcomeSHA ||
			row.OrderType != x.spec.OrderType || row.Side != x.spec.Side || row.PriceRaw != x.spec.LimitPriceRaw || row.MaxPriceRaw != x.spec.MaxPriceRaw || row.QtyRaw != x.spec.QtyRaw || row.Leverage != x.spec.Leverage {
			return z, ErrConflict
		}
		if row.Cancel != nil {
			if row.Cancel.PlanSHA256 != x.expected.CancelPlanSHA256 || row.Cancel.GrantEvidenceSHA256 != x.expected.CancelGrantSHA256 ||
				(x.order.NativeExitReceiptSHA != "" && row.Cancel.ReceiptSHA256 != x.order.NativeExitReceiptSHA) {
				return z, ErrConflict
			}
		}
	}
	return verifiedDynamicMakerRosterV1{rows: rows, proofSHA: digest([]any{"bitdx-dynamic-native-maker-roster-v1", shaBytes(resultRaw), shaBytes(manifest), shaBytes(sig), permitEvidenceV1(admission), req}), expiry: minExp, request: req}, nil
}
func (a *ProtectedDynamicStockProviderV1) observeStockMakerRoster(ctx context.Context, j DynamicStrategyJournalV1, r ModeWorkerRunV1, m verifiedStrategyMarketV1, ids []string) (verifiedDynamicMakerRosterV1, []dynamicMakerLocalEntryV1, error) {
	var z verifiedDynamicMakerRosterV1
	if ctx == nil || ctx.Err() != nil || a == nil || a.store == nil || nilWorkerDependency(a.makerRoster) {
		return z, nil, ErrConflict
	}
	latest, e := a.store.ReadDynamicV1(ctx)
	if e != nil || latest.ID != j.ID || latest.Revision != j.Revision {
		return z, nil, ErrUnknown
	}
	req, local, e := dynamicMakerRosterRequestV1(latest, a.store.DynamicScopeV1(), r, m, ids, time.Now().UTC())
	if e != nil {
		return z, nil, e
	}
	given := req
	given.Entries = append([]w.BotMakerRosterExpectedV1(nil), req.Entries...)
	bounded, cancel := context.WithDeadline(ctx, time.Unix(req.ExpiresUnix, 0))
	defer cancel()
	b, e := a.makerRoster.ObserveStockMakerRoster(bounded, given)
	if e != nil || bounded.Err() != nil {
		return z, nil, ErrUnknown
	}
	v, e := a.verifyStockMakerRosterV1(latest, r, m, req, local, b, time.Now().UTC())
	if e != nil {
		return z, nil, e
	}
	again, e := a.store.ReadDynamicV1(bounded)
	if e != nil || again.ID != latest.ID || again.Revision != latest.Revision || bounded.Err() != nil || v.expiry <= time.Now().UnixMilli() {
		return z, nil, ErrUnknown
	}
	return v, local, nil
}

// Positive OPEN and complete actual filled terminal are distinct. Only
// actual full maker fill chain can replenish; terminal cancellation is
// never a flip or a negative proof of no effect.
func (a *ProtectedDynamicStockProviderV1) observeGridMakerOrder(ctx context.Context, j DynamicStrategyJournalV1, r ModeWorkerRunV1, m verifiedStrategyMarketV1, id string, replenish bool) (VerifiedGridTerminalV1, verifiedDynamicMakerRosterV1, error) {
	var z VerifiedGridTerminalV1
	var blank verifiedDynamicMakerRosterV1
	if j.Config.Strategy != "futures_grid" {
		return z, blank, ErrConflict
	}
	if replenish {
		for _, cy := range j.Cycles {
			if cy.ParentOrderID == id {
				return z, blank, ErrDynamicNotDueV1
			}
		}
	}
	v, local, e := a.observeStockMakerRoster(ctx, j, r, m, []string{id})
	if e != nil {
		return z, blank, e
	}
	row, x := v.rows[0], local[0]
	if !x.spec.PostOnly || x.spec.ReduceOnly || row.OrderType != "LIMIT" || (replenish && x.cycleFinalSHA == "") {
		return z, blank, ErrConflict
	}
	if row.State == "OPEN" || row.State == "CANCELED" {
		return z, v, ErrDynamicNotDueV1
	}
	if row.State != "FILLED" || row.MakerFillCount < 1 || row.FilledRaw != x.spec.QtyRaw || row.RemainingRaw != 0 || row.CanceledRaw != 0 || x.order.CancelDispatchSHA != "" {
		return z, blank, ErrUnknown
	}
	return VerifiedGridTerminalV1{rootID: j.ID, revision: j.Revision, orderID: id, proofSHA: v.proofSHA, parentLevel: x.level, parentSide: x.spec.Side, expiresMillis: v.expiry}, v, nil
}

// A positive current OPEN observation, not lack of terminal proof, is
// the sole basis for requesting a fresh native cancellation. Final native
// cancel grant/current checkpoint and backend CAS still independently bind.
func matchDynamicRosterCancelV1(v verifiedDynamicMakerRosterV1, d NativeDispatchV3, now time.Time) bool {
	if len(v.rows) != 1 || v.expiry <= now.UnixMilli() || d.path != w.AtomicV3BotCancelPath {
		return false
	}
	row := v.rows[0]
	p, e := w.DecodeAtomicV3CancelPlan(d.plan)
	return e == nil && row.State == "OPEN" && p.Kind == "CANCEL" && p.First.OrderID == row.Entry.OrderID && p.First.OwnerID == v.request.Scope.Owner && p.First.Version == row.OrderVersion && p.First.QtyRaw == row.RemainingRaw &&
		p.First.Side == row.Side && p.ReleaseRef == v.request.ReleaseRef && p.ReleaseEpoch == v.request.ReleaseEpoch && p.Symbol == v.request.Symbol &&
		p.WriterID == v.request.WriterID && p.WriterGeneration == v.request.WriterGeneration && p.CheckpointRef == v.request.CheckpointRef && p.SourceSequence == v.request.SourceSequence && p.BookSequence == v.request.BookSequence &&
		p.SourceSHA256 == v.request.SourceSHA256 && p.BookSHA256 == v.request.BookSHA256 && d.leaseSHA == v.request.WriterLeaseSHA256
}

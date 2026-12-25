package futureslifecycle

import (
	"context"
	w "github.com/dex/bots/internal/futuresv2wire"
	"time"
)

// This is the complete *known local journal* initiated roster, not
// exhaustive native root inventory. Native root coverage plus separate
// independent worker TERMINAL/prior-scope fencing must still verify
// before any STOPPED or cleanup authority. Unknown/zero is not no effect.
type dynamicKnownTerminalEntryV1 struct {
	Expected                                   w.BotMakerRosterExpectedV1
	OriginalOutcomeSHA256, CancelReceiptSHA256 string
	spec                                       ModeSpecV3
}
type verifiedKnownDynamicTerminalCoverageV1 struct {
	// Opaque only within the protected source; no status or mutation token.
	root         string
	revision     int64
	entries      []dynamicKnownTerminalEntryV1
	proofSHA     string
	expiryMillis int64
}

func collectKnownDynamicTerminalV1(j DynamicStrategyJournalV1, scope DynamicStoreScopeV1, r ModeWorkerRunV1, now time.Time) ([]dynamicKnownTerminalEntryV1, error) {
	current, ok := dynamicWorker(j)
	if !scope.MatchesWorker(j) || !ok || current != r || !dynamicStopIntent(j) || r.HeldSHA256 != "" || !validDigest(r.ClaimSHA256) || !validDigest(r.DrainSHA256) || r.ClaimExpiresUnix <= now.Unix() {
		return nil, ErrConflict
	}
	out := []dynamicKnownTerminalEntryV1{}
	orders, plans := map[string]bool{}, map[string]bool{}
	slots := 0
	for _, cy := range j.Cycles {
		if len(cy.Specs) != len(cy.Child.Entries) || len(cy.Specs) != len(cy.Levels) || len(cy.Specs) != len(cy.Child.Plan.RequestSHA) ||
			cycleBindingV1(j.ID, cy) != cy.Child.Plan.DynamicCycleSHA || modePlanID(cy.Child.Plan) != cy.Child.PlanID {
			return nil, ErrConflict
		}
		for k, en := range cy.Child.Entries {
			slots++
			if slots > maxDynamicSlots || !identifier(en.OrderID) || orders[en.OrderID] || en.ClientID != modeClientID(cy.Child.PlanID, k) ||
				en.OrderID != w.OwnerModeOrderIDV3(j.Symbol, j.ReleaseRef, j.Owner, en.ClientID) || cy.Child.Plan.RequestSHA[k] != modeSpecDigest(cy.Specs[k]) {
				return nil, ErrConflict
			}
			orders[en.OrderID] = true
			if en.OpeningDispatchSHA == "" {
				// Local unattempted slots are excluded from the positive known list;
				// any partial marker or prior scope requires reconciliation, not
				// inference of no native effect or permission to delete.
				if en != (ModeEntryV3{ClientID: en.ClientID, OrderID: en.OrderID}) {
					return nil, ErrUnknown
				}
				continue
			}
			if !validDigest(en.OpeningDispatchSHA) || !validDigest(en.NativePlanSHA) || plans[en.NativePlanSHA] || !validDigest(en.NativeOutcomeSHA) || !validDigest(en.OpeningGrantSHA) ||
				!validDigest(observedNativeOriginal(en.OpeningDirectSHA, en.OpeningConsumptionSHA)) || !validDigest(en.OpeningRecoverySHA) || !cy.Specs[k].valid() || cy.Specs[k].ReduceOnly {
				return nil, ErrUnknown
			}
			plans[en.NativePlanSHA] = true
			x := dynamicKnownTerminalEntryV1{Expected: w.BotMakerRosterExpectedV1{Entry: w.BotMakerRosterEntryV1{OrderID: en.OrderID, ClientID: en.ClientID, ChildPlanID: cy.Child.PlanID, CycleBindingSHA256: cy.Child.Plan.DynamicCycleSHA, PlanSHA256: en.NativePlanSHA, GrantEvidenceSHA256: en.OpeningGrantSHA}},
				OriginalOutcomeSHA256: en.NativeOutcomeSHA, spec: cy.Specs[k]}
			if en.CancelDispatchSHA != "" {
				if !validDigest(en.CancelDispatchSHA) || !validDigest(en.NativeExitPlanSHA) || plans[en.NativeExitPlanSHA] || !validDigest(en.CancelGrantSHA) || !validDigest(en.NativeExitReceiptSHA) ||
					!validDigest(observedNativeOriginal(en.CancelDirectSHA, en.CancelConsumptionSHA)) || !validDigest(en.CancelRecoverySHA) {
					return nil, ErrUnknown
				}
				plans[en.NativeExitPlanSHA] = true
				x.Expected.CancelPlanSHA256 = en.NativeExitPlanSHA
				x.Expected.CancelGrantSHA256 = en.CancelGrantSHA
				x.CancelReceiptSHA256 = en.NativeExitReceiptSHA
			} else if en.CancelGrantSHA != "" || en.CancelGrantNonceSHA != "" || en.CancelGrantRefSHA != "" || en.NativeExitPlanSHA != "" || en.NativeExitReceiptSHA != "" || en.CancelDirectSHA != "" || en.CancelConsumptionSHA != "" || en.CancelRecoverySHA != "" {
				return nil, ErrUnknown
			}
			out = append(out, x)
		}
	}
	if len(out) == 0 || len(out) > 1024 {
		return nil, ErrUnknown
	}
	return out, nil
}
func assembleKnownDynamicTerminalV1(j DynamicStrategyJournalV1, scope DynamicStoreScopeV1, r ModeWorkerRunV1, m verifiedStrategyMarketV1, batches []verifiedDynamicMakerRosterV1, now time.Time) (verifiedKnownDynamicTerminalCoverageV1, error) {
	var z verifiedKnownDynamicTerminalCoverageV1
	expected, e := collectKnownDynamicTerminalV1(j, scope, r, now)
	if e != nil {
		return z, e
	}
	if len(batches) == 0 || len(batches) > 1024 || !validDigest(m.sha) {
		return z, ErrUnknown
	}
	// All exact verified batches share the same signed current identity,
	// worker lease and local durable revision; no mixed-head proof.
	if _, _, e := dynamicMakerRosterRequestV1(j, scope, r, m, []string{expected[0].Expected.Entry.OrderID}, now); e != nil {
		return z, e
	}
	offset := 0
	expiry := m.m.ExpiresMillis
	proofs := []string{}
	for _, b := range batches {
		if len(b.rows) == 0 || len(b.rows) > 64 || len(b.rows) != len(b.request.Entries) || !validDigest(b.proofSHA) || b.expiry <= now.UnixMilli() ||
			b.request.Scope != scope || b.request.Revision != j.Revision || b.request.SpecSHA != j.SpecSHA || b.request.ReleaseRef != j.ReleaseRef || b.request.ReleaseEpoch != j.ReleaseEpoch || b.request.Symbol != j.Symbol ||
			b.request.WriterID != r.WriterID || b.request.WriterGeneration != r.WriterGeneration || b.request.WriterLeaseSHA256 != r.WriterLeaseSHA256 ||
			b.request.CheckpointRef != m.m.CheckpointRef || b.request.SourceSHA256 != m.m.SourceSHA256 || b.request.BookSHA256 != m.m.BookSHA256 ||
			b.request.SourceSequence != m.m.SourceSequence || b.request.BookSequence != m.m.BookSequence {
			return z, ErrUnknown
		}
		if b.expiry < expiry {
			expiry = b.expiry
		}
		for k, row := range b.rows {
			if offset >= len(expected) {
				return z, ErrConflict
			}
			x := expected[offset]
			if b.request.Entries[k] != x.Expected || row.Entry != x.Expected.Entry || row.OriginalOutcomeSHA256 != x.OriginalOutcomeSHA256 ||
				row.OrderType != x.spec.OrderType || row.Side != x.spec.Side || row.PriceRaw != x.spec.LimitPriceRaw || row.MaxPriceRaw != x.spec.MaxPriceRaw || row.QtyRaw != x.spec.QtyRaw || row.Leverage != x.spec.Leverage ||
				row.RemainingRaw != 0 || row.OrderVersion < 1 || row.FilledRaw < 0 || row.FilledRaw > row.QtyRaw || row.CanceledRaw != row.QtyRaw-row.FilledRaw ||
				(row.State != "FILLED" && row.State != "CANCELED") {
				return z, ErrUnknown
			}
			if row.State == "FILLED" {
				if row.FilledRaw != row.QtyRaw || row.CanceledRaw != 0 || row.Cancel != nil || x.CancelReceiptSHA256 != "" ||
					(row.OrderType == "LIMIT" && row.MakerFillCount < 1) {
					return z, ErrConflict
				}
			} else if row.OrderType == "LIMIT" {
				if row.CanceledRaw <= 0 || row.Cancel == nil || row.Cancel.PlanSHA256 != x.Expected.CancelPlanSHA256 || row.Cancel.GrantEvidenceSHA256 != x.Expected.CancelGrantSHA256 ||
					row.Cancel.ReceiptSHA256 != x.CancelReceiptSHA256 || !validDigest(x.CancelReceiptSHA256) {
					return z, ErrUnknown
				}
			} else if row.OrderType != "MARKET" || row.CanceledRaw <= 0 || row.Cancel != nil || x.CancelReceiptSHA256 != "" {
				return z, ErrConflict
			}
			offset++
		}
		proofs = append(proofs, b.proofSHA)
	}
	if offset != len(expected) || expiry <= now.UnixMilli() {
		return z, ErrUnknown
	}
	// Digest binds all known terminal observations and the exact local drain.
	// Deliberately a different domain from native exhaustive root coverage.
	return verifiedKnownDynamicTerminalCoverageV1{root: j.ID, revision: j.Revision, entries: expected,
		proofSHA: digest([]any{"bitdx-known-dynamic-terminal-coverage-v1", scope, j.Revision, r.ClaimSHA256, r.DrainSHA256, r.WriterID, r.WriterGeneration, r.WriterLeaseSHA256, m.m.CheckpointRef, m.m.SourceSHA256, m.m.BookSHA256, m.m.SourceSequence, m.m.BookSequence, expected, proofs, expiry}), expiryMillis: expiry}, nil
}

// Available to the future actual root-wide coverage and worker TERMINAL
// gate. It is not automatically invoked to produce unused reads during
// a held drain, and no caller treats it as complete native root coverage.
func (a *ProtectedDynamicStockProviderV1) observeKnownDynamicTerminalV1(ctx context.Context, j DynamicStrategyJournalV1, r ModeWorkerRunV1, m verifiedStrategyMarketV1) (verifiedKnownDynamicTerminalCoverageV1, error) {
	var z verifiedKnownDynamicTerminalCoverageV1
	if ctx == nil || ctx.Err() != nil || a == nil || a.store == nil {
		return z, ErrConflict
	}
	scope := a.store.DynamicScopeV1()
	expected, e := collectKnownDynamicTerminalV1(j, scope, r, time.Now().UTC())
	if e != nil {
		return z, e
	}
	batches := []verifiedDynamicMakerRosterV1{}
	// Per native approved reader proof max64; root bound 1024 belongs
	// to local implementation. Overflow/expiry refuses, no partial pass.
	for start := 0; start < len(expected); start += 64 {
		stop := min(start+64, len(expected))
		ids := make([]string, 0, stop-start)
		for _, x := range expected[start:stop] {
			ids = append(ids, x.Expected.Entry.OrderID)
		}
		v, _, e := a.observeStockMakerRoster(ctx, j, r, m, ids)
		if e != nil || ctx.Err() != nil {
			return z, ErrUnknown
		}
		batches = append(batches, v)
	}
	latest, e := a.store.ReadDynamicV1(ctx)
	if e != nil || latest.ID != j.ID || latest.Revision != j.Revision || ctx.Err() != nil {
		return z, ErrUnknown
	}
	return assembleKnownDynamicTerminalV1(latest, scope, r, m, batches, time.Now().UTC())
}

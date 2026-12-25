package futureslifecycle

import (
	w "github.com/dex/bots/internal/futuresv2wire"
	"testing"
	"time"
)

func TestDynamicNativeRosterScopeAndCancelV1(t *testing.T) {
	b, j, r, m := dynamicFixtureV1(t, "futures_grid", map[string]string{"marginMode": "ISOLATED", "lowerPrice": "90", "upperPrice": "110", "grids": "2", "leverage": "5"})
	cand, e := planDynamicCandidateV1(j, r, m, VerifiedGridTerminalV1{})
	if e != nil {
		t.Fatal(e)
	}
	j, e = ApplyDynamicCandidateV1(b, j, cand, time.UnixMilli(105100))
	if e != nil {
		t.Fatal(e)
	}
	j = completeDynamicFixtureV1(t, b, j, 106000)
	m.m.BotID, m.m.OwnerID, m.m.SpecSHA256, m.m.DynamicID = j.BotID, j.Owner, j.SpecSHA, j.ID
	m.m.WorkerID, m.m.WorkerGeneration, m.m.WorkerLeaseSHA256 = r.WorkerID, r.Generation, r.WorkerLeaseSHA256
	m.m.ReleaseRef = j.ReleaseRef
	m.m.ReleaseEpoch = j.ReleaseEpoch
	m.m.Symbol = j.Symbol
	m.m.WriterID = r.WriterID
	m.m.WriterGeneration = r.WriterGeneration
	m.m.WriterLeaseSHA256 = r.WriterLeaseSHA256
	m.m.CheckpointRef = "checkpoint"
	m.m.SourceSHA256 = modeHash("a")
	m.m.BookSHA256 = modeHash("b")
	m.m.SourceSequence = 4
	m.m.BookSequence = 3
	scope := DynamicStoreScopeV1{BotID: j.BotID, Owner: j.Owner, RootID: j.ID, WorkerID: r.WorkerID, WorkerLeaseSHA256: r.WorkerLeaseSHA256, WorkerGeneration: r.Generation}
	cy := j.Cycles[0]
	en := cy.Child.Entries[0]
	sp := cy.Specs[0]
	req, local, e := dynamicMakerRosterRequestV1(j, scope, r, m, []string{en.OrderID}, time.Unix(107, 0))
	if e != nil || len(local) != 1 || req.Entries[0].Entry.PlanSHA256 != en.NativePlanSHA || req.Entries[0].Entry.GrantEvidenceSHA256 != en.OpeningGrantSHA {
		t.Fatal("exact local roster", e)
	}
	if _, _, e = dynamicMakerRosterRequestV1(j, scope, r, m, []string{en.OrderID, en.OrderID}, time.Unix(107, 0)); e == nil {
		t.Fatal("duplicate roster")
	}
	bad := m
	bad.m.WriterLeaseSHA256 = modeHash("e")
	if _, _, e = dynamicMakerRosterRequestV1(j, scope, r, bad, []string{en.OrderID}, time.Unix(107, 0)); e == nil {
		t.Fatal("different current lease")
	}
	unknown := j
	unknown.Cycles = append([]DynamicCycleV1(nil), j.Cycles...)
	unknown.Cycles[0].Child.Entries = append([]ModeEntryV3(nil), cy.Child.Entries...)
	unknown.Cycles[0].Child.Entries[0].OpeningRecoverySHA = ""
	if _, _, e = dynamicMakerRosterRequestV1(unknown, scope, r, m, []string{en.OrderID}, time.Unix(107, 0)); e == nil {
		t.Fatal("unreconciled original admitted")
	}
	s := w.BotMakerRosterScopeV1{ReaderApprovalRef: "reader-approval", BotID: j.BotID, OwnerID: j.Owner, BotSpecSHA256: j.SpecSHA, RootSHA256: j.ID, RosterSHA256: modeHash("d"), ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, Symbol: j.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, LeaseSHA256: r.WriterLeaseSHA256}
	h := DynamicStockMakerRosterAdmissionDigestV1(req, s)
	s.ReaderApprovalRef = "different-approval"
	if h == DynamicStockMakerRosterAdmissionDigestV1(req, s) {
		t.Fatal("readback omission")
	}
	// Synthetic positive local correlation only; the opaque signed roster
	// verifier supplies these fields in the actual protected source.
	row := w.VerifiedBotMakerOrderV1{Entry: req.Entries[0].Entry, State: "OPEN", OrderType: "LIMIT", Side: sp.Side, PriceRaw: sp.LimitPriceRaw, QtyRaw: sp.QtyRaw, RemainingRaw: sp.QtyRaw, OrderVersion: 2}
	v := verifiedDynamicMakerRosterV1{rows: []w.VerifiedBotMakerOrderV1{row}, expiry: 119000, request: req}
	p := w.AtomicV3ExitPlan{Version: 3, ActionRef: "exit-action", EffectID: "exit-effect", Kind: "CANCEL", ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, Symbol: j.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration,
		ApprovalRef: "exit-approval", ApprovalSHA256: modeHash("c"), CheckpointRef: req.CheckpointRef, SourceSequence: req.SourceSequence, BookSequence: req.BookSequence, SourceSHA256: req.SourceSHA256, BookSHA256: req.BookSHA256, ObservedUnix: 107, ExpiresUnix: 119,
		First: w.AtomicV3ExitLeg{OwnerID: j.Owner, OrderID: en.OrderID, Side: sp.Side, Version: row.OrderVersion, QtyRaw: row.RemainingRaw, RiskRaw: 1, CustodyRef: "custody", CustodyVersion: 2, CustodySHA256: modeHash("d"), PolicyRef: "policy", PolicySHA256: modeHash("e")}}
	raw, e := w.EncodeAtomicV3CancelPlan(p)
	if e != nil {
		t.Fatal(e)
	}
	d := NativeDispatchV3{path: w.AtomicV3BotCancelPath, plan: raw, leaseSHA: r.WriterLeaseSHA256}
	if !matchDynamicRosterCancelV1(v, d, time.Unix(108, 0)) {
		t.Fatal("exact current OPEN cancellation mismatched")
	}
	q := p
	q.First.Version++
	raw, e = w.EncodeAtomicV3CancelPlan(q)
	if e != nil {
		t.Fatal(e)
	}
	d.plan = raw
	if matchDynamicRosterCancelV1(v, d, time.Unix(108, 0)) {
		t.Fatal("unobserved order version")
	}
	d.plan, _ = w.EncodeAtomicV3CancelPlan(p)
	if matchDynamicRosterCancelV1(v, d, time.Unix(119, 0)) {
		t.Fatal("expired observation")
	}
	v.rows[0].State = "FILLED"
	if matchDynamicRosterCancelV1(v, d, time.Unix(108, 0)) {
		t.Fatal("terminal absence used as cancellable")
	}
}

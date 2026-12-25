package futureslifecycle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
)

// Local post-only two-order Grid ordering regression. The first child
// dispatch is planned with real source guards and fixture signatures.
// The claim-first case models an uncertain/lost response, NOT proof
// that native commit occurred. Actual native fill/residual release and
// original replay require the later isolated integrated suite.
func TestDynamicGridStopVersusInFlightReplacementV1(t *testing.T) {
	b, j, r, m := dynamicFixtureV1(t, "futures_grid", map[string]string{"marginMode": "ISOLATED", "lowerPrice": "90", "upperPrice": "110", "grids": "2", "leverage": "5"})
	c, e := planDynamicCandidateV1(j, r, m, VerifiedGridTerminalV1{})
	if e != nil {
		t.Fatal(e)
	}
	j, e = ApplyDynamicCandidateV1(b, j, c, time.UnixMilli(105100))
	if e != nil {
		t.Fatal(e)
	}
	j = completeDynamicFixtureV1(t, b, j, 106000)
	if len(j.Cycles[0].Child.Entries) != 2 {
		t.Fatal("requires two original Grid orders")
	}
	// Local fixture of independently verified original parent terminal as
	// already covered by the separate exact native roster verifier tests.
	term := VerifiedGridTerminalV1{rootID: j.ID, revision: j.Revision, orderID: j.Cycles[0].Child.Entries[0].OrderID, proofSHA: modeHash("f"), parentLevel: 0, parentSide: "LONG", expiresMillis: 119000}
	m.m.BidRaw = 98 * strategyScaleV1
	m.m.AskRaw = 99 * strategyScaleV1
	m.m.ObservedMillis = 107000
	flip, e := planDynamicCandidateV1(j, r, m, term)
	if e != nil {
		t.Fatal(e)
	}
	j, e = ApplyDynamicCandidateV1(b, j, flip, time.UnixMilli(107100))
	if e != nil {
		t.Fatal(e)
	}
	cy := j.Cycles[1]
	if len(cy.Child.Entries) != 1 || cy.ParentOrderID != term.orderID {
		t.Fatal("exact replenishment plan")
	}
	g, raw, f := openingGrantFixture(t, b, cy.Child, 0)
	p, e := w.DecodeOwnerModePlanV3(raw)
	if e != nil {
		t.Fatal(e)
	}
	sp := cy.Specs[0]
	p.Intent.Side = sp.Side
	p.Intent.QtyRaw = sp.QtyRaw
	p.Intent.Leverage = sp.Leverage
	p.Intent.LimitPriceRaw = sp.LimitPriceRaw
	p.Intent.MaxPriceRaw = sp.MaxPriceRaw
	p.BestOpposingPriceRaw = sp.LimitPriceRaw - strategyScaleV1
	p.WriterGeneration = r.WriterGeneration
	p.IntentSHA256, e = w.OwnerModeIntentDigestV3(p.Intent)
	if e != nil {
		t.Fatal(e)
	}
	raw, e = w.EncodeOwnerModePlanV3(p)
	if e != nil {
		t.Fatal(e)
	}
	g.IntentSHA256 = p.IntentSHA256
	g.PlanSHA256 = shaBytes(raw)
	g.WriterGeneration = r.WriterGeneration
	g.WriterLeaseSHA256 = r.WriterLeaseSHA256
	f.WriterGeneration = r.WriterGeneration
	f.WriterLeaseSHA256 = r.WriterLeaseSHA256
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{61}, 32))
	ov, e := NewOpeningGrantVerifierV1(g.IssuerRef, g.IssuerKeyRef, g.IssuerRole, key.Public().(ed25519.PublicKey))
	if e != nil {
		t.Fatal(e)
	}
	signed := signedOpeningFixture(t, g, raw, key)
	req, e := json.Marshal(w.AtomicV3BotOpenRequest{AtomicV3OpenRequest: w.AtomicV3OpenRequest{Symbol: j.Symbol, Plan: raw, OwnerSignature: make([]byte, 64), PolicySignature: make([]byte, 64), CheckpointManifest: []byte("{}"), CheckpointSignature: make([]byte, 64), Makers: []w.AtomicV3MakerSignature{}}, Grant: signed.grant, GrantSignature: signed.signature})
	if e != nil {
		t.Fatal(e)
	}
	d, e := PrepareNativeOpeningV3(req, f)
	if e != nil {
		t.Fatal(e)
	}
	scope := DynamicStoreScopeV1{BotID: j.BotID, Owner: j.Owner, RootID: j.ID, WorkerID: r.WorkerID, WorkerLeaseSHA256: r.WorkerLeaseSHA256, WorkerGeneration: r.Generation}
	now := time.UnixMilli(108000)
	workerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{71}, 32))
	cpKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{72}, 32))
	verifier, e := NewWorkerPermitVerifierV1("fixture-worker-issuer", WorkerPermitRoleV1, workerKey.Public().(ed25519.PublicKey))
	if e != nil {
		t.Fatal(e)
	}
	helper := ProtectedStrategySupervisorV1{native: &NativeBotCoordinatorV3{cfg: NativeBotV3Config{CheckpointSigner: cpKey.Public().(ed25519.PublicKey)}}, verifier: verifier}
	drain := func(j DynamicStrategyJournalV1) DynamicStrategyJournalV1 {
		t.Helper()
		cp := nativeCheckpointV3{Version: 3, CheckpointRef: "fixture-stop-head", ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, Symbol: j.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, SourceSequence: 4, BookSequence: 5, SourceSHA256: modeHash("a"), BookSHA256: modeHash("b"), ObservedUnix: 107, ExpiresUnix: 120}
		permit := WorkerPermitV1{Version: 1, Phase: "DRAIN", IssuerRole: WorkerPermitRoleV1, SignerRef: verifier.signerRef, PermitRef: "fixture-stop-" + j.ID[:8], BotID: j.BotID, OwnerID: j.Owner, SpecSHA256: j.SpecSHA, BotPlanID: j.ID, Symbol: j.Symbol, ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, WorkerID: r.WorkerID, WorkerGeneration: r.Generation, FencedThrough: r.Generation - 1, WorkerLeaseSHA256: r.WorkerLeaseSHA256, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, WriterLeaseSHA256: r.WriterLeaseSHA256, CurrentCheckpointRef: cp.CheckpointRef, CurrentSourceSequence: cp.SourceSequence, CurrentBookSequence: cp.BookSequence, CurrentSourceSHA256: cp.SourceSHA256, CurrentBookSHA256: cp.BookSHA256, EvidenceSHA256: digest([]any{"bitdx-dynamic-owned-drain-v1", j.ID, r.ClaimSHA256, j.Revision}), IssuedUnix: 107, ExpiresUnix: 119}
		raw, _ := json.Marshal(permit)
		cpr, _ := json.Marshal(cp)
		in := WorkerPermitInputV1{raw, ed25519.Sign(workerKey, append([]byte(WorkerPermitDomainV1), raw...)), cpr, ed25519.Sign(cpKey, append([]byte("BITDX_FUTURES_V3_CHECKPOINT_V1\n"), cpr...))}
		snapshot, e := helper.verifyPermit(dynamicIdentityView(j), in, "DRAIN", now.Unix())
		if e != nil {
			t.Fatal(e)
		}
		next, e := ApplyDynamicWorkerTransitionV1(b, j, scope, DynamicWorkerTransitionV1{phase: "DRAIN", permit: snapshot}, now)
		if e != nil {
			t.Fatal(e)
		}
		return next
	}
	// Stop fence first: even valid previously prepared replacement cannot
	// obtain a new local dispatch claim, and no grant/outcome is fabricated.
	stopFirst := drain(j)
	if _, _, e := ApplyDynamicNativeClaimV1(b, stopFirst, scope, cy.Child.PlanID, cy.Child.Revision, 0, d, ov, CancelGrantVerifierV1{}, now); e == nil {
		t.Fatal("stop-first replacement accepted")
	}
	if stopFirst.Cycles[1].Child.Entries[0].OpeningDispatchSHA != "" || stopFirst.Cycles[1].Child.Entries[0].OpeningGrantSHA != "" {
		t.Fatal("stop-first created opening evidence")
	}
	// Claim first: a lost native response stays as the exact uncertain
	// dispatch. Stop persists without inventing no effect, retry or cancel.
	claimed, _, e := ApplyDynamicNativeClaimV1(b, j, scope, cy.Child.PlanID, cy.Child.Revision, 0, d, ov, CancelGrantVerifierV1{}, now)
	if e != nil {
		t.Fatal("valid first replacement claim", e)
	}
	afterStop := drain(claimed)
	en := afterStop.Cycles[1].Child.Entries[0]
	if en.OpeningDispatchSHA == "" || en.OpeningGrantSHA == "" || en.NativeOutcomeSHA != "" || en.CancelDispatchSHA != "" {
		t.Fatal("lost ACK evidence not held")
	}
	if _, _, e := ApplyDynamicNativeClaimV1(b, afterStop, scope, cy.Child.PlanID, afterStop.Cycles[1].Child.Revision, 0, d, ov, CancelGrantVerifierV1{}, now); e == nil {
		t.Fatal("lost ACK replacement resent")
	}
	if _, _, e := ApplyDynamicNativeConsumptionV1(b, afterStop, scope, cy.Child.PlanID, afterStop.Cycles[1].Child.Revision, 0, NativeConsumptionEvidenceV1{}, now); e == nil {
		t.Fatal("absence treated as positive original")
	}
	if _, _, e := ApplyDynamicNativeRecoveryV1(b, afterStop, scope, cy.Child.PlanID, afterStop.Cycles[1].Child.Revision, 0, NativeRecoveryEvidenceV3{}, now); e == nil {
		t.Fatal("unsigned recovery accepted")
	}
	rr, _ := dynamicWorker(afterStop)
	if _, e := collectKnownDynamicTerminalV1(afterStop, scope, rr, now); e == nil {
		t.Fatal("uncertain replacement promoted to complete terminal roster")
	}
	if afterStop.Cycles[0].Child.PlanID != j.Cycles[0].Child.PlanID || len(afterStop.Cycles[0].Child.Entries) != 2 || afterStop.Cycles[0].Child.Entries[0] != j.Cycles[0].Child.Entries[0] || afterStop.Cycles[0].Child.Entries[1] != j.Cycles[0].Child.Entries[1] {
		t.Fatal("prior actual local fill/receipt lineage changed")
	}
}

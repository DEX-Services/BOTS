package futureslifecycle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
	"github.com/dex/bots/internal/models"
)

// Pure synthetic status/CAS transition fixture. No worker is activated,
// no database, provider, TLS client or native service is contacted.
func TestProtectedWorkerV1TransitionsRequireVerifiedEffectsAndFence(t *testing.T) {
	b := &models.Bot{ID: "fixture-bot", UserID: "fixture-owner", Market: models.Futures, Symbol: "BTC-BI2XUSD", Strategy: "grid", Investment: "100"}
	spec := ModeSpecV3{Side: "LONG", OrderType: "LIMIT", TimeInForce: "GTC", MarginMode: "ISOLATED", QtyRaw: 5, Leverage: 2, LimitPriceRaw: 100, MaxPriceRaw: 100, PostOnly: true}
	j, e := NewModeJournalV3(b, "fixture-release", 9, []ModeSpecV3{spec})
	if e != nil {
		t.Fatal(e)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{31}, 32))
	ck := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{32}, 32))
	verifier, e := NewWorkerPermitVerifierV1("fixture-worker-issuer", WorkerPermitRoleV1, key.Public().(ed25519.PublicKey))
	if e != nil {
		t.Fatal(e)
	}
	a := &ProtectedStrategySupervisorV1{native: &NativeBotCoordinatorV3{cfg: NativeBotV3Config{CheckpointSigner: ck.Public().(ed25519.PublicKey)}}, verifier: verifier}
	cp := nativeCheckpointV3{Version: 3, CheckpointRef: "fixture-checkpoint", ReleaseRef: j.Plan.ReleaseRef, ReleaseEpoch: j.Plan.ReleaseEpoch, Symbol: j.Plan.Symbol,
		WriterID: "fixture-writer", WriterGeneration: 4, SourceSequence: 5, BookSequence: 6, SourceSHA256: modeHash("a"), BookSHA256: modeHash("b"), ObservedUnix: 100, ExpiresUnix: 130}
	cpr, _ := json.Marshal(cp)
	cps := ed25519.Sign(ck, append([]byte("BITDX_FUTURES_V3_CHECKPOINT_V1\n"), cpr...))
	now := time.Unix(105, 0)
	mk := func(phase, evidence string, generation int64) (WorkerPermitInputV1, workerPermitSnapshotV1) {
		p := WorkerPermitV1{Version: 1, Phase: phase, IssuerRole: WorkerPermitRoleV1, SignerRef: verifier.signerRef, PermitRef: "fixture-" + phase,
			BotID: j.Plan.BotID, OwnerID: j.Plan.Owner, SpecSHA256: j.Plan.SpecSHA, BotPlanID: j.PlanID, Symbol: j.Plan.Symbol, ReleaseRef: j.Plan.ReleaseRef, ReleaseEpoch: j.Plan.ReleaseEpoch,
			WorkerID: "fixture-worker", WorkerGeneration: generation, FencedThrough: generation - 1, WorkerLeaseSHA256: modeHash("c"),
			WriterID: cp.WriterID, WriterGeneration: cp.WriterGeneration, WriterLeaseSHA256: modeHash("d"),
			CurrentCheckpointRef: cp.CheckpointRef, CurrentSourceSequence: cp.SourceSequence, CurrentBookSequence: cp.BookSequence, CurrentSourceSHA256: cp.SourceSHA256, CurrentBookSHA256: cp.BookSHA256,
			EvidenceSHA256: evidence, IssuedUnix: 101, ExpiresUnix: 120}
		raw, _ := json.Marshal(p)
		sig := ed25519.Sign(key, append([]byte(WorkerPermitDomainV1), raw...))
		in := WorkerPermitInputV1{raw, sig, cpr, cps}
		s, e := a.verifyPermit(j, in, phase, now.Unix())
		if e != nil {
			t.Fatal(e)
		}
		return in, s
	}
	raw, claim := mk("CLAIM", modeHash("e"), 1)
	// A crash after durable CLAIM_DRAIN but before the DRAIN marker must
	// never reopen the immutable initial plan.
	_, stopClaim := mk("CLAIM_DRAIN", modeHash("e"), 1)
	stopJ, stopStatus, e := ApplyWorkerTransitionV1(b, j, WorkerTransitionV1{phase: "CLAIM_DRAIN", permit: stopClaim}, now)
	if e != nil || stopStatus != models.StatusError || !stopJ.WorkerRuns[0].ClaimDrain || stopJ.WorkerRuns[0].DrainSHA256 != "" || !workerStopIntentV1(stopJ) {
		t.Fatal("stop-only claim not durable")
	}
	_, reopen := mk("CLAIM", modeHash("a"), 2)
	if _, _, e = ApplyWorkerTransitionV1(b, stopJ, WorkerTransitionV1{phase: "CLAIM", permit: reopen}, now); e == nil {
		t.Fatal("crashed stop-only claim reopened")
	}
	_, resumeStop := mk("CLAIM_DRAIN", modeHash("a"), 2)
	resumed, _, e := ApplyWorkerTransitionV1(b, stopJ, WorkerTransitionV1{phase: "CLAIM_DRAIN", permit: resumeStop}, now)
	if e != nil || len(resumed.WorkerRuns) != 2 || !resumed.WorkerRuns[1].ClaimDrain || resumed.WorkerRuns[0].HeldSHA256 == "" {
		t.Fatal("fenced drain resume lost history")
	}
	g, p, f := openingGrantFixture(t, b, j, 0)
	ovKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{33}, 32))
	ov, _ := NewOpeningGrantVerifierV1(g.IssuerRef, g.IssuerKeyRef, g.IssuerRole, ovKey.Public().(ed25519.PublicKey))
	og := signedOpeningFixture(t, g, p, ovKey)
	request, _ := json.Marshal(w.AtomicV3BotOpenRequest{AtomicV3OpenRequest: w.AtomicV3OpenRequest{Symbol: b.Symbol, Plan: p, OwnerSignature: make([]byte, 64), PolicySignature: make([]byte, 64), CheckpointManifest: []byte("{}"), CheckpointSignature: make([]byte, 64), Makers: []w.AtomicV3MakerSignature{}}, Grant: og.grant, GrantSignature: og.signature})
	d, e := PrepareNativeOpeningV3(request, f)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = ClaimNativeDispatchV3(b, j, 0, d, ov, CancelGrantVerifierV1{}, now); e != nil {
		t.Fatal("valid opening baseline rejected", e)
	}
	if _, e = ClaimNativeDispatchV3(b, stopJ, 0, d, ov, CancelGrantVerifierV1{}, now); e == nil {
		t.Fatal("stop-only claim allowed opening dispatch")
	}
	bad := raw
	bad.Signature = bytes.Clone(raw.Signature)
	bad.Signature[0] ^= 1
	if _, e = a.verifyPermit(j, bad, "CLAIM", now.Unix()); e == nil {
		t.Fatal("forged worker permit")
	}
	if _, e = a.verifyPermit(j, raw, "CLAIM", 120); e == nil {
		t.Fatal("expired worker lease")
	}
	j, status, e := ApplyWorkerTransitionV1(b, j, WorkerTransitionV1{phase: "CLAIM", permit: claim}, now)
	if e != nil || status != models.StatusError || WorkerStatusCompatibleV1(j, models.StatusRunning) {
		t.Fatal("claim alone became RUNNING")
	}
	_, ready := mk("READY", modeHash("f"), 1)
	pin := w.OwnerModeRecoveryPinV3{CurrentCheckpointRef: cp.CheckpointRef, CurrentSourceSequence: cp.SourceSequence, CurrentBookSequence: cp.BookSequence, CurrentSourceSHA256: cp.SourceSHA256, CurrentBookSHA256: cp.BookSHA256, WriterID: cp.WriterID, WriterGeneration: cp.WriterGeneration, LeaseSHA256: modeHash("d"), ExpiresUnix: 130}
	// Only same-package synthetic fixture can construct opaque verified
	// aggregate markers. Production constructs them via verifyAggregate.
	ag := WorkerAggregateV1{digest: modeHash("f"), planID: j.PlanID, revision: j.Revision, expires: 119, pin: pin}
	if _, _, e = ApplyWorkerTransitionV1(b, j, WorkerTransitionV1{phase: "READY", permit: ready, aggregate: ag}, now); e == nil {
		t.Fatal("missing native effects accepted")
	}
	// Synthetic durable evidence fixture with separately distinguished direct
	// and current recovery markers, counted by the existing journal validator.
	en := &j.Entries[0]
	en.IntentSHA = modeHash("1")
	en.NativePlanSHA = modeHash("2")
	en.NativeOutcomeSHA = modeHash("3")
	en.OpeningGrantSHA = modeHash("4")
	en.OpeningGrantNonceSHA = modeHash("5")
	en.OpeningGrantRefSHA = modeHash("6")
	en.OpeningDispatchSHA = modeHash("7")
	en.OpeningDirectSHA = en.NativeOutcomeSHA
	en.OpeningRecoverySHA = modeHash("8")
	j.Revision += 6
	if e = j.Validate(b); e != nil {
		t.Fatal("synthetic journal", e)
	}
	ag.revision = j.Revision
	j, status, e = ApplyWorkerTransitionV1(b, j, WorkerTransitionV1{phase: "READY", permit: ready, aggregate: ag}, now)
	if e != nil || status != models.StatusRunning || !WorkerStatusCompatibleV1(j, status) {
		t.Fatalf("positive verified readiness transition: %v", e)
	}
	_, terminalPermit := mk("TERMINAL", modeHash("9"), 1)
	terminal := WorkerAggregateV1{digest: modeHash("9"), planID: j.PlanID, revision: j.Revision, expires: 119, pin: pin, terminal: true}
	if _, _, e = ApplyWorkerTransitionV1(b, j, WorkerTransitionV1{phase: "TERMINAL", permit: terminalPermit, aggregate: terminal}, now); e == nil {
		t.Fatal("stop without actual owned drain")
	}
	_, drain := mk("DRAIN", modeHash("f"), 1)
	j, status, e = ApplyWorkerTransitionV1(b, j, WorkerTransitionV1{phase: "DRAIN", permit: drain}, now)
	if e != nil || status != models.StatusError || WorkerStatusCompatibleV1(j, models.StatusRunning) {
		t.Fatal("drain left Running")
	}
	terminal.revision = j.Revision
	j, status, e = ApplyWorkerTransitionV1(b, j, WorkerTransitionV1{phase: "TERMINAL", permit: terminalPermit, aggregate: terminal}, now)
	if e != nil || status != models.StatusStopped || !WorkerStatusCompatibleV1(j, status) {
		t.Fatalf("synthetic verified terminal transition: %v", e)
	}
	if j.Entries[0].NativeOutcomeSHA == "" {
		t.Fatal("terminal deleted original evidence")
	}
}

func TestConsumptionWorkerV1SeparateConfiguredRoles(t *testing.T) {
	key := func(v byte) ed25519.PublicKey {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{v}, 32)).Public().(ed25519.PublicKey)
	}
	open, _ := NewOpeningGrantVerifierV1("fixture-grants", "open-key", OpeningGrantIssuerRoleV1, key(41))
	cancel, _ := NewCancelGrantVerifierV1("fixture-grants", "cancel-key", CancelGrantIssuerRoleV1, key(42))
	cfg := NativeBotV3Config{OpeningVerifier: open, CancelVerifier: cancel, CheckpointSignerRef: "checkpoint", CheckpointSigner: key(43), RecoverySignerRef: "recovery", RecoverySignerSHA256: shaBytes(key(44)),
		ConsumptionSignerRef: "consumption", ConsumptionSignerSHA256: shaBytes(key(45)), ConsumptionReaderApprovalRef: "actual-reader-approval",
		HistoricalGrantPins: []HistoricalBotGrantPinV1{{"OPEN", "fixture-grants", "old-open", key(46)}, {"CANCEL", "fixture-grants", "old-cancel", key(47)}}}
	good, ok := prepareConsumptionPinsV1(cfg)
	if !ok {
		t.Fatal("valid distinct configured historical scope")
	}
	missing := cfg
	missing.ConsumptionReaderApprovalRef = ""
	if _, ok = prepareConsumptionPinsV1(missing); ok {
		t.Fatal("missing reader approval accepted")
	}
	collision := cfg
	collision.HistoricalGrantPins = []HistoricalBotGrantPinV1{{"OPEN", "fixture-grants", "open-key", key(48)}}
	if _, ok = prepareConsumptionPinsV1(collision); ok {
		t.Fatal("current key-ref conflicting historical key accepted")
	}
	duplicate := cfg
	duplicate.HistoricalGrantPins = []HistoricalBotGrantPinV1{{"OPEN", "fixture-grants", "old-open", key(46)}, {"OPEN", "fixture-grants", "old-open", key(46)}}
	if _, ok = prepareConsumptionPinsV1(duplicate); ok {
		t.Fatal("duplicate historical pin accepted")
	}
	cross := cfg
	cross.HistoricalGrantPins = []HistoricalBotGrantPinV1{{"OPEN", "fixture-grants", "old-open", key(46)}, {"CANCEL", "fixture-grants", "old-cancel", key(46)}}
	if _, ok = prepareConsumptionPinsV1(cross); ok {
		t.Fatal("retained cross-role public key reuse accepted")
	}
	for _, x := range []struct {
		ref string
		pub ed25519.PublicKey
	}{{"worker", key(45)}, {"consumption", key(49)}, {"worker", key(46)}, {"fixture-grants", key(49)}} {
		v, _ := NewWorkerPermitVerifierV1(x.ref, WorkerPermitRoleV1, x.pub)
		if workerSignerIndependentV1(good, v) {
			t.Fatal("worker alias to consumption/historical grant role")
		}
	}
	v, _ := NewWorkerPermitVerifierV1("worker", WorkerPermitRoleV1, key(49))
	if !workerSignerIndependentV1(good, v) {
		t.Fatal("valid distinct worker key refused")
	}
}

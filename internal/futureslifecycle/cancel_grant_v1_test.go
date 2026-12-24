package futureslifecycle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/dex/bots/internal/futuresv2wire"
	"github.com/dex/bots/internal/models"
)

func signedCancelFixtureV1(t *testing.T, g CancelGrantV1, key ed25519.PrivateKey, openingPlan, openingOutcome, exitPlan []byte) CancelGrantSnapshotV1 {
	t.Helper()
	raw, err := EncodeCancelGrantV1(g)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := SnapshotCancelGrantV1(raw, ed25519.Sign(key, cancelGrantMessageV1(raw)), openingPlan, openingOutcome, exitPlan)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func TestModeCancelGrantAndOriginalReceiptV1(t *testing.T) {
	// All keys and records are synthetic unit fixtures. No native signer,
	// actual custody, DB, terminal proof or activation is created.
	b := &models.Bot{ID: "fixture-bot", UserID: "fixture-owner", Market: models.Futures, Symbol: "BTC-BI2XUSD", Strategy: "grid", Investment: "100"}
	spec := ModeSpecV3{Side: "LONG", OrderType: "LIMIT", TimeInForce: "GTC", MarginMode: "ISOLATED", QtyRaw: 5, Leverage: 2, LimitPriceRaw: 100, MaxPriceRaw: 100, PostOnly: true}
	j, err := NewModeJournalV3(b, "fixture-release", 9, []ModeSpecV3{spec})
	if err != nil {
		t.Fatal(err)
	}
	og, openBytes, openFence := openingGrantFixture(t, b, j, 0)
	opKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	opVerifier, err := NewOpeningGrantVerifierV1(og.IssuerRef, og.IssuerKeyRef, og.IssuerRole, opKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	j, err = BindModeOpeningGrantV1(b, j, 0, signedOpeningFixture(t, og, openBytes, opKey), opVerifier, openFence, time.Unix(105, 0))
	if err != nil {
		t.Fatal(err)
	}
	open, err := futuresv2wire.DecodeOwnerModePlanV3(openBytes)
	if err != nil {
		t.Fatal(err)
	}
	planSHA := shaBytes(openBytes)
	receipt, err := futuresv2wire.EncodeOwnerModeStoredReceiptV3(futuresv2wire.OwnerModeStoredReceiptV3{
		Version: 3, EffectID: open.Reserve.EffectID, Kind: "reserve", Symbol: b.Symbol, PlanSHA256: planSHA, CommandSHA256: open.Reserve.CommandSHA256,
		WriterGeneration: open.WriterGeneration, QtyRaw: 5, ReceiptVersion: 1, Status: "applied"})
	if err != nil {
		t.Fatal(err)
	}
	out := futuresv2wire.OwnerModeOutcomeV3{Version: 3, PlanSHA256: planSHA, Outcome: "COMMITTED", DecisionUnix: 105, WriterGeneration: open.WriterGeneration, RestingRaw: 5,
		Reserve: &futuresv2wire.OwnerModeReceiptV3{Effect: *open.Reserve, ReceiptBytes: receipt, ReceiptSHA256: shaBytes(receipt), QtyRaw: 5, WriterGeneration: open.WriterGeneration},
		Fills:   []futuresv2wire.OwnerModeReceiptV3{}, AtomicCommitRef: "fixture-original-opening", DecisionEvidenceSHA256: modeHash("a")}
	outBytes, err := futuresv2wire.EncodeOwnerModeOutcomeV3(out, open)
	if err != nil {
		t.Fatal(err)
	}
	j, err = ObserveModeV3(b, j, 0, openBytes, outBytes)
	if err != nil {
		t.Fatal(err)
	}
	e := j.Entries[0]
	exit := futuresv2wire.AtomicV3ExitPlan{Version: 3, ActionRef: "exit-fixture-action", EffectID: "exit-fixture-effect", Kind: "CANCEL",
		ReleaseRef: j.Plan.ReleaseRef, ReleaseEpoch: j.Plan.ReleaseEpoch, Symbol: b.Symbol, WriterID: "fixture-current-writer", WriterGeneration: 8,
		ApprovalRef: "fixture-exit-approval", ApprovalSHA256: modeHash("a"), CheckpointRef: "fixture-exit-checkpoint", SourceSequence: 7, BookSequence: 8,
		SourceSHA256: modeHash("b"), BookSHA256: modeHash("c"), ObservedUnix: 130, ExpiresUnix: 160,
		First: futuresv2wire.AtomicV3ExitLeg{OwnerID: b.UserID, OrderID: e.OrderID, Side: "LONG", Version: 4, QtyRaw: 3, RiskRaw: 7, FeeRaw: 2,
			CustodyRef: "fixture-current-custody", CustodyVersion: 4, CustodySHA256: modeHash("d"), PolicyRef: "fixture-policy", PolicySHA256: modeHash("a")}}
	exitBytes, err := futuresv2wire.EncodeAtomicV3CancelPlan(exit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := futuresv2wire.DecodeAtomicV3CancelPlan(append(append([]byte(nil), exitBytes...), ' ')); err == nil {
		t.Fatal("noncanonical exit plan accepted")
	}
	leg := exit.First
	f := CancelCurrentFenceV1{Symbol: b.Symbol, ReleaseRef: exit.ReleaseRef, ReleaseEpoch: exit.ReleaseEpoch, WriterID: exit.WriterID,
		WriterGeneration: exit.WriterGeneration, WriterLeaseSHA256: modeHash("e"), SourceSHA256: exit.SourceSHA256, BookSHA256: exit.BookSHA256,
		SourceSequence: exit.SourceSequence, BookSequence: exit.BookSequence, CheckpointRef: exit.CheckpointRef, OwnerID: b.UserID, OrderID: e.OrderID,
		OrderVersion: leg.Version, RemainingQtyRaw: leg.QtyRaw, RemainingRiskRaw: leg.RiskRaw, RemainingFeeRaw: leg.FeeRaw,
		CustodyRef: leg.CustodyRef, CustodyVersion: leg.CustodyVersion, CustodySHA256: leg.CustodySHA256, PolicyRef: leg.PolicyRef, PolicySHA256: leg.PolicySHA256,
		ObservedUnix: 132, ExpiresUnix: 160}
	g := CancelGrantV1{Version: 1, Purpose: CancelGrantPurposeV1, IssuerRole: CancelGrantIssuerRoleV1, GrantRef: "fixture-private-cancel-ref", Nonce: "fixture-private-cancel-nonce",
		IssuerRef: "fixture-cancel-issuer", IssuerKeyRef: "fixture-cancel-key", BotID: b.ID, OwnerID: b.UserID, BotSpecSHA256: j.Plan.SpecSHA, BotPlanID: j.PlanID,
		ClientID: e.ClientID, OrderID: e.OrderID, Symbol: b.Symbol, ReleaseRef: exit.ReleaseRef, ReleaseEpoch: exit.ReleaseEpoch,
		OpeningIntentSHA256: e.IntentSHA, OpeningPlanSHA256: e.NativePlanSHA, OpeningGrantSHA256: e.OpeningGrantSHA, OpeningOutcomeSHA256: e.NativeOutcomeSHA,
		ExitActionRef: exit.ActionRef, ExitEffectID: exit.EffectID, ExitPlanSHA256: shaBytes(exitBytes), ExpectedOrderVersion: leg.Version, RemainingQtyRaw: leg.QtyRaw,
		RemainingRiskRaw: leg.RiskRaw, RemainingFeeRaw: leg.FeeRaw, WriterID: exit.WriterID, WriterGeneration: exit.WriterGeneration,
		WriterLeaseSHA256: f.WriterLeaseSHA256, SourceSHA256: exit.SourceSHA256, BookSHA256: exit.BookSHA256, SourceSequence: exit.SourceSequence,
		BookSequence: exit.BookSequence, CheckpointRef: exit.CheckpointRef, IssuedUnix: 131, ExpiresUnix: 159}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize))
	verifier, err := NewCancelGrantVerifierV1(g.IssuerRef, g.IssuerKeyRef, g.IssuerRole, key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(140, 0)
	sg := signedCancelFixtureV1(t, g, key, openBytes, outBytes, exitBytes)
	for _, edit := range []func(*CancelGrantV1){
		func(v *CancelGrantV1) { v.OpeningOutcomeSHA256 = modeHash("f") },
		func(v *CancelGrantV1) { v.OpeningGrantSHA256 = modeHash("f") },
		func(v *CancelGrantV1) { v.ExpectedOrderVersion++ },
		func(v *CancelGrantV1) { v.RemainingRiskRaw++ },
		func(v *CancelGrantV1) { v.WriterLeaseSHA256 = modeHash("f") },
		func(v *CancelGrantV1) { v.ExitPlanSHA256 = modeHash("f") },
	} {
		v := g
		edit(&v)
		if _, err := BindModeCancelGrantV1(b, j, 0, signedCancelFixtureV1(t, v, key, openBytes, outBytes, exitBytes), verifier, f, now); err == nil {
			t.Fatal("valid signature over wrong cancel binding accepted")
		}
	}
	if _, err := NewCancelGrantVerifierV1(g.IssuerRef, g.IssuerKeyRef, OpeningGrantIssuerRoleV1, key.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("opening role accepted for cancel")
	}
	reuse := g
	reuse.IssuerRef, reuse.IssuerKeyRef, reuse.GrantRef, reuse.Nonce = og.IssuerRef, "fixture-rotated-stop-key", og.GrantRef, og.Nonce
	otherVerifier, _ := NewCancelGrantVerifierV1(reuse.IssuerRef, reuse.IssuerKeyRef, reuse.IssuerRole, key.Public().(ed25519.PublicKey))
	if _, err := BindModeCancelGrantV1(b, j, 0, signedCancelFixtureV1(t, reuse, key, openBytes, outBytes, exitBytes), otherVerifier, f, now); err == nil {
		t.Fatal("opening grant nonce/ref reused as separate cancel")
	}
	bound, err := BindModeCancelGrantV1(b, j, 0, sg, verifier, f, now)
	if err != nil || bound.Revision != j.Revision+1 || bound.Entries[0].NativeExitReceiptSHA != "" {
		t.Fatalf("bind local cancel grant: %v", err)
	}
	replay, err := BindModeCancelGrantV1(b, bound, 0, sg, verifier, f, now)
	if err != nil || replay.Revision != bound.Revision {
		t.Fatal("exact cancel grant replay changed journal")
	}
	r := futuresv2wire.AtomicV3ExitReceipt{Version: 3, Kind: "CANCEL", ActionRef: exit.ActionRef, EffectID: exit.EffectID, PlanSHA256: shaBytes(exitBytes),
		Status: "COMMITTED", WriterGeneration: exit.WriterGeneration, DecisionUnix: 140, QtyRaw: leg.QtyRaw, CanceledOrderID: leg.OrderID,
		CanceledVersion: leg.Version + 1, CancelHeldReleased: leg.RiskRaw + leg.FeeRaw}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*futuresv2wire.AtomicV3ExitReceipt){
		func(v *futuresv2wire.AtomicV3ExitReceipt) { v.CanceledVersion++ },
		func(v *futuresv2wire.AtomicV3ExitReceipt) { v.CancelHeldReleased-- },
		func(v *futuresv2wire.AtomicV3ExitReceipt) { v.LongPnLRaw = 1 },
		func(v *futuresv2wire.AtomicV3ExitReceipt) { v.TradeID = "other" },
	} {
		v := r
		edit(&v)
		bad, _ := json.Marshal(v)
		snap, _ := SnapshotCancelReceiptV1(exitBytes, bad)
		if _, err := ObserveModeCancelReceiptV1(b, bound, 0, snap); err == nil {
			t.Fatal("inconsistent original cancel receipt accepted")
		}
	}
	duplicate := append([]byte("{\"version\":3,"), raw[1:]...)
	if _, err := futuresv2wire.DecodeAtomicV3CancelReceipt(duplicate, exitBytes, exit); err == nil {
		t.Fatal("duplicate JSONB field accepted")
	}
	snap, err := SnapshotCancelReceiptV1(exitBytes, raw)
	if err != nil {
		t.Fatal(err)
	}
	final, err := ObserveModeCancelReceiptV1(b, bound, 0, snap)
	if err != nil || final.Revision != bound.Revision+1 || final.Entries[0].NativeExitReceiptSHA != shaBytes(raw) {
		t.Fatalf("record original shape: %v", err)
	}
	replay, err = ObserveModeCancelReceiptV1(b, final, 0, snap)
	if err != nil || replay.Revision != final.Revision {
		t.Fatal("exact cancel receipt replay changed journal")
	}
	// JSONB text must not be reconstructed or replaced, even if semantically equal.
	variant := append(append([]byte(nil), raw...), ' ')
	snap2, _ := SnapshotCancelReceiptV1(exitBytes, variant)
	if _, err := ObserveModeCancelReceiptV1(b, final, 0, snap2); err == nil {
		t.Fatal("distinct original byte digest accepted")
	}
	local, _ := json.Marshal(final)
	if bytes.Contains(local, []byte("fixture-private-")) || bytes.Contains(local, []byte("fixture-current-custody")) {
		t.Fatal("raw cancel authority or custody data persisted")
	}
}

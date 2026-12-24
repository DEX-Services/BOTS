package futureslifecycle

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dex/bots/internal/futuresv2wire"
	"github.com/dex/bots/internal/models"
)

func modeHash(c string) string { return strings.Repeat(c, 64) }

func TestModeV3ExactCanonicalEvidenceBinding(t *testing.T) {
	b := &models.Bot{ID: "fixture-bot", UserID: "fixture-owner", Market: models.Futures, Symbol: "BTC-BI2XUSD", Strategy: "grid", Investment: "100", Config: map[string]string{"grids": "2"}}
	spec := ModeSpecV3{Side: "LONG", OrderType: "LIMIT", TimeInForce: "GTC", MarginMode: "ISOLATED", QtyRaw: 5, Leverage: 2, LimitPriceRaw: 100, MaxPriceRaw: 100, PostOnly: true}
	j, err := NewModeJournalV3(b, "fixture-release", 9, []ModeSpecV3{spec})
	if err != nil || j.Validate(b) != nil {
		t.Fatalf("prepare: %v", err)
	}
	e := j.Entries[0]
	p := futuresv2wire.OwnerModePlanV3{
		Version: 3, PlanRef: "fixture-native-plan", ApprovalRef: "fixture-private-approval", ApprovalSHA256: modeHash("a"),
		WriterID: "fixture-writer", WriterGeneration: 7, CheckpointRef: "fixture-checkpoint", CheckpointSequence: 4,
		SourceHeadSHA256: modeHash("b"), BookHeadSHA256: modeHash("c"), BookSequence: 6, ObservedUnix: 100, ExpiresUnix: 120, BestOpposingPriceRaw: 101,
		Intent: futuresv2wire.OwnerModeIntentV3{Version: 3, Symbol: b.Symbol, ReleaseRef: j.Plan.ReleaseRef, ReleaseEpoch: j.Plan.ReleaseEpoch,
			OwnerID: b.UserID, ClientID: e.ClientID, OrderID: e.OrderID, IntentRef: "fixture-intent", PolicyRef: "fixture-private-policy", PolicySHA256: modeHash("a"),
			CustodyRef: "fixture-private-custody", CustodyVersion: 2, CustodySHA256: modeHash("b"), Side: spec.Side, OrderType: spec.OrderType,
			TimeInForce: spec.TimeInForce, MarginMode: spec.MarginMode, QtyRaw: spec.QtyRaw, Leverage: spec.Leverage, LimitPriceRaw: spec.LimitPriceRaw,
			MaxPriceRaw: spec.MaxPriceRaw, PostOnly: spec.PostOnly, NotBeforeUnix: 99, ExpiresUnix: 130},
		Reserve: &futuresv2wire.OwnerModeEffectV3{EffectID: "fixture-reserve", CommandSHA256: modeHash("d")}, Fills: []futuresv2wire.OwnerModeFillV3{},
	}
	p.IntentSHA256, err = futuresv2wire.OwnerModeIntentDigestV3(p.Intent)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := futuresv2wire.EncodeOwnerModePlanV3(p)
	if err != nil {
		t.Fatal(err)
	}
	planSHA, err := futuresv2wire.OwnerModePlanDigestV3(p)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := futuresv2wire.EncodeOwnerModeStoredReceiptV3(futuresv2wire.OwnerModeStoredReceiptV3{
		Version: 3, EffectID: p.Reserve.EffectID, Kind: "reserve", Symbol: p.Intent.Symbol, PlanSHA256: planSHA, CommandSHA256: p.Reserve.CommandSHA256,
		WriterGeneration: p.WriterGeneration, QtyRaw: 5, ReceiptVersion: 1, Status: "applied",
	})
	if err != nil {
		t.Fatal(err)
	}
	out := futuresv2wire.OwnerModeOutcomeV3{Version: 3, PlanSHA256: planSHA, Outcome: "COMMITTED", DecisionUnix: 100, WriterGeneration: 7, RestingRaw: 5,
		Reserve: &futuresv2wire.OwnerModeReceiptV3{Effect: *p.Reserve, ReceiptBytes: receipt, ReceiptSHA256: shaBytes(receipt), WriterGeneration: 7, QtyRaw: 5},
		Fills:   []futuresv2wire.OwnerModeReceiptV3{}, AtomicCommitRef: "fixture-private-commit", DecisionEvidenceSHA256: modeHash("e")}
	outRaw, err := futuresv2wire.EncodeOwnerModeOutcomeV3(out, p)
	if err != nil {
		t.Fatal(err)
	}
	planInput, outcomeInput := append([]byte(nil), raw...), append([]byte(nil), outRaw...)
	snapshot, err := SnapshotModeEvidenceV3(planInput, outcomeInput)
	if err != nil {
		t.Fatal(err)
	}
	// Caller mutation after snapshot must not change the accepted plan or
	// outcome bytes used for validation and hashing.
	planInput[0], outcomeInput[0] = '!', '!'
	snapObserved, err := ObserveModeV3Snapshot(b, j, 0, snapshot)
	if err != nil || snapObserved.Revision != 3 || snapObserved.Entries[0].NativePlanSHA != shaBytes(raw) ||
		snapObserved.Entries[0].NativeOutcomeSHA != shaBytes(outRaw) {
		t.Fatal("snapshot did not retain exact original candidate bytes")
	}
	if _, err := ObserveModeV3(b, j, 0, append(append([]byte(nil), raw...), ' '), nil); err == nil {
		t.Fatal("noncanonical wire accepted")
	}
	wrong := p
	wrong.Intent.QtyRaw++
	wrong.IntentSHA256, _ = futuresv2wire.OwnerModeIntentDigestV3(wrong.Intent)
	wrongRaw, err := futuresv2wire.EncodeOwnerModePlanV3(wrong)
	if err != nil {
		t.Fatal("invalid negative fixture", err)
	}
	if _, err := ObserveModeV3(b, j, 0, wrongRaw, nil); err == nil {
		t.Fatal("valid canonical but different immutable order accepted")
	}
	j, err = ObserveModeV3(b, j, 0, raw, nil)
	if err != nil || j.Revision != 2 || j.Entries[0].NativePlanSHA != shaBytes(raw) {
		t.Fatalf("bind plan: %v", err)
	}
	other := p
	other.ApprovalRef = "fixture-other-approval"
	otherRaw, err := futuresv2wire.EncodeOwnerModePlanV3(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ObserveModeV3(b, j, 0, otherRaw, nil); err == nil {
		t.Fatal("second native approval/plan accepted")
	}
	j, err = ObserveModeV3(b, j, 0, raw, outRaw)
	if err != nil || j.Revision != 3 || j.Entries[0].NativeOutcomeSHA != shaBytes(outRaw) {
		t.Fatalf("bind outcome: %v", err)
	}
	again, err := ObserveModeV3(b, j, 0, raw, outRaw)
	if err != nil || again.Revision != j.Revision {
		t.Fatal("exact observation replay advanced revision")
	}
	otherOutcome := out
	otherOutcome.DecisionEvidenceSHA256 = modeHash("f")
	otherOutcomeRaw, err := futuresv2wire.EncodeOwnerModeOutcomeV3(otherOutcome, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ObserveModeV3(b, j, 0, raw, otherOutcomeRaw); err == nil {
		t.Fatal("changed original native outcome accepted")
	}
	badOutcome := append([]byte(nil), outRaw...)
	badOutcome = append(badOutcome, ' ')
	if _, err := ObserveModeV3(b, j, 0, raw, badOutcome); err == nil {
		t.Fatal("noncanonical outcome accepted")
	}
	localBytes, err := json.Marshal(j)
	if err != nil || bytes.Contains(localBytes, []byte("fixture-private-")) || bytes.Contains(localBytes, []byte("fixture-reserve")) {
		t.Fatal("raw private plan/receipt contents were persisted in bot journal")
	}
}

func TestModeV3EvidenceSnapshotBounds(t *testing.T) {
	if _, err := SnapshotModeEvidenceV3(nil, nil); err == nil {
		t.Fatal("empty plan accepted")
	}
	if _, err := SnapshotModeEvidenceV3(make([]byte, (128<<10)+1), nil); err == nil {
		t.Fatal("over-limit plan accepted")
	}
	if _, err := SnapshotModeEvidenceV3([]byte("{}"), make([]byte, (512<<10)+1)); err == nil {
		t.Fatal("over-limit outcome accepted")
	}
}

func TestModeV3LocalModeBoundaries(t *testing.T) {
	b := &models.Bot{ID: "fixture-bot", UserID: "fixture-owner", Market: models.Futures, Symbol: "BTC-BI2XUSD"}
	spec := ModeSpecV3{Side: "LONG", OrderType: "LIMIT", TimeInForce: "IOC", MarginMode: "ISOLATED", QtyRaw: 1, Leverage: 1, LimitPriceRaw: 1, MaxPriceRaw: 1}
	if _, err := NewModeJournalV3(b, "fixture-release", 9, []ModeSpecV3{spec}); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*ModeSpecV3){
		func(v *ModeSpecV3) { v.MarginMode = "CROSS" },
		func(v *ModeSpecV3) { v.TimeInForce = "GTC" },
		func(v *ModeSpecV3) { v.PostOnly = true },
		func(v *ModeSpecV3) { v.ReduceOnly = true },
		func(v *ModeSpecV3) { v.OrderType = "MARKET" },
	} {
		v := spec
		change(&v)
		if _, err := NewModeJournalV3(b, "fixture-release", 9, []ModeSpecV3{v}); err == nil {
			t.Fatal("unsupported local mode accepted")
		}
	}
}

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

// All keys, plans and signatures in this file are synthetic unit-test
// fixtures. There is no issuer, real approval or native service provider.
func openingGrantFixture(t *testing.T, b *models.Bot, j ModeJournalV3, index int) (OpeningGrantV1, []byte, OpeningCurrentFenceV1) {
	t.Helper()
	e := j.Entries[index]
	p := futuresv2wire.OwnerModePlanV3{
		Version: 3, PlanRef: "fixture-plan", ApprovalRef: "fixture-owner-approval", ApprovalSHA256: modeHash("a"),
		WriterID: "fixture-writer", WriterGeneration: 7, CheckpointRef: "fixture-checkpoint", CheckpointSequence: 4,
		SourceHeadSHA256: modeHash("b"), BookHeadSHA256: modeHash("c"), BookSequence: 6, ObservedUnix: 100, ExpiresUnix: 120, BestOpposingPriceRaw: 101,
		Intent: futuresv2wire.OwnerModeIntentV3{Version: 3, Symbol: b.Symbol, ReleaseRef: j.Plan.ReleaseRef, ReleaseEpoch: j.Plan.ReleaseEpoch,
			OwnerID: b.UserID, ClientID: e.ClientID, OrderID: e.OrderID, IntentRef: "fixture-intent", PolicyRef: "fixture-policy", PolicySHA256: modeHash("a"),
			CustodyRef: "fixture-custody", CustodyVersion: 2, CustodySHA256: modeHash("b"), Side: "LONG", OrderType: "LIMIT",
			TimeInForce: "GTC", MarginMode: "ISOLATED", QtyRaw: 5, Leverage: 2, LimitPriceRaw: 100, MaxPriceRaw: 100, PostOnly: true, NotBeforeUnix: 99, ExpiresUnix: 130},
		Reserve: &futuresv2wire.OwnerModeEffectV3{EffectID: "fixture-native-reserve", CommandSHA256: modeHash("d")}, Fills: []futuresv2wire.OwnerModeFillV3{},
	}
	var err error
	p.IntentSHA256, err = futuresv2wire.OwnerModeIntentDigestV3(p.Intent)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := futuresv2wire.EncodeOwnerModePlanV3(p)
	if err != nil {
		t.Fatal(err)
	}
	f := OpeningCurrentFenceV1{Symbol: b.Symbol, ReleaseRef: j.Plan.ReleaseRef, ReleaseEpoch: j.Plan.ReleaseEpoch, WriterID: p.WriterID,
		WriterGeneration: p.WriterGeneration, WriterLeaseSHA256: modeHash("e"), SourceHeadSHA256: p.SourceHeadSHA256,
		BookHeadSHA256: p.BookHeadSHA256, BookSequence: p.BookSequence, CheckpointRef: p.CheckpointRef, CheckpointSequence: p.CheckpointSequence,
		ObservedUnix: 102, ExpiresUnix: 120}
	g := OpeningGrantV1{Version: 1, Purpose: OpeningGrantPurposeV1, GrantRef: "fixture-private-grant", Nonce: "fixture-private-nonce",
		IssuerRef: "fixture-bot-issuer", IssuerKeyRef: "fixture-bot-key", IssuerRole: OpeningGrantIssuerRoleV1, BotID: b.ID, OwnerID: b.UserID,
		BotSpecSHA256: j.Plan.SpecSHA, BotPlanID: j.PlanID, ClientID: e.ClientID, OrderID: e.OrderID, Symbol: b.Symbol, ReleaseRef: p.Intent.ReleaseRef,
		ReleaseEpoch: p.Intent.ReleaseEpoch, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, WriterLeaseSHA256: f.WriterLeaseSHA256,
		SourceHeadSHA256: p.SourceHeadSHA256, BookHeadSHA256: p.BookHeadSHA256, BookSequence: p.BookSequence, CheckpointRef: p.CheckpointRef,
		CheckpointSequence: p.CheckpointSequence, IntentSHA256: p.IntentSHA256, PlanSHA256: shaBytes(raw), IssuedUnix: 101, ExpiresUnix: 119}
	return g, raw, f
}

func signedOpeningFixture(t *testing.T, g OpeningGrantV1, plan []byte, key ed25519.PrivateKey) OpeningGrantSnapshotV1 {
	t.Helper()
	raw, err := EncodeOpeningGrantV1(g)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := SnapshotOpeningGrantV1(raw, ed25519.Sign(key, openingGrantMessageV1(raw)), plan)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestOpeningGrantV1AdditionalSignatureAndLocalReplay(t *testing.T) {
	b := &models.Bot{ID: "fixture-bot", UserID: "fixture-owner", Market: models.Futures, Symbol: "BTC-BI2XUSD", Strategy: "grid", Investment: "100"}
	spec := ModeSpecV3{Side: "LONG", OrderType: "LIMIT", TimeInForce: "GTC", MarginMode: "ISOLATED", QtyRaw: 5, Leverage: 2, LimitPriceRaw: 100, MaxPriceRaw: 100, PostOnly: true}
	j, err := NewModeJournalV3(b, "fixture-release", 9, []ModeSpecV3{spec, spec})
	if err != nil {
		t.Fatal(err)
	}
	g, plan, fence := openingGrantFixture(t, b, j, 0)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	verifier, err := NewOpeningGrantVerifierV1(g.IssuerRef, g.IssuerKeyRef, g.IssuerRole, key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(105, 0)
	snapshot := signedOpeningFixture(t, g, plan, key)
	bound, err := BindModeOpeningGrantV1(b, j, 0, snapshot, verifier, fence, now)
	if err != nil || bound.Revision != 3 || bound.Entries[0].OpeningGrantSHA == "" || bound.Entries[0].NativeOutcomeSHA != "" {
		t.Fatalf("signed shape binding: %v", err)
	}
	replay, err := BindModeOpeningGrantV1(b, bound, 0, snapshot, verifier, fence, now)
	if err != nil || replay.Revision != bound.Revision {
		t.Fatal("exact valid grant replay advanced journal")
	}
	if _, err := BindModeOpeningGrantV1(b, bound, 0, snapshot, verifier, fence, time.Unix(g.ExpiresUnix, 0)); err == nil {
		t.Fatal("expired grant replay accepted")
	}
	bad := snapshot
	bad.signature = append([]byte(nil), snapshot.signature...)
	bad.signature[0] ^= 1
	if _, err := BindModeOpeningGrantV1(b, j, 0, bad, verifier, fence, now); err == nil {
		t.Fatal("tampered signature accepted")
	}
	otherKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	wrongVerifier, _ := NewOpeningGrantVerifierV1(g.IssuerRef, g.IssuerKeyRef, g.IssuerRole, otherKey.Public().(ed25519.PublicKey))
	if _, err := BindModeOpeningGrantV1(b, j, 0, snapshot, wrongVerifier, fence, now); err == nil {
		t.Fatal("unapproved signer accepted")
	}
	if _, err := NewOpeningGrantVerifierV1(g.IssuerRef, g.IssuerKeyRef, "USER_GATEWAY", key.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("user gateway role accepted")
	}
	for _, change := range []func(*OpeningCurrentFenceV1){
		func(v *OpeningCurrentFenceV1) { v.WriterGeneration++ },
		func(v *OpeningCurrentFenceV1) { v.SourceHeadSHA256 = modeHash("f") },
		func(v *OpeningCurrentFenceV1) { v.WriterLeaseSHA256 = modeHash("f") },
		func(v *OpeningCurrentFenceV1) { v.ExpiresUnix = 105 },
	} {
		v := fence
		change(&v)
		if _, err := BindModeOpeningGrantV1(b, j, 0, snapshot, verifier, v, now); err == nil {
			t.Fatal("different/stale fence accepted")
		}
	}
	for _, change := range []func(*OpeningGrantV1){
		func(v *OpeningGrantV1) { v.BotID = "other-bot" },
		func(v *OpeningGrantV1) { v.BotSpecSHA256 = modeHash("f") },
		func(v *OpeningGrantV1) { v.IssuerKeyRef = "other-key" },
		func(v *OpeningGrantV1) { v.PlanSHA256 = modeHash("f") },
		func(v *OpeningGrantV1) { v.ExpiresUnix = 121 },
	} {
		v := g
		change(&v)
		if _, err := BindModeOpeningGrantV1(b, j, 0, signedOpeningFixture(t, v, plan, key), verifier, fence, now); err == nil {
			t.Fatal("valid signature with conflicting grant binding accepted")
		}
	}
	g2, p2, f2 := openingGrantFixture(t, b, bound, 1)
	if _, err := BindModeOpeningGrantV1(b, bound, 1, signedOpeningFixture(t, g2, p2, key), verifier, f2, now); err == nil {
		t.Fatal("same grant ref/nonce across orders accepted")
	}
	rotated := g2
	rotated.IssuerKeyRef = "fixture-rotated-bot-key"
	rotatedVerifier, err := NewOpeningGrantVerifierV1(rotated.IssuerRef, rotated.IssuerKeyRef, rotated.IssuerRole, otherKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BindModeOpeningGrantV1(b, bound, 1, signedOpeningFixture(t, rotated, p2, otherKey), rotatedVerifier, f2, now); err == nil {
		t.Fatal("key rotation made local issuer nonce reusable")
	}
	g2.GrantRef, g2.Nonce = "fixture-other-grant", "fixture-other-nonce"
	other, err := BindModeOpeningGrantV1(b, bound, 1, signedOpeningFixture(t, g2, p2, key), verifier, f2, now)
	if err != nil || other.Revision != 5 {
		t.Fatal("second distinct signed local correlation failed")
	}
	raw, err := json.Marshal(other)
	if err != nil || bytes.Contains(raw, []byte("fixture-private-")) || bytes.Contains(raw, []byte("fixture-bot-key")) {
		t.Fatal("raw grant/nonce/key reference persisted")
	}
}

func TestOpeningGrantV1CanonicalAndSnapshotBounds(t *testing.T) {
	b := &models.Bot{ID: "fixture-bot", UserID: "fixture-owner", Market: models.Futures, Symbol: "BTC-BI2XUSD"}
	j, err := NewModeJournalV3(b, "fixture-release", 9, []ModeSpecV3{{Side: "LONG", OrderType: "LIMIT", TimeInForce: "GTC", MarginMode: "ISOLATED", QtyRaw: 5, Leverage: 2, LimitPriceRaw: 100, MaxPriceRaw: 100, PostOnly: true}})
	if err != nil {
		t.Fatal(err)
	}
	g, plan, _ := openingGrantFixture(t, b, j, 0)
	raw, err := EncodeOpeningGrantV1(g)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeOpeningGrantV1(append(append([]byte(nil), raw...), ' ')); err == nil {
		t.Fatal("noncanonical grant bytes accepted")
	}
	if _, err := SnapshotOpeningGrantV1(make([]byte, maxOpeningGrantBytesV1+1), make([]byte, ed25519.SignatureSize), plan); err == nil {
		t.Fatal("oversized grant accepted")
	}
	if _, err := SnapshotOpeningGrantV1(raw, make([]byte, ed25519.SignatureSize-1), plan); err == nil {
		t.Fatal("wrong signature size accepted")
	}
}

package futureslifecycle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
	"github.com/dex/bots/internal/models"
)

// No TLS/network/DB/service is used. These test keys and raw proofs are
// synthetic fixtures; only the local transition and immutable request gates
// are exercised by this test. The signed recovery codec is tested separately.
func TestNativeV3ClaimOnceAndUnknownHold(t *testing.T) {
	b := &models.Bot{ID: "fixture-bot", UserID: "fixture-owner", Market: models.Futures, Symbol: "BTC-BI2XUSD", Strategy: "grid", Investment: "100"}
	spec := ModeSpecV3{Side: "LONG", OrderType: "LIMIT", TimeInForce: "GTC", MarginMode: "ISOLATED", QtyRaw: 5, Leverage: 2, LimitPriceRaw: 100, MaxPriceRaw: 100, PostOnly: true}
	j, e := NewModeJournalV3(b, "fixture-release", 9, []ModeSpecV3{spec, spec})
	if e != nil {
		t.Fatal(e)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	prepare := func(index int) (NativeDispatchV3, OpeningGrantVerifierV1) {
		g, p, f := openingGrantFixture(t, b, j, index)
		g.GrantRef += string(rune('a' + index))
		g.Nonce += string(rune('a' + index))
		s := signedOpeningFixture(t, g, p, key)
		v, e := NewOpeningGrantVerifierV1(g.IssuerRef, g.IssuerKeyRef, g.IssuerRole, key.Public().(ed25519.PublicKey))
		if e != nil {
			t.Fatal(e)
		}
		raw, e := json.Marshal(w.AtomicV3BotOpenRequest{AtomicV3OpenRequest: w.AtomicV3OpenRequest{Symbol: b.Symbol, Plan: p, OwnerSignature: make([]byte, 64), PolicySignature: make([]byte, 64), CheckpointManifest: []byte("{}"), CheckpointSignature: make([]byte, 64), Makers: []w.AtomicV3MakerSignature{}}, Grant: s.grant, GrantSignature: s.signature})
		if e != nil {
			t.Fatal(e)
		}
		d, e := PrepareNativeOpeningV3(raw, f)
		if e != nil {
			t.Fatal(e)
		}
		raw[0] = '!'
		if d.sha != shaBytes(d.body) {
			t.Fatal("mutable request leaked")
		}
		return d, v
	}
	d, v := prepare(0)
	d2, _ := prepare(1)
	now := time.Unix(105, 0)
	if _, e = ClaimNativeDispatchV3(b, j, 1, d2, v, CancelGrantVerifierV1{}, now); !errors.Is(e, ErrUnknown) {
		t.Fatal("out of order")
	}
	claimed, e := ClaimNativeDispatchV3(b, j, 0, d, v, CancelGrantVerifierV1{}, now)
	if e != nil || claimed.Revision != 4 || claimed.Entries[0].OpeningDispatchSHA != d.sha {
		t.Fatalf("claim: %v", e)
	}
	if _, e = ClaimNativeDispatchV3(b, claimed, 0, d, v, CancelGrantVerifierV1{}, now); !errors.Is(e, ErrUnknown) {
		t.Fatal("duplicate claim")
	}
	if _, e = ClaimNativeDispatchV3(b, claimed, 1, d2, v, CancelGrantVerifierV1{}, now); !errors.Is(e, ErrUnknown) {
		t.Fatal("unknown first allowed second")
	}
	if _, e = RecordNativeDirectV3(b, claimed, 0, NativeDirectV3{}); e == nil {
		t.Fatal("zero direct accepted")
	}
	if _, e = RecordNativeRecoveryV3(b, claimed, 0, NativeRecoveryEvidenceV3{path: w.AtomicV3BotOpenPath, plan: d.plan}, now); !errors.Is(e, ErrUnknown) {
		t.Fatal("bare recovery allowed unknown actor")
	}
	p, e := w.DecodeOwnerModePlanV3(d.plan)
	if e != nil {
		t.Fatal(e)
	}
	receipt, e := w.EncodeOwnerModeStoredReceiptV3(w.OwnerModeStoredReceiptV3{Version: 3, EffectID: p.Reserve.EffectID, Kind: "reserve", Symbol: p.Intent.Symbol, PlanSHA256: shaBytes(d.plan), CommandSHA256: p.Reserve.CommandSHA256, WriterGeneration: p.WriterGeneration, QtyRaw: 5, ReceiptVersion: 1, Status: "applied"})
	if e != nil {
		t.Fatal(e)
	}
	outcome, e := w.EncodeOwnerModeOutcomeV3(w.OwnerModeOutcomeV3{Version: 3, PlanSHA256: shaBytes(d.plan), Outcome: "COMMITTED", DecisionUnix: 105, WriterGeneration: p.WriterGeneration, RestingRaw: 5, Reserve: &w.OwnerModeReceiptV3{Effect: *p.Reserve, ReceiptBytes: receipt, ReceiptSHA256: shaBytes(receipt), WriterGeneration: p.WriterGeneration, QtyRaw: 5}, Fills: []w.OwnerModeReceiptV3{}, AtomicCommitRef: "atomic-" + shaBytes(d.plan), DecisionEvidenceSHA256: modeHash("e")}, p)
	if e != nil {
		t.Fatal(e)
	}
	// Synthetic raw shape can be stored by the old evidence-only path.
	// It does not become a trusted authenticated direct outcome.
	shape, e := ObserveModeV3(b, claimed, 0, d.plan, outcome)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = RecordNativeRecoveryV3(b, shape, 0, NativeRecoveryEvidenceV3{path: w.AtomicV3BotOpenPath, plan: d.plan}, now); !errors.Is(e, ErrUnknown) {
		t.Fatal("shape promoted to direct")
	}
	// Only test code can make this opaque same-package direct fixture.
	direct, e := RecordNativeDirectV3(b, claimed, 0, NativeDirectV3{dispatch: d, original: outcome})
	if e != nil || direct.Entries[0].OpeningDirectSHA != shaBytes(outcome) || direct.Entries[0].OpeningRecoverySHA != "" {
		t.Fatalf("direct receipt: %v", e)
	}
	if _, e = ClaimNativeDispatchV3(b, direct, 1, d2, v, CancelGrantVerifierV1{}, now); !errors.Is(e, ErrUnknown) {
		t.Fatal("direct alone released next order")
	}
	if _, e = RecordNativeRecoveryV3(b, direct, 0, NativeRecoveryEvidenceV3{path: w.AtomicV3BotOpenPath, plan: d.plan}, now); e == nil {
		t.Fatal("unsigned recovery accepted")
	}
	if b.Status == models.StatusRunning || b.Status == models.StatusStopped {
		t.Fatal("local fixture promoted bot status")
	}
}

func TestNativeV3CheckpointSeparateSignature(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, ed25519.SeedSize))
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{12}, ed25519.SeedSize))
	cp := nativeCheckpointV3{Version: 3, CheckpointRef: "fixture-checkpoint", ReleaseRef: "fixture-release", ReleaseEpoch: 9,
		Symbol: "BTC-BI2XUSD", WriterID: "fixture-writer", WriterGeneration: 7, SourceSequence: 3, BookSequence: 4, SourceSHA256: modeHash("a"), BookSHA256: modeHash("b"), ObservedUnix: 100, ExpiresUnix: 120}
	raw, e := json.Marshal(cp)
	if e != nil {
		t.Fatal(e)
	}
	sig := ed25519.Sign(key, append([]byte("BITDX_FUTURES_V3_CHECKPOINT_V1\n"), raw...))
	if p, ok := decodeNativeCheckpointV3(raw, sig, key.Public().(ed25519.PublicKey), 105); !ok || p != cp {
		t.Fatal("valid checkpoint rejected")
	}
	if _, ok := decodeNativeCheckpointV3(raw, sig, other.Public().(ed25519.PublicKey), 105); ok {
		t.Fatal("wrong independent checkpoint signer")
	}
	if _, ok := decodeNativeCheckpointV3(raw, sig, key.Public().(ed25519.PublicKey), 120); ok {
		t.Fatal("expired checkpoint accepted")
	}
	if _, ok := decodeNativeCheckpointV3(append(bytes.Clone(raw), ' '), sig, key.Public().(ed25519.PublicKey), 105); ok {
		t.Fatal("noncanonical checkpoint accepted")
	}
}

func TestNativeV3DedicatedPrivateEndpointAndCanceledContext(t *testing.T) {
	for _, s := range []string{"https://127.0.0.1:8443", "https://10.0.2.3:8443", "https://172.16.0.1:443", "https://192.168.1.2:443"} {
		if _, e := parseNativeBotBaseV3(s); e != nil {
			t.Fatalf("private endpoint refused: %s", s)
		}
	}
	for _, s := range []string{"https://example.com:443", "https://8.8.8.8:443", "https://127.0.0.1", "https://127.0.0.1:0", "https://127.0.0.1:0443", "https://[::1]:443", "http://127.0.0.1:443", "https://127.0.0.1:443/", "https://127.0.0.1:443?x=1", "https://user@127.0.0.1:443", "https://127.0.0.1:443#x"} {
		if _, e := parseNativeBotBaseV3(s); e == nil {
			t.Fatalf("unapproved destination: %s", s)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// A zero/default coordinator cannot access the store or any endpoint.
	c := &NativeBotCoordinatorV3{}
	for _, x := range []context.Context{nil, ctx} {
		if _, e := c.Execute(x, ModeJournalV3{}, 0, NativeDispatchV3{}, ""); !errors.Is(e, ErrConflict) {
			t.Fatal("nil/canceled context accepted")
		}
		if _, e := c.ObserveCurrent(x, ModeJournalV3{}, 0, NativeDispatchV3{}, w.OwnerModeRecoveryPinV3{}, nil, nil, w.AtomicV3SignedObservationReply{}); !errors.Is(e, ErrConflict) {
			t.Fatal("nil/canceled recovery accepted")
		}
	}
}

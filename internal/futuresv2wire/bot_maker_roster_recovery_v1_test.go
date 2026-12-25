package futuresv2wire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
)

// Actual-style independent signed synthetic original+current roster, not
// a native database observation or production signer.
func TestBotMakerRosterSignedCurrentOpenV1(t *testing.T) {
	f := newRecoveryFixtureV3(t, "post-only")
	checkpointKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{51}, 32))
	rosterKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{52}, 32))
	otherKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{53}, 32))
	f.pin.CheckpointSignerSHA256 = ownerModeDigestV3(checkpointKey.Public().(ed25519.PublicKey))
	current, reader, manifest, sig := f.sealed(t, nil)
	plan, e := DecodeOwnerModePlanV3(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	i := plan.Intent
	h := modeFixtureHashV3("a")
	scope := BotMakerRosterScopeV1{ReaderApprovalRef: "roster-reader", BotID: "bot", OwnerID: i.OwnerID, BotSpecSHA256: h, RootSHA256: h, RosterSHA256: h, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: current.WriterID, WriterGeneration: current.WriterGeneration, LeaseSHA256: current.LeaseSHA256}
	entry := BotMakerRosterEntryV1{OrderID: i.OrderID, ClientID: i.ClientID, ChildPlanID: h, CycleBindingSHA256: h, PlanSHA256: f.r.PlanSHA256, GrantEvidenceSHA256: h}
	raw := func(x any) json.RawMessage { return recoveryJSONV3(t, x) }
	row := BotMakerOrderReadV1{Scope: raw(entry), State: "OPEN", OrderType: "LIMIT", Side: i.Side, PriceRaw: i.LimitPriceRaw, MaxPriceRaw: i.MaxPriceRaw, Leverage: i.Leverage, QtyRaw: i.QtyRaw, RemainingRaw: i.QtyRaw, OrderVersion: 1,
		OriginalOutcomeSHA256: f.r.OutcomeSHA256, OriginalTxSHA256: h, OriginalPostSourceSequence: f.r.PostSourceSequence, OriginalPostBookSequence: f.r.PostBookSequence, OriginalPostSourceSHA256: f.r.PostSourceSHA256, OriginalPostBookSHA256: f.r.PostBookSHA256,
		MakerFills: []json.RawMessage{}, Terminal: json.RawMessage(`{"kind":"NONE"}`)}
	r := BotMakerRosterReadV1{Version: 1, BotMakerRosterScopeV1: scope, CurrentSourceSequence: f.r.CurrentSourceSequence, CurrentBookSequence: f.r.CurrentBookSequence, CurrentSourceSHA256: f.r.CurrentSourceSHA256, CurrentBookSHA256: f.r.CurrentBookSHA256, ReadExpiresUnix: 114, Orders: []json.RawMessage{raw(row)}}
	cp := raw(botConsumptionCheckpointV1{Version: 3, CheckpointRef: current.CurrentCheckpointRef, ReleaseRef: current.ReleaseRef, ReleaseEpoch: current.ReleaseEpoch, Symbol: current.Symbol, WriterID: current.WriterID, WriterGeneration: current.WriterGeneration, SourceSequence: current.CurrentSourceSequence, BookSequence: current.CurrentBookSequence, SourceSHA256: current.CurrentSourceSHA256, BookSHA256: current.CurrentBookSHA256, ObservedUnix: 110, ExpiresUnix: current.ExpiresUnix})
	cpSig := ed25519.Sign(checkpointKey, append([]byte("BITDX_FUTURES_V3_CHECKPOINT_V1\n"), cp...))
	pin := BotMakerRosterPinV1{Scope: scope, Current: current, CheckpointKey: checkpointKey.Public().(ed25519.PublicKey), RosterKey: rosterKey.Public().(ed25519.PublicKey), RosterSignerRef: "roster-signer", Orders: []BotMakerRosterExpectedV1{{Entry: entry}}, OtherAuthorityRefs: []string{"other-authority"}, OtherAuthorityKeys: []ed25519.PublicKey{otherKey.Public().(ed25519.PublicKey)}}
	in := BotMakerRosterInputsV1{Reader: raw(r), Checkpoint: cp, CheckpointSignature: cpSig, CurrentBook: mustDecodeRecoveryFixtureV3(f.r.PostBookBytes), CurrentSource: mustDecodeRecoveryFixtureV3(f.r.PostSourceBytes), Originals: []BotMakerRosterOriginalV1{{Kind: "OPEN", Plan: f.plan, Reply: AtomicV3SignedObservationReply{Reader: reader, Manifest: manifest, Signature: sig}}}}
	rm, e := PrepareBotMakerRosterManifestV1(pin, in, 111)
	if e != nil {
		t.Fatal("valid independent synthetic originals/current", e)
	}
	rs := ed25519.Sign(rosterKey, append([]byte(BotMakerRosterDomainV1), rm...))
	v, e := VerifyBotMakerRosterV1(pin, in, rm, rs, 112)
	if e != nil {
		t.Fatal(e)
	}
	closed, exp, ok := v.ClosedOrders()
	if !ok || exp != 114 || len(closed) != 1 || closed[0].State != "OPEN" || closed[0].Entry != entry || closed[0].OriginalOutcomeSHA256 != f.r.OutcomeSHA256 {
		t.Fatal("closed order or native approval horizon")
	}
	if _, e = VerifyBotMakerRosterV1(pin, in, rm, rs, 114); e == nil {
		t.Fatal("expired actual native scope")
	}
	bad := in
	bad.CurrentBook = append(bytes.Clone(in.CurrentBook), 'x')
	if _, e = VerifyBotMakerRosterV1(pin, bad, rm, rs, 112); e == nil {
		t.Fatal("changed current Book")
	}
	bad = in
	bad.Originals = nil
	if _, e = VerifyBotMakerRosterV1(pin, bad, rm, rs, 112); e == nil {
		t.Fatal("missing actual original")
	}
	if _, _, ok := (VerifiedBotMakerRosterV1{}).ClosedOrders(); ok {
		t.Fatal("unverified typed roster")
	}
}

func TestBotMakerRosterPositiveShapeAndMissingChainV1(t *testing.T) {
	h := strings.Repeat("a", 64)
	h2 := strings.Repeat("b", 64)
	scope := BotMakerRosterScopeV1{ReaderApprovalRef: "approval", BotID: "bot", OwnerID: "owner", BotSpecSHA256: h, RootSHA256: h, RosterSHA256: h, ReleaseRef: "rel", ReleaseEpoch: 1, Symbol: "BTC-BI2XUSD", WriterID: "writer", WriterGeneration: 1, LeaseSHA256: h}
	entry := BotMakerRosterEntryV1{OrderID: OwnerModeOrderIDV3(scope.Symbol, scope.ReleaseRef, scope.OwnerID, "client"), ClientID: "client", ChildPlanID: h, CycleBindingSHA256: h, PlanSHA256: h, GrantEvidenceSHA256: h}
	raw := func(v any) json.RawMessage {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	f := BotMakerFillV1{PlanSHA256: h2, OutcomeSHA256: h2, EffectID: "effect", TradeID: "trade", ReceiptSHA256: h2, NativeTxSHA256: h2, VersionBefore: 1, VersionAfter: 2, AvailableQtyRaw: 10, QtyRaw: 10, PriceRaw: 100, PostSourceSequence: 3, PostBookSequence: 3, PostSourceSHA256: h2, PostBookSHA256: h2}
	o := BotMakerOrderReadV1{Scope: raw(entry), State: "FILLED", OrderType: "LIMIT", Side: "LONG", PriceRaw: 100, MaxPriceRaw: 100, Leverage: 10, QtyRaw: 10, FilledRaw: 10, OrderVersion: 2, OriginalOutcomeSHA256: h, OriginalTxSHA256: h,
		OriginalPostSourceSequence: 2, OriginalPostBookSequence: 2, OriginalPostSourceSHA256: h, OriginalPostBookSHA256: h, MakerFills: []json.RawMessage{raw(f)}, Terminal: json.RawMessage(`{"kind":"NONE"}`)}
	r := BotMakerRosterReadV1{Version: 1, BotMakerRosterScopeV1: scope, CurrentSourceSequence: 4, CurrentBookSequence: 4, CurrentSourceSHA256: h2, CurrentBookSHA256: h2, ReadExpiresUnix: 10}
	encode := func(q BotMakerOrderReadV1) []byte { r.Orders = []json.RawMessage{raw(q)}; return raw(r) }
	// Shape only. This is deliberately not a signed/native/authority proof.
	if _, e := DecodeBotMakerRosterV1(encode(o)); e != nil {
		t.Fatal(e)
	}
	for name, mut := range map[string]func(*BotMakerOrderReadV1){
		"missing-fill":   func(q *BotMakerOrderReadV1) { q.MakerFills = []json.RawMessage{} },
		"duplicate-fill": func(q *BotMakerOrderReadV1) { q.MakerFills = append(q.MakerFills, q.MakerFills[0]) },
		"wrong-version": func(q *BotMakerOrderReadV1) {
			x := f
			x.VersionBefore = 2
			x.VersionAfter = 3
			q.MakerFills = []json.RawMessage{raw(x)}
		},
		"wrong-remaining": func(q *BotMakerOrderReadV1) { x := f; x.AvailableQtyRaw = 9; q.MakerFills = []json.RawMessage{raw(x)} },
		"wrong-filled":    func(q *BotMakerOrderReadV1) { q.FilledRaw = 9; q.CanceledRaw = 1 },
		"wrong-order":     func(q *BotMakerOrderReadV1) { x := entry; x.ClientID = "other"; q.Scope = raw(x) },
		"inferred-cancel": func(q *BotMakerOrderReadV1) {
			q.State = "CANCELED"
			q.FilledRaw = 0
			q.CanceledRaw = 10
			q.MakerFills = []json.RawMessage{}
		},
	} {
		t.Run(name, func(t *testing.T) {
			q := o
			mut(&q)
			if _, e := DecodeBotMakerRosterV1(encode(q)); e == nil {
				t.Fatal("unproved roster accepted")
			}
		})
	}
	if _, e := VerifyBotMakerRosterV1(BotMakerRosterPinV1{}, BotMakerRosterInputsV1{Reader: encode(o)}, nil, nil, 1); e == nil {
		t.Fatal("unsigned reader considered authority")
	}
}

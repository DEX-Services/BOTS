package futuresv2wire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// Independently constructed synthetic currently signed native stock snapshot
// with two FIFO makers at the same price, not a historical outcome reader.
func TestNativePlanPreparationExactFIFO(t *testing.T) {
	i := modeFixturePlanV3(t).Intent
	i.QtyRaw = 5
	i.LimitPriceRaw = 100
	i.MaxPriceRaw = 100
	i.CustodySHA256 = modeFixtureHashV3("a")
	taker := ownerModeRecoveryCustodyV3{i.OwnerID, i.CustodyRef, i.CustodyVersion, i.CustodySHA256}
	makerRow := func(owner, client string, qty, created int64) OwnerModeRecoveryBookRowV3 {
		return OwnerModeRecoveryBookRowV3{ID: OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, owner, client), Account: owner, ClientID: client, Side: "SHORT", PriceRaw: 99, MaxPriceRaw: 100, QtyRaw: qty, RemainingRaw: qty, Leverage: 10, HeldRaw: json.Number("1"), HeldRiskRaw: 1, CreatedNS: created, Version: 2, PolicyRef: "maker-policy", PolicySHA256: modeFixtureHashV3("b"), CustodyRef: owner + "-custody", CustodyVersion: 3, CustodySHA256: modeFixtureHashV3("c")}
	}
	r1, r2 := makerRow("owner-maker-one", "client-maker-one", 3, 1), makerRow("owner-maker-two", "client-maker-two", 4, 2)
	cpKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	prepKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	pin := NativePlanPrestatePinV1{Version: 3, Lane: NativeStockPlanLaneV1, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: "writer", WriterGeneration: 7, CheckpointRef: "current-checkpoint", SourceSequence: 2, BookSequence: 2, LeaseSHA256: modeFixtureHashV3("d"), CheckpointSignerRef: "checkpoint-signer", CheckpointSigner: cpKey.Public().(ed25519.PublicKey), ExpiresUnix: 129}
	rawB := stockPrepTestRawV1(t, map[string]any{"version": 3, "releaseRef": i.ReleaseRef, "releaseEpoch": i.ReleaseEpoch, "symbol": i.Symbol, "bookSequence": 2, "orders": []OwnerModeRecoveryBookRowV3{r1, r2}})
	pin.BookSHA256 = ownerModeDigestV3(rawB)
	rawS := stockPrepTestRawV1(t, map[string]any{"version": 3, "releaseRef": i.ReleaseRef, "releaseEpoch": i.ReleaseEpoch, "symbol": i.Symbol, "writerId": pin.WriterID, "writerGeneration": 7, "sourceSequence": 2, "bookSequence": 2, "bookSha256": pin.BookSHA256, "custody": []ownerModeRecoveryCustodyV3{taker, {r1.Account, r1.CustodyRef, r1.CustodyVersion, r1.CustodySHA256}, {r2.Account, r2.CustodyRef, r2.CustodyVersion, r2.CustodySHA256}}, "positions": []any{}, "effects": []any{}, "outcomes": []any{}, "outbox": []any{}})
	pin.SourceSHA256 = ownerModeDigestV3(rawS)
	read := stockPrepTestRawV1(t, nativePlanPrestateReadV1{Version: 3, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: pin.WriterID, WriterGeneration: 7, SourceSequence: 2, BookSequence: 2, SourceSHA256: pin.SourceSHA256, BookSHA256: pin.BookSHA256, SourceBytes: base64.StdEncoding.EncodeToString(rawS), BookBytes: base64.StdEncoding.EncodeToString(rawB)})
	cp := stockPrepTestRawV1(t, NativePlanCheckpointV1{Version: 3, CheckpointRef: pin.CheckpointRef, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: pin.WriterID, WriterGeneration: 7, SourceSequence: 2, BookSequence: 2, SourceSHA256: pin.SourceSHA256, BookSHA256: pin.BookSHA256, ObservedUnix: 100, ExpiresUnix: 128})
	sig := ed25519.Sign(cpKey, append([]byte(nativeStockCheckpointDomainV1), cp...))
	v, e := VerifyNativePlanPrestateV1(pin, read, cp, sig, 110)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyNativePlanPrestateV1(pin, append(bytes.Clone(read), 'x'), cp, sig, 110); e == nil {
		t.Fatal("altered read accepted")
	}
	alloc := func(r OwnerModeRecoveryBookRowV3, s string) NativePlanFillAllocationV1 {
		return NativePlanFillAllocationV1{MakerOrderID: r.ID, MakerVersion: r.Version, EffectID: "effect-" + s, TradeID: "trade-" + s, EvidenceID: "evidence-" + s, EvidenceSHA256: modeFixtureHashV3("e")}
	}
	g := NativePlanPreparationV1{Version: 1, Lane: pin.Lane, GrantRef: "grant", SignerRef: "prep-signer", Intent: i, PlanRef: "fresh-plan", ApprovalRef: "intent-approval", ApprovalSHA256: modeFixtureHashV3("f"), WriterID: pin.WriterID, WriterGeneration: pin.WriterGeneration, CheckpointRef: pin.CheckpointRef, SourceSequence: 2, BookSequence: 2, SourceSHA256: pin.SourceSHA256, BookSHA256: pin.BookSHA256, LeaseSHA256: pin.LeaseSHA256, ReserveEffectID: "reserve", Fills: []NativePlanFillAllocationV1{alloc(r1, "one"), alloc(r2, "two")}, ObservedUnix: 101, ExpiresUnix: 120}
	submit := func(x NativePlanPreparationV1) (NativePlanPreparedV1, error) {
		t.Helper()
		d, e := OwnerModeIntentDigestV3(x.Intent)
		if e != nil {
			t.Fatal(e)
		}
		x.IntentSHA256 = d
		raw := stockPrepTestRawV1(t, x)
		return PrepareNativeStockOwnerModeV1(v, NativePlanPreparationPinV1{SignerRef: x.SignerRef, GrantRef: x.GrantRef, IntentSHA256: d, Signer: prepKey.Public().(ed25519.PublicKey)}, raw, ed25519.Sign(prepKey, append([]byte(NativePlanPreparationDomainV1), raw...)), 110)
	}
	p, e := submit(g)
	if e != nil || len(p.Core.Fills) != 2 || p.Core.Fills[0].MakerOrderID != r1.ID || p.Core.Fills[0].QtyRaw != 3 || p.Core.Fills[1].MakerOrderID != r2.ID || p.Core.Fills[1].QtyRaw != 2 || p.Core.Remainder != nil {
		t.Fatal("FIFO plan", e)
	}
	d, _ := OwnerModeIntentDigestV3(i)
	expected := `{"version":3,"planRef":"fresh-plan","intentSha256":"` + d + `","effectId":"effect-one","kind":"execute","symbol":"` + i.Symbol + `","releaseRef":"` + i.ReleaseRef + `","releaseEpoch":9,"writerGeneration":7,"orderId":"` + i.OrderID + `","ownerId":"` + i.OwnerID + `","makerOrderId":"` + r1.ID + `","makerOwnerId":"` + r1.Account + `","makerVersion":2,"tradeId":"trade-one","evidenceId":"evidence-one","qtyRaw":3,"priceRaw":99}`
	if p.Core.Fills[0].Effect.CommandSHA256 != ownerModeDigestV3([]byte(expected)) {
		t.Fatal("native canonical command mismatch")
	}
	repeat, e := submit(g)
	if e != nil || !bytes.Equal(p.Raw, repeat.Raw) {
		t.Fatal("nondeterministic plan")
	}
	reversed := g
	reversed.Fills = []NativePlanFillAllocationV1{g.Fills[1], g.Fills[0]}
	if _, e = submit(reversed); e == nil {
		t.Fatal("reordered allocation")
	}
	stale := g
	stale.Intent.CustodyVersion--
	if _, e = submit(stale); e == nil {
		t.Fatal("stale owner head")
	}
	crossed := g
	crossed.Intent.PostOnly = true
	crossed.Intent.TimeInForce = "GTC"
	crossed.ReserveEffectID = ""
	crossed.Fills = []NativePlanFillAllocationV1{}
	p, e = submit(crossed)
	if e != nil || p.Core.RefusalReason != "POST_ONLY_CROSS" || p.Core.Reserve != nil {
		t.Fatal("post-only cross", e)
	}
	fok := g
	fok.Intent.TimeInForce = "FOK"
	fok.Intent.QtyRaw = 8
	fok.ReserveEffectID = ""
	fok.Fills = []NativePlanFillAllocationV1{}
	p, e = submit(fok)
	if e != nil || p.Core.RefusalReason != "FOK_UNFILLABLE" || p.Core.MatchableQtyRaw != 7 {
		t.Fatal("FOK original refusal", e)
	}
	ioc := g
	ioc.Intent.QtyRaw = 8
	ioc.RemainderEffectID = "terminal-remainder"
	p, e = submit(ioc)
	if e != nil || p.Core.MatchableQtyRaw != 7 || p.Core.Remainder == nil {
		t.Fatal("IOC remainder identity", e)
	}
	missing := ioc
	missing.RemainderEffectID = ""
	if _, e = submit(missing); e == nil {
		t.Fatal("manufactured remainder")
	}
	wrong := g
	wrong.Intent.OwnerID = "new-owner"
	wrong.Intent.OrderID = OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, wrong.Intent.OwnerID, i.ClientID)
	if _, e = submit(wrong); e == nil {
		t.Fatal("missing owner custody")
	}
	market := g
	market.Intent.OrderType = "MARKET"
	market.Intent.LimitPriceRaw = 0
	market.Intent.MarketWorstPriceRaw = 100
	p, e = submit(market)
	if e != nil || p.Core.MatchableQtyRaw != 5 {
		t.Fatal("bounded market", e)
	}
	v.lots["opposed-owner"] = ownerModeRecoveryLotV3{Account: i.OwnerID, Side: "SHORT"}
	if _, e = submit(g); e == nil {
		t.Fatal("opposed owner opening")
	}
	delete(v.lots, "opposed-owner")
	v.lots["opposed-maker"] = ownerModeRecoveryLotV3{Account: r1.Account, Side: "LONG"}
	if _, e = submit(g); e == nil {
		t.Fatal("opposed maker opening")
	}
	delete(v.lots, "opposed-maker")
	bad := g
	bad.SourceSHA256 = strings.Repeat("a", 64)
	if _, e = submit(bad); e == nil {
		t.Fatal("stale signed source")
	}
}

func stockPrepTestRawV1(t *testing.T, v any) []byte {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

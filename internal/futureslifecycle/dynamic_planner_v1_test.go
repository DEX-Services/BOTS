package futureslifecycle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
	"github.com/dex/bots/internal/models"
)

func dynamicFixtureV1(t *testing.T, strategy string, config map[string]string) (*models.Bot, DynamicStrategyJournalV1, ModeWorkerRunV1, verifiedStrategyMarketV1) {
	t.Helper()
	b := &models.Bot{ID: "fixture-bot", UserID: "fixture-owner", Market: models.Futures, Symbol: "BTC-BI2XUSD", Strategy: strategy, Investment: "1000", Config: config}
	j, e := NewDynamicStrategyJournalV1(b, "fixture-release", 1)
	if e != nil {
		t.Fatal(e)
	}
	r := ModeWorkerRunV1{WorkerID: "fixture-worker", Generation: 1, WorkerLeaseSHA256: modeHash("a"), WriterID: "fixture-writer", WriterGeneration: 1, WriterLeaseSHA256: modeHash("b"), ClaimSHA256: modeHash("c"), ClaimExpiresUnix: 200}
	j.WorkerRuns = []ModeWorkerRunV1{r}
	j.Revision++
	m := StrategyMarketV1{LotRaw: 10000000, TickRaw: strategyScaleV1, MaximumQtyRaw: 1000 * strategyScaleV1, MaximumPriceRaw: 1000 * strategyScaleV1,
		BidRaw: 99 * strategyScaleV1, AskRaw: 101 * strategyScaleV1, LastRaw: 100 * strategyScaleV1, BuyWorstRaw: 101 * strategyScaleV1, SellWorstRaw: 99 * strategyScaleV1,
		GridPostOnlyApproved: true, GridOppositeOpeningApproved: true, MarketIOCApproved: true, ObservedMillis: 105000, ExpiresMillis: 120000}
	return b, j, r, verifiedStrategyMarketV1{m, modeHash("d")}
}
func completeDynamicFixtureV1(t *testing.T, b *models.Bot, j DynamicStrategyJournalV1, when int64) DynamicStrategyJournalV1 {
	t.Helper()
	c := &j.Cycles[len(j.Cycles)-1]
	// Synthetic local prevalidated marker fixture only. No signer, native
	// effect or actual durable DB transaction asserted by this test.
	var filled int64
	for k := range c.Child.Entries {
		e := &c.Child.Entries[k]
		e.IntentSHA = modeHash("1")
		e.NativePlanSHA = modeHash("2")
		e.NativeOutcomeSHA = modeHash("3")
		e.OpeningGrantSHA = modeHash("4")
		e.OpeningGrantNonceSHA = digest([]any{"nonce", c.Child.PlanID, k})
		e.OpeningGrantRefSHA = digest([]any{"grant", c.Child.PlanID, k})
		e.OpeningDispatchSHA = modeHash("7")
		e.OpeningDirectSHA = e.NativeOutcomeSHA
		e.OpeningRecoverySHA = modeHash("8")
		c.Child.Revision += 6
		j.Revision += 6
		if !c.Specs[k].PostOnly {
			filled += c.Specs[k].QtyRaw
		}
	}
	p := DynamicCycleFinalV1{rootID: j.ID, planID: c.Child.PlanID, sha: modeHash("e"), revision: j.Revision, childRevision: c.Child.Revision, decisionMillis: when, filledRaw: filled, expiresMillis: when + 10000}
	n, e := ApplyDynamicCycleFinalV1(b, j, p, time.UnixMilli(when))
	if e != nil {
		t.Fatal(e)
	}
	return n
}
func TestDynamicGridPlannerActualBudgetAndTerminalTriggerV1(t *testing.T) {
	b, j, r, m := dynamicFixtureV1(t, "futures_grid", map[string]string{"marginMode": "ISOLATED", "lowerPrice": "90", "upperPrice": "110", "grids": "2", "leverage": "5"})
	p, e := planDynamicCandidateV1(j, r, m, VerifiedGridTerminalV1{})
	if e != nil {
		t.Fatal(e)
	}
	if len(p.cycle.Specs) != 2 || p.cycle.Levels[0] != 0 || p.cycle.Levels[1] != 2 ||
		p.cycle.Specs[0].Side != "LONG" || p.cycle.Specs[0].QtyRaw != 550000000 || p.cycle.Specs[1].Side != "SHORT" || p.cycle.Specs[1].QtyRaw != 450000000 {
		t.Fatalf("wrong exact ladder: %+v", p.cycle.Specs)
	}
	no := m
	no.m.GridPostOnlyApproved = false
	if _, e = planDynamicCandidateV1(j, r, no, VerifiedGridTerminalV1{}); e == nil {
		t.Fatal("plain GTC silently reinterpreted")
	}
	n, e := ApplyDynamicCandidateV1(b, j, p, time.UnixMilli(105100))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = planDynamicCandidateV1(n, r, m, VerifiedGridTerminalV1{}); !errors.Is(e, ErrUnknown) {
		t.Fatal("unfinished initial cycle allowed replenishment")
	}
	n = completeDynamicFixtureV1(t, b, n, 106000)
	if _, e = planDynamicCandidateV1(n, r, m, VerifiedGridTerminalV1{}); !errors.Is(e, ErrDynamicNotDueV1) {
		t.Fatal("no terminal fill proof allowed flip")
	}
	// Opaque pure planner test fixture only. Production terminal proof must
	// verify actual same-order signed maker-fill chain and current Book.
	term := VerifiedGridTerminalV1{rootID: n.ID, revision: n.Revision, orderID: n.Cycles[0].Child.Entries[0].OrderID, proofSHA: modeHash("f"), parentLevel: 0, parentSide: "LONG", expiresMillis: 119000}
	m.m.BidRaw = 98 * strategyScaleV1
	m.m.AskRaw = 99 * strategyScaleV1
	m.m.ObservedMillis = 107000
	flip, e := planDynamicCandidateV1(n, r, m, term)
	if e != nil {
		t.Fatal(e)
	}
	if flip.cycle.Specs[0].Side != "SHORT" || flip.cycle.Specs[0].LimitPriceRaw != 100*strategyScaleV1 || flip.cycle.Specs[0].QtyRaw != 500000000 {
		t.Fatal("wrong replenishment")
	}
	if flip.cycle.ParentTerminalSHA != term.proofSHA {
		t.Fatal("terminal lineage not retained")
	}
	n, e = ApplyDynamicCandidateV1(b, n, flip, time.UnixMilli(107100))
	if e != nil {
		t.Fatal(e)
	}
	if n.Cycles[0].Child.PlanID == n.Cycles[1].Child.PlanID || n.Cycles[0].Child.Entries[0].ClientID == n.Cycles[1].Child.Entries[0].ClientID {
		t.Fatal("cycle ID reuse")
	}
	n = completeDynamicFixtureV1(t, b, n, 108000)
	term.revision = n.Revision
	if _, e = planDynamicCandidateV1(n, r, m, term); !errors.Is(e, ErrDynamicNotDueV1) {
		t.Fatal("duplicate terminal replenishment accepted")
	}
}
func TestDynamicDCAAndTWAPScheduleActualUnitsV1(t *testing.T) {
	b, j, r, m := dynamicFixtureV1(t, "futures_dca", map[string]string{"marginMode": "ISOLATED", "amount": "100", "intervalSec": "60", "side": "BUY", "leverage": "2"})
	p, e := planDynamicCandidateV1(j, r, m, VerifiedGridTerminalV1{})
	if e != nil || p.cycle.Specs[0].QtyRaw != strategyScaleV1 || p.cycle.Specs[0].MarketWorstPriceRaw != 101*strategyScaleV1 {
		t.Fatal("DCA amount/mid sizing", e)
	}
	j, e = ApplyDynamicCandidateV1(b, j, p, time.UnixMilli(105100))
	if e != nil {
		t.Fatal(e)
	}
	j = completeDynamicFixtureV1(t, b, j, 106000)
	m.m.ObservedMillis = 165999
	m.m.ExpiresMillis = 200000
	if _, e = planDynamicCandidateV1(j, r, m, VerifiedGridTerminalV1{}); !errors.Is(e, ErrDynamicNotDueV1) {
		t.Fatal("early DCA")
	}
	m.m.ObservedMillis = 166000
	next, e := planDynamicCandidateV1(j, r, m, VerifiedGridTerminalV1{})
	if e != nil {
		t.Fatal(e)
	}
	nextJ, e := ApplyDynamicCandidateV1(b, j, next, time.UnixMilli(166000))
	if e != nil || nextJ.Cycles[0].Child.PlanID == nextJ.Cycles[1].Child.PlanID {
		t.Fatal("identical DCA spec must not reuse native plan ID")
	}
	_, tw, tr, tm := dynamicFixtureV1(t, "futures_twap", map[string]string{"marginMode": "ISOLATED", "side": "SELL", "totalQty": "1.05", "slices": "3", "durationSec": "3"})
	slice, e := planDynamicCandidateV1(tw, tr, tm, VerifiedGridTerminalV1{})
	if e != nil || slice.cycle.Specs[0].QtyRaw != 30000000 || slice.cycle.Specs[0].Side != "SHORT" {
		t.Fatal("TWAP equal floor lot slice", e)
	}
	b.Config["marginMode"] = "CROSS"
	if _, e = DynamicStrategyConfigForV1(b); e == nil {
		t.Fatal("unimplemented CROSS accepted")
	}
}
func TestDynamicMarketProofAndStopFenceV1(t *testing.T) {
	_, j, r, m := dynamicFixtureV1(t, "futures_dca", map[string]string{"marginMode": "ISOLATED", "amount": "100", "intervalSec": "60"})
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{51}, 32))
	cpKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{52}, 32))
	v, _ := NewStrategyMarketVerifierV1("market-role", StrategyMarketRoleV1, key.Public().(ed25519.PublicKey))
	m.m.Version = 1
	m.m.SignerRef = v.ref
	m.m.IssuerRole = StrategyMarketRoleV1
	m.m.BotID = j.BotID
	m.m.OwnerID = j.Owner
	m.m.SpecSHA256 = j.SpecSHA
	m.m.DynamicID = j.ID
	m.m.Symbol = j.Symbol
	m.m.ReleaseRef = j.ReleaseRef
	m.m.ReleaseEpoch = j.ReleaseEpoch
	m.m.WorkerID = r.WorkerID
	m.m.WorkerGeneration = r.Generation
	m.m.WorkerLeaseSHA256 = r.WorkerLeaseSHA256
	m.m.WriterID = r.WriterID
	m.m.WriterGeneration = r.WriterGeneration
	m.m.WriterLeaseSHA256 = r.WriterLeaseSHA256
	m.m.CheckpointRef = "fixture-cp"
	m.m.SourceSequence = 4
	m.m.BookSequence = 5
	m.m.SourceSHA256 = modeHash("e")
	m.m.BookSHA256 = modeHash("f")
	cp := nativeCheckpointV3{Version: 3, CheckpointRef: m.m.CheckpointRef, ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, Symbol: j.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration,
		SourceSequence: m.m.SourceSequence, BookSequence: m.m.BookSequence, SourceSHA256: m.m.SourceSHA256, BookSHA256: m.m.BookSHA256, ObservedUnix: 100, ExpiresUnix: 130}
	cr, _ := json.Marshal(cp)
	raw, _ := json.Marshal(m.m)
	in := StrategyMarketInputV1{raw, ed25519.Sign(key, append([]byte(StrategyMarketDomainV1), raw...)), cr, ed25519.Sign(cpKey, append([]byte("BITDX_FUTURES_V3_CHECKPOINT_V1\n"), cr...))}
	vm, e := verifyStrategyMarketV1(j, r, v, cpKey.Public().(ed25519.PublicKey), in, time.UnixMilli(106000))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = verifyStrategyMarketV1(j, r, v, cpKey.Public().(ed25519.PublicKey), in, time.UnixMilli(120000)); e == nil {
		t.Fatal("expired price accepted")
	}
	wrong := in
	wrong.Signature = bytes.Clone(wrong.Signature)
	wrong.Signature[0] ^= 1
	if _, e = verifyStrategyMarketV1(j, r, v, cpKey.Public().(ed25519.PublicKey), wrong, time.UnixMilli(106000)); e == nil {
		t.Fatal("forged price accepted")
	}
	j.WorkerRuns[0].ClaimDrain = true
	if _, e = planDynamicCandidateV1(j, j.WorkerRuns[0], vm, VerifiedGridTerminalV1{}); e == nil {
		t.Fatal("stop intent dispatch allowed")
	}
}

func TestDynamicExpiredMarketCannotFirstClaimV1(t *testing.T) {
	b, j, r, m := dynamicFixtureV1(t, "futures_grid", map[string]string{"marginMode": "ISOLATED", "lowerPrice": "90", "upperPrice": "110", "grids": "2"})
	m.m.ExpiresMillis = 106000
	candidate, e := planDynamicCandidateV1(j, r, m, VerifiedGridTerminalV1{})
	if e != nil {
		t.Fatal(e)
	}
	j, e = ApplyDynamicCandidateV1(b, j, candidate, time.UnixMilli(105100))
	if e != nil {
		t.Fatal(e)
	}
	cy := j.Cycles[0]
	if cy.ExpiresMillis != 106000 {
		t.Fatal("market expiry not durable")
	}
	// Construct exact otherwise valid synthetic opening for this dynamic
	// child and current worker; grant expiry is deliberately later than
	// independent persisted market expiry.
	g, raw, f := openingGrantFixture(t, b, cy.Child, 0)
	p, e := w.DecodeOwnerModePlanV3(raw)
	if e != nil {
		t.Fatal(e)
	}
	s := cy.Specs[0]
	p.Intent.Side = s.Side
	p.Intent.QtyRaw = s.QtyRaw
	p.Intent.Leverage = s.Leverage
	p.Intent.LimitPriceRaw = s.LimitPriceRaw
	p.Intent.MaxPriceRaw = s.MaxPriceRaw
	p.BestOpposingPriceRaw = s.LimitPriceRaw + strategyScaleV1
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
	v, e := NewOpeningGrantVerifierV1(g.IssuerRef, g.IssuerKeyRef, g.IssuerRole, key.Public().(ed25519.PublicKey))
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
	scope := DynamicStoreScopeV1{BotID: j.BotID, Owner: j.Owner, RootID: j.ID, WorkerID: r.WorkerID, WorkerGeneration: r.Generation, WorkerLeaseSHA256: r.WorkerLeaseSHA256}
	if _, _, e = ApplyDynamicNativeClaimV1(b, j, scope, cy.Child.PlanID, cy.Child.Revision, 0, d, v, CancelGrantVerifierV1{}, time.UnixMilli(105500)); e != nil {
		t.Fatal("otherwise valid fresh child claim", e)
	}
	if _, _, e = ApplyDynamicNativeClaimV1(b, j, scope, cy.Child.PlanID, cy.Child.Revision, 0, d, v, CancelGrantVerifierV1{}, time.UnixMilli(106000)); e == nil {
		t.Fatal("expired market cycle first send accepted")
	}
	changed := j
	changed.Cycles = append([]DynamicCycleV1(nil), j.Cycles...)
	changed.Cycles[0].ExpiresMillis++
	if changed.Validate(b) == nil {
		t.Fatal("immutable cycle expiry could change without native identity")
	}
}
func TestDynamicGridCurrentRestingExactShapeV1(t *testing.T) {
	s := ModeSpecV3{Side: "LONG", QtyRaw: 25, LimitPriceRaw: 100, MaxPriceRaw: 100, Leverage: 3, PostOnly: true}
	row := w.OwnerModeRecoveryBookRowV3{Account: "fixture-owner", ClientID: "fixture-client", Side: s.Side, QtyRaw: s.QtyRaw, PriceRaw: s.LimitPriceRaw, MaxPriceRaw: s.MaxPriceRaw, Leverage: s.Leverage, RemainingRaw: s.QtyRaw}
	if !dynamicRestingMatchesV1(s, row.Account, row.ClientID, row) {
		t.Fatal("exact resting shape rejected")
	}
	for _, change := range []func(*w.OwnerModeRecoveryBookRowV3){
		func(r *w.OwnerModeRecoveryBookRowV3) { r.Side = "SHORT" }, func(r *w.OwnerModeRecoveryBookRowV3) { r.PriceRaw++ },
		func(r *w.OwnerModeRecoveryBookRowV3) { r.MaxPriceRaw++ }, func(r *w.OwnerModeRecoveryBookRowV3) { r.QtyRaw++ },
		func(r *w.OwnerModeRecoveryBookRowV3) { r.Leverage++ }, func(r *w.OwnerModeRecoveryBookRowV3) { r.FilledRaw++ },
		func(r *w.OwnerModeRecoveryBookRowV3) { r.RemainingRaw-- },
	} {
		bad := row
		change(&bad)
		if dynamicRestingMatchesV1(s, row.Account, row.ClientID, bad) {
			t.Fatal("changed current resting order accepted")
		}
	}
}

package futureslifecycle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
)

// Local synthetic verification only. No provider, live signer, DB, native
// order, or HTTP execution. Keys exist solely in these test fixtures.
func TestDynamicStockPreparationBoundProofsV1(t *testing.T) {
	b, j, r, m := dynamicFixtureV1(t, "futures_grid", map[string]string{"marginMode": "ISOLATED", "lowerPrice": "90", "upperPrice": "110", "grids": "2", "leverage": "5"})
	candidate, e := planDynamicCandidateV1(j, r, m, VerifiedGridTerminalV1{})
	if e != nil {
		t.Fatal(e)
	}
	j, e = ApplyDynamicCandidateV1(b, j, candidate, time.UnixMilli(105100))
	if e != nil {
		t.Fatal(e)
	}
	cy := j.Cycles[0]
	en := cy.Child.Entries[0]
	scope := DynamicStoreScopeV1{BotID: j.BotID, Owner: j.Owner, RootID: j.ID, WorkerID: r.WorkerID, WorkerLeaseSHA256: r.WorkerLeaseSHA256, WorkerGeneration: r.Generation}
	slot := DynamicProtectedSlotV1{Scope: scope, SpecSHA: j.SpecSHA, ReleaseRef: j.ReleaseRef, Symbol: j.Symbol, ReleaseEpoch: j.ReleaseEpoch, Cycle: cy.Sequence,
		CycleBindingSHA: cy.Child.Plan.DynamicCycleSHA, TriggerSHA: cy.TriggerSHA, MarketSHA: cy.MarketSHA, ChildPlanID: cy.Child.PlanID, ClientID: en.ClientID, OrderID: en.OrderID,
		RequestSHA: cy.Child.Plan.RequestSHA[0], Index: 0, Level: cy.Levels[0], Spec: cy.Specs[0]}
	req, e := stockPreparationSlotV1(j, scope, slot, time.Unix(106, 0))
	if e != nil {
		t.Fatal(e)
	}
	wrong := slot
	wrong.RequestSHA = modeHash("e")
	if _, e = stockPreparationSlotV1(j, scope, wrong, time.Unix(106, 0)); e == nil {
		t.Fatal("wrong immutable slot")
	}
	if _, e = stockPreparationSlotV1(j, scope, slot, time.Unix(120, 0)); e == nil {
		t.Fatal("expired child")
	}
	claimed := j
	claimed.Cycles = append([]DynamicCycleV1(nil), j.Cycles...)
	claimed.Cycles[0].Child.Entries = append([]ModeEntryV3(nil), cy.Child.Entries...)
	claimed.Cycles[0].Child.Entries[0].OpeningDispatchSHA = modeHash("f")
	if _, e = stockPreparationSlotV1(claimed, scope, slot, time.Unix(106, 0)); e == nil {
		t.Fatal("claimed order prepared again")
	}
	next := slot
	next.Index, next.Level, next.Spec = 1, cy.Levels[1], cy.Specs[1]
	next.ClientID, next.OrderID, next.RequestSHA = cy.Child.Entries[1].ClientID, cy.Child.Entries[1].OrderID, cy.Child.Plan.RequestSHA[1]
	if _, e = stockPreparationSlotV1(claimed, scope, next, time.Unix(106, 0)); e == nil {
		t.Fatal("later approval requested while predecessor unknown")
	}
	prev := &claimed.Cycles[0].Child.Entries[0]
	prev.NativeOutcomeSHA, prev.OpeningDirectSHA = modeHash("a"), modeHash("a")
	if _, e = stockPreparationSlotV1(claimed, scope, next, time.Unix(106, 0)); e == nil {
		t.Fatal("original result without independent recovery allowed later approval")
	}
	prev.OpeningRecoverySHA = modeHash("b")
	if _, e = stockPreparationSlotV1(claimed, scope, next, time.Unix(106, 0)); e != nil {
		t.Fatal("reconciled predecessor blocked next proposal", e)
	}
	prev.OpeningDirectSHA, prev.OpeningConsumptionSHA = "", modeHash("c")
	if _, e = stockPreparationSlotV1(claimed, scope, next, time.Unix(106, 0)); e != nil {
		t.Fatal("separately proved consumption and recovery blocked next proposal", e)
	}
	key := func(n byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)) }
	cpKey, prepKey, ownerKey, policyKey, botKey := key(31), key(32), key(33), key(34), key(35)
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	raw := func(x any) []byte {
		z, e := json.Marshal(x)
		if e != nil {
			t.Fatal(e)
		}
		return z
	}
	sign := func(k ed25519.PrivateKey, domain string, z []byte) []byte {
		return ed25519.Sign(k, append([]byte(domain), z...))
	}
	verifier, e := NewOpeningGrantVerifierV1("bot-issuer", "bot-key", OpeningGrantIssuerRoleV1, pub(botKey))
	if e != nil {
		t.Fatal(e)
	}
	cfg := NativeBotV3Config{OpeningVerifier: verifier, CheckpointSignerRef: "checkpoint", CheckpointSigner: pub(cpKey)}
	pins := DynamicStockPreparationPinsV1{Preparation: DynamicStockSignerPinV1{"prep", pub(prepKey)}, Policy: DynamicStockSignerPinV1{"policy", pub(policyKey)}, Owners: map[string]DynamicStockSignerPinV1{j.Owner: {"owner-authority", pub(ownerKey)}}}
	i := w.OwnerModeIntentV3{Version: 3, Symbol: j.Symbol, ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, OwnerID: j.Owner, ClientID: slot.ClientID, OrderID: slot.OrderID, IntentRef: "intent", PolicyRef: "policy", PolicySHA256: modeHash("a"), CustodyRef: "custody", CustodyVersion: 1, CustodySHA256: modeHash("b"),
		Side: slot.Spec.Side, OrderType: slot.Spec.OrderType, TimeInForce: slot.Spec.TimeInForce, MarginMode: slot.Spec.MarginMode, QtyRaw: slot.Spec.QtyRaw, Leverage: slot.Spec.Leverage, LimitPriceRaw: slot.Spec.LimitPriceRaw, MaxPriceRaw: slot.Spec.MaxPriceRaw, PostOnly: slot.Spec.PostOnly, NotBeforeUnix: 100, ExpiresUnix: 119}
	book := raw(map[string]any{"version": 3, "releaseRef": j.ReleaseRef, "releaseEpoch": j.ReleaseEpoch, "symbol": j.Symbol, "bookSequence": 1, "orders": []any{}})
	bh := shaBytes(book)
	src := raw(map[string]any{"version": 3, "releaseRef": j.ReleaseRef, "releaseEpoch": j.ReleaseEpoch, "symbol": j.Symbol, "writerId": r.WriterID, "writerGeneration": r.WriterGeneration, "sourceSequence": 1, "bookSequence": 1, "bookSha256": bh, "custody": []any{map[string]any{"ownerId": j.Owner, "custodyRef": i.CustodyRef, "version": 1, "custodySha256": i.CustodySHA256}}, "positions": []any{}, "effects": []any{}, "outcomes": []any{}, "outbox": []any{}})
	sh := shaBytes(src)
	cp := raw(w.NativePlanCheckpointV1{Version: 3, CheckpointRef: "current", ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, Symbol: j.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, SourceSequence: 1, BookSequence: 1, SourceSHA256: sh, BookSHA256: bh, ObservedUnix: 105, ExpiresUnix: 125})
	cs := sign(cpKey, "BITDX_FUTURES_V3_CHECKPOINT_V1\n", cp)
	reader := raw(map[string]any{"version": 3, "releaseRef": j.ReleaseRef, "releaseEpoch": j.ReleaseEpoch, "symbol": j.Symbol, "writerId": r.WriterID, "writerGeneration": r.WriterGeneration, "sourceSequence": 1, "bookSequence": 1, "sourceSha256": sh, "bookSha256": bh, "sourceBytes": base64.StdEncoding.EncodeToString(src), "bookBytes": base64.StdEncoding.EncodeToString(book)})
	h := w.NativePlanPrestatePinV1{Version: 3, Lane: w.NativeStockPlanLaneV1, ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, Symbol: j.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, CheckpointRef: "current", SourceSequence: 1, BookSequence: 1, SourceSHA256: sh, BookSHA256: bh, LeaseSHA256: r.WriterLeaseSHA256, CheckpointSignerRef: cfg.CheckpointSignerRef, CheckpointSigner: pub(cpKey), ExpiresUnix: 125}
	v, e := w.VerifyNativePlanPrestateV1(h, reader, cp, cs, 106)
	if e != nil {
		t.Fatal(e)
	}
	id, e := w.OwnerModeIntentDigestV3(i)
	if e != nil {
		t.Fatal(e)
	}
	grant := w.NativePlanPreparationV1{Version: 1, Lane: w.NativeStockPlanLaneV1, GrantRef: "prep-grant", SignerRef: "prep", Intent: i, IntentSHA256: id, PlanRef: "native-plan", ApprovalRef: "owner-approval", ApprovalSHA256: modeHash("c"), WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, CheckpointRef: "current", SourceSequence: 1, BookSequence: 1, SourceSHA256: sh, BookSHA256: bh, LeaseSHA256: r.WriterLeaseSHA256, ReserveEffectID: "reserve", Fills: []w.NativePlanFillAllocationV1{}, ObservedUnix: 105, ExpiresUnix: 119}
	gr := raw(grant)
	gs := sign(prepKey, w.NativePlanPreparationDomainV1, gr)
	proposal, e := w.PrepareNativeStockOwnerModeV1(v, w.NativePlanPreparationPinV1{SignerRef: "prep", GrantRef: "prep-grant", IntentSHA256: id, Signer: pub(prepKey)}, gr, gs, 106)
	if e != nil {
		t.Fatal(e)
	}
	prep := DynamicStockPreparationReplyV1{PrestatePin: h, Reader: reader, Checkpoint: cp, CheckpointSignature: cs, ExpectedGrantRef: "prep-grant", ExpectedIntentSHA256: id, Grant: gr, GrantSignature: gs, Proposal: proposal.Raw}
	snap, e := verifyStockPreparedSlotV1(cfg, pins.Preparation, req, prep, 106)
	if e != nil {
		t.Fatal(e)
	}
	if !verifyFreshStockPreparedV1(cfg, pins.Preparation, req, snap, reader, 106) {
		t.Fatal("same actual-style current snapshot does not rederive plan")
	}
	if verifyFreshStockPreparedV1(cfg, pins.Preparation, req, snap, append(bytes.Clone(reader), 'x'), 106) ||
		verifyFreshStockPreparedV1(cfg, pins.Preparation, req, snap, reader, 120) {
		t.Fatal("changed or expired fresh native prestate")
	}
	badPrep := prep
	badPrep.Proposal = append(bytes.Clone(prep.Proposal), ' ')
	if _, e = verifyStockPreparedSlotV1(cfg, pins.Preparation, req, badPrep, 106); e == nil {
		t.Fatal("different unsigned output")
	}
	badPrep = prep
	badPrep.PrestatePin.LeaseSHA256 = modeHash("f")
	if _, e = verifyStockPreparedSlotV1(cfg, pins.Preparation, req, badPrep, 106); e == nil {
		t.Fatal("wrong current lease")
	}
	badReq := req
	badReq.Slot.Spec.QtyRaw++
	if _, e = verifyStockPreparedSlotV1(cfg, pins.Preparation, badReq, prep, 106); e == nil {
		t.Fatal("different child economic spec")
	}
	g := OpeningGrantV1{Version: 1, Purpose: OpeningGrantPurposeV1, GrantRef: "bot-grant", Nonce: "bot-nonce", IssuerRef: "bot-issuer", IssuerKeyRef: "bot-key", IssuerRole: OpeningGrantIssuerRoleV1,
		BotID: j.BotID, OwnerID: j.Owner, BotSpecSHA256: j.SpecSHA, BotPlanID: slot.ChildPlanID, ClientID: slot.ClientID, OrderID: slot.OrderID, Symbol: j.Symbol, ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch,
		WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, WriterLeaseSHA256: r.WriterLeaseSHA256, SourceHeadSHA256: sh, BookHeadSHA256: bh, BookSequence: 1, CheckpointRef: "current", CheckpointSequence: 1, IntentSHA256: id, PlanSHA256: shaBytes(snap.plan), IssuedUnix: 106, ExpiresUnix: 118}
	ogr, e := EncodeOpeningGrantV1(g)
	if e != nil {
		t.Fatal(e)
	}
	f := OpeningCurrentFenceV1{Symbol: j.Symbol, ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, WriterLeaseSHA256: r.WriterLeaseSHA256, SourceHeadSHA256: sh, BookHeadSHA256: bh, BookSequence: 1, CheckpointRef: "current", CheckpointSequence: 1, ObservedUnix: 106, ExpiresUnix: 124}
	open := w.AtomicV3BotOpenRequest{AtomicV3OpenRequest: w.AtomicV3OpenRequest{Symbol: j.Symbol, Plan: snap.plan, OwnerSignature: sign(ownerKey, "BITDX_FUTURES_V3_OWNER_PLAN_V1\n", snap.plan), PolicySignature: sign(policyKey, "BITDX_FUTURES_V3_POLICY_PLAN_V1\n", snap.plan), CheckpointManifest: cp, CheckpointSignature: cs, Makers: []w.AtomicV3MakerSignature{}}, Grant: ogr, GrantSignature: sign(botKey, OpeningGrantDomainV1, ogr)}
	d, e := verifyStockFinalProofV1(cfg, pins, req, snap, DynamicStockFinalReplyV1{raw(open), f}, 107)
	if e != nil || d.path != w.AtomicV3BotOpenPath || !(&NativeBotCoordinatorV3{cfg: cfg}).checkPre(d, 107) {
		t.Fatal("valid synthetic proof", e)
	}
	for name, mut := range map[string]func(*w.AtomicV3BotOpenRequest){
		"owner":      func(q *w.AtomicV3BotOpenRequest) { q.OwnerSignature = make([]byte, 64) },
		"policy":     func(q *w.AtomicV3BotOpenRequest) { q.PolicySignature = make([]byte, 64) },
		"bot-grant":  func(q *w.AtomicV3BotOpenRequest) { q.GrantSignature = make([]byte, 64) },
		"proposal":   func(q *w.AtomicV3BotOpenRequest) { q.Plan = append(bytes.Clone(q.Plan), ' ') },
		"checkpoint": func(q *w.AtomicV3BotOpenRequest) { q.CheckpointSignature = make([]byte, 64) },
	} {
		t.Run(name, func(t *testing.T) {
			q := open
			mut(&q)
			if _, e := verifyStockFinalProofV1(cfg, pins, req, snap, DynamicStockFinalReplyV1{raw(q), f}, 107); e == nil {
				t.Fatal("unverified final proof")
			}
		})
	}
	if _, e := verifyStockFinalProofV1(cfg, pins, req, snap, DynamicStockFinalReplyV1{raw(open), f}, 120); e == nil {
		t.Fatal("expired grant")
	}
}

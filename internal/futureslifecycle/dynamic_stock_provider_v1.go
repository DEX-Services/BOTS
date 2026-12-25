package futureslifecycle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"strings"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
)

// Fixed V2-only typed provider boundaries, agreed with the stock native
// planner. These are not an HTTP endpoint, generic signer, user token,
// authority issuer, or a claim that external roles are already mounted.
type DynamicStockPreparationRequestV1 struct {
	Slot                           DynamicProtectedSlotV1
	Revision                       int64
	WriterID, WriterLeaseSHA256    string
	WriterGeneration, NotAfterUnix int64
}
type DynamicStockPreparationReplyV1 struct {
	PrestatePin                             w.NativePlanPrestatePinV1
	Reader, Checkpoint, CheckpointSignature []byte
	ExpectedGrantRef, ExpectedIntentSHA256  string
	Grant, GrantSignature, Proposal         []byte
}
type DynamicStockFinalRequestV1 struct {
	Preparation                                        DynamicStockPreparationRequestV1
	Plan, Checkpoint, CheckpointSignature              []byte
	PreparationGrant, PreparationSignature             []byte
	PreparationGrantSHA256, PreparationSignatureSHA256 string
}
type DynamicStockFinalReplyV1 struct {
	Raw   []byte // exact canonical AtomicV3BotOpenRequest, not a generic request
	Fence OpeningCurrentFenceV1
}
type DynamicStockPlanApprovalSourceV1 interface {
	PrepareStockOpening(context.Context, DynamicStockPreparationRequestV1) (DynamicStockPreparationReplyV1, error)
	ApproveStockOpening(context.Context, DynamicStockFinalRequestV1) (DynamicStockFinalReplyV1, error)
}

// Only the exact dedicated native prestate reader and direct writer
// receive the raw lease. Neither approval source receives the token.
type DynamicStockWriterLeaseSourceV1 interface {
	StockWriterLease(context.Context, DynamicStockPreparationRequestV1) (string, error)
}

// Composition does not delegate Opening to an unverified generic callback.
type DynamicProtectedReadCancelSourceV1 interface {
	Market(context.Context, DynamicStoreScopeV1) (StrategyMarketInputV1, error)
	Cancel(context.Context, DynamicProtectedSlotV1) (ProtectedNativeTaskV1, error)
	ObserveOpening(context.Context, DynamicProtectedSlotV1) (ProtectedNativeObservationV1, error)
	ObserveCancel(context.Context, DynamicProtectedSlotV1) (ProtectedNativeObservationV1, error)
	Consumed(context.Context, DynamicProtectedSlotV1, string) (ProtectedBotConsumptionObservationV1, error)
	CycleCurrentRoster(context.Context, DynamicStoreScopeV1, string) ([]ProtectedNativeObservationV1, error)
	WorkerPhase(context.Context, DynamicStoreScopeV1, string, string) (WorkerPermitInputV1, error)
}
type DynamicStockSignerPinV1 struct {
	Ref string
	Key ed25519.PublicKey
}
type DynamicStockPreparationPinsV1 struct {
	Preparation, Policy DynamicStockSignerPinV1
	// Actual protected owner/maker authority roster; same exact domains
	// and owner-key separation as existing native backend stock V3 verifier.
	Owners map[string]DynamicStockSignerPinV1
}
type ProtectedDynamicStockProviderV1 struct {
	DynamicProtectedReadCancelSourceV1
	native                     *NativeBotCoordinatorV3
	store                      DynamicStrategyStoreV1
	approvals                  DynamicStockPlanApprovalSourceV1
	leases                     DynamicStockWriterLeaseSourceV1
	prestate                   *NativeStockDynamicPrestateClientV1
	makerRoster                DynamicStockMakerRosterSourceV1
	rosterPin, rosterMarket    DynamicStockSignerPinV1
	rosterWorker               WorkerPermitVerifierV1
	pins                       DynamicStockPreparationPinsV1
	workerRef, marketRef       string
	workerKeySHA, marketKeySHA string
}

var _ DynamicProtectedProviderV1 = (*ProtectedDynamicStockProviderV1)(nil)

func stockPreparationPinsV1(c NativeBotV3Config, p DynamicStockPreparationPinsV1, v WorkerPermitVerifierV1, m StrategyMarketVerifierV1) (DynamicStockPreparationPinsV1, bool) {
	if len(p.Owners) == 0 || len(p.Owners) > 4096 || !workerSignerIndependentV1(c, v) ||
		!workerSignerIndependentV1(c, WorkerPermitVerifierV1{m.ref, m.key}) || v.signerRef == m.ref || bytes.Equal(v.key, m.key) {
		return DynamicStockPreparationPinsV1{}, false
	}
	keys := map[string]bool{shaBytes(v.key): true, shaBytes(m.key): true}
	refs := map[string]bool{v.signerRef: true, m.ref: true}
	take := func(x DynamicStockSignerPinV1) (DynamicStockSignerPinV1, bool) {
		if len(x.Key) != 32 {
			return DynamicStockSignerPinV1{}, false
		}
		x.Key = bytes.Clone(x.Key)
		kh := shaBytes(x.Key)
		if !workerSignerIndependentV1(c, WorkerPermitVerifierV1{x.Ref, x.Key}) || keys[kh] || refs[x.Ref] {
			return DynamicStockSignerPinV1{}, false
		}
		keys[kh] = true
		refs[x.Ref] = true
		return x, true
	}
	out := DynamicStockPreparationPinsV1{Owners: make(map[string]DynamicStockSignerPinV1, len(p.Owners))}
	var ok bool
	if out.Preparation, ok = take(p.Preparation); !ok {
		return DynamicStockPreparationPinsV1{}, false
	}
	if out.Policy, ok = take(p.Policy); !ok {
		return DynamicStockPreparationPinsV1{}, false
	}
	for owner, x := range p.Owners {
		if !identifier(owner) {
			return DynamicStockPreparationPinsV1{}, false
		}
		if out.Owners[owner], ok = take(x); !ok {
			return DynamicStockPreparationPinsV1{}, false
		}
	}
	if _, ok = out.Owners[c.OwnerID]; !ok {
		return DynamicStockPreparationPinsV1{}, false
	}
	return out, true
}
func NewProtectedDynamicStockProviderV1(native *NativeBotCoordinatorV3, readCancel DynamicProtectedReadCancelSourceV1, approvals DynamicStockPlanApprovalSourceV1, leases DynamicStockWriterLeaseSourceV1, prestate *NativeStockDynamicPrestateClientV1, makerRoster DynamicStockMakerRosterSourceV1, rosterPin DynamicStockSignerPinV1, pins DynamicStockPreparationPinsV1, v WorkerPermitVerifierV1, m StrategyMarketVerifierV1) (*ProtectedDynamicStockProviderV1, error) {
	if native == nil || !native.cfg.Enabled || nilWorkerDependency(readCancel) || nilWorkerDependency(approvals) || nilWorkerDependency(leases) || nilWorkerDependency(makerRoster) || !prestate.matchesNative(native) {
		return nil, ErrConflict
	}
	store, ok := native.store.(DynamicStrategyStoreV1)
	if !ok || nilWorkerDependency(store) {
		return nil, ErrConflict
	}
	scope := store.DynamicScopeV1()
	if !scope.Valid() || scope.BotID != native.cfg.BotID || scope.Owner != native.cfg.OwnerID {
		return nil, ErrConflict
	}
	p, ok := stockPreparationPinsV1(native.cfg, pins, v, m)
	if !ok {
		return nil, ErrConflict
	}
	rp, ok := dynamicMakerRosterSignerPinV1(native.cfg, p, v, m, rosterPin)
	if !ok {
		return nil, ErrConflict
	}
	return &ProtectedDynamicStockProviderV1{DynamicProtectedReadCancelSourceV1: readCancel, native: native, store: store, approvals: approvals, leases: leases, prestate: prestate,
		makerRoster: makerRoster, rosterPin: rp, rosterMarket: DynamicStockSignerPinV1{m.ref, bytes.Clone(m.key)}, rosterWorker: WorkerPermitVerifierV1{v.signerRef, bytes.Clone(v.key)},
		pins: p, workerRef: v.signerRef, marketRef: m.ref, workerKeySHA: shaBytes(v.key), marketKeySHA: shaBytes(m.key)}, nil
}

// Use the exact currently persisted child and current durable worker
// generation, not an arbitrary caller-proposed owner/order/strategy.
func stockPreparationSlotV1(j DynamicStrategyJournalV1, scope DynamicStoreScopeV1, s DynamicProtectedSlotV1, now time.Time) (DynamicStockPreparationRequestV1, error) {
	var z DynamicStockPreparationRequestV1
	if !scope.Valid() || scope != s.Scope || !scope.MatchesWorker(j) || j.SpecSHA != s.SpecSHA || j.ReleaseRef != s.ReleaseRef || j.ReleaseEpoch != s.ReleaseEpoch || j.Symbol != s.Symbol ||
		!ordinaryStockSymbol(s.Symbol) || len(j.Cycles) == 0 || j.Revision < 1 || dynamicStopIntent(j) {
		return z, ErrConflict
	}
	r, ok := dynamicWorker(j)
	cy := j.Cycles[len(j.Cycles)-1]
	if !ok || r.HeldSHA256 != "" || r.ClaimDrain || r.DrainSHA256 != "" || r.ClaimExpiresUnix <= now.Unix() || cy.FinalSHA != "" || cy.ExpiresMillis <= now.UnixMilli() ||
		cy.Sequence != s.Cycle || cy.Child.PlanID != s.ChildPlanID || modePlanID(cy.Child.Plan) != s.ChildPlanID || cy.Child.Plan.DynamicCycleSHA != s.CycleBindingSHA ||
		cycleBindingV1(j.ID, cy) != s.CycleBindingSHA || cy.TriggerSHA != s.TriggerSHA || cy.MarketSHA != s.MarketSHA ||
		s.Index < 0 || s.Index >= len(cy.Child.Entries) || s.Index >= len(cy.Specs) || s.Index >= len(cy.Levels) || s.Index >= len(cy.Child.Plan.RequestSHA) {
		return z, ErrConflict
	}
	en := cy.Child.Entries[s.Index]
	// Even obtaining a fresh protected preparation/approval must not
	// advance past an earlier unobserved dispatch or unresolved effect.
	// The journal/CAS independently rechecks the actual one-use send.
	for _, previous := range cy.Child.Entries[:s.Index] {
		if !validDigest(previous.OpeningDispatchSHA) || !validDigest(previous.NativeOutcomeSHA) ||
			!validDigest(observedNativeOriginal(previous.OpeningDirectSHA, previous.OpeningConsumptionSHA)) ||
			!validDigest(previous.OpeningRecoverySHA) {
			return z, ErrUnknown
		}
	}
	if en.OpeningDispatchSHA != "" || en.NativeOutcomeSHA != "" || en.NativePlanSHA != "" || en.OpeningGrantSHA != "" || en.CancelDispatchSHA != "" ||
		cy.Child.Plan.BotID != j.BotID || cy.Child.Plan.Owner != j.Owner || cy.Child.Plan.SpecSHA != j.SpecSHA || cy.Child.Plan.Symbol != j.Symbol ||
		cy.Child.Plan.ReleaseRef != j.ReleaseRef || cy.Child.Plan.ReleaseEpoch != j.ReleaseEpoch || s.ClientID != en.ClientID || s.OrderID != en.OrderID ||
		modeClientID(s.ChildPlanID, s.Index) != s.ClientID || w.OwnerModeOrderIDV3(j.Symbol, j.ReleaseRef, j.Owner, s.ClientID) != s.OrderID ||
		cy.Specs[s.Index] != s.Spec || cy.Levels[s.Index] != s.Level || cy.Child.Plan.RequestSHA[s.Index] != s.RequestSHA || modeSpecDigest(s.Spec) != s.RequestSHA ||
		!s.Spec.valid() || s.Spec.ReduceOnly ||
		!((j.Config.Strategy == "futures_grid" && s.Spec.OrderType == "LIMIT" && s.Spec.TimeInForce == "GTC" && s.Spec.PostOnly) ||
			((j.Config.Strategy == "futures_dca" || j.Config.Strategy == "futures_twap") && s.Spec.OrderType == "MARKET" && s.Spec.TimeInForce == "IOC" && !s.Spec.PostOnly)) {
		return z, ErrConflict
	}
	end := min(cy.ExpiresMillis/1000, r.ClaimExpiresUnix)
	if end <= now.Unix() || !identifier(r.WriterID) || r.WriterGeneration < 1 || !validDigest(r.WriterLeaseSHA256) {
		return z, ErrConflict
	}
	return DynamicStockPreparationRequestV1{s, j.Revision, r.WriterID, r.WriterLeaseSHA256, r.WriterGeneration, end}, nil
}
func (a *ProtectedDynamicStockProviderV1) readSlot(ctx context.Context, s DynamicProtectedSlotV1) (DynamicStockPreparationRequestV1, error) {
	if ctx == nil || ctx.Err() != nil || a == nil || a.native == nil || !a.native.cfg.Enabled || a.store == nil {
		return DynamicStockPreparationRequestV1{}, ErrConflict
	}
	j, e := a.store.ReadDynamicV1(ctx)
	if e != nil {
		return DynamicStockPreparationRequestV1{}, ErrUnknown
	}
	if s.Scope.BotID != a.native.cfg.BotID || s.Scope.Owner != a.native.cfg.OwnerID || s.SpecSHA != a.native.cfg.SpecSHA256 ||
		s.Symbol != a.native.cfg.Symbol || s.ReleaseRef != a.native.cfg.ReleaseRef || s.ReleaseEpoch != a.native.cfg.ReleaseEpoch {
		return DynamicStockPreparationRequestV1{}, ErrConflict
	}
	return stockPreparationSlotV1(j, a.store.DynamicScopeV1(), s, time.Now().UTC())
}

type stockPreparedSnapshotV1 struct {
	plan, checkpoint, checkpointSignature []byte
	grant, grantSignature                 []byte
	grantSHA, signatureSHA                string
	expiry                                int64
	prestatePin                           w.NativePlanPrestatePinV1
	expectedGrantRef, expectedIntentSHA   string
}

func verifyStockPreparedSlotV1(c NativeBotV3Config, p DynamicStockSignerPinV1, req DynamicStockPreparationRequestV1, in DynamicStockPreparationReplyV1, now int64) (stockPreparedSnapshotV1, error) {
	var z stockPreparedSnapshotV1
	if now < 1 || now >= req.NotAfterUnix || len(in.Reader) == 0 || len(in.Reader) > 4<<20 || len(in.Checkpoint) == 0 || len(in.Checkpoint) > 8192 ||
		len(in.CheckpointSignature) != 64 || len(in.Grant) == 0 || len(in.Grant) > 128<<10 || len(in.GrantSignature) != 64 || len(in.Proposal) == 0 || len(in.Proposal) > 128<<10 ||
		!identifier(in.ExpectedGrantRef) || !validDigest(in.ExpectedIntentSHA256) {
		return z, ErrConflict
	}
	in.Reader = bytes.Clone(in.Reader)
	in.Checkpoint = bytes.Clone(in.Checkpoint)
	in.CheckpointSignature = bytes.Clone(in.CheckpointSignature)
	in.Grant = bytes.Clone(in.Grant)
	in.GrantSignature = bytes.Clone(in.GrantSignature)
	in.Proposal = bytes.Clone(in.Proposal)
	h := in.PrestatePin
	if len(h.CheckpointSigner) != 0 {
		if len(h.CheckpointSigner) != 32 || !bytes.Equal(bytes.Clone(h.CheckpointSigner), c.CheckpointSigner) {
			return z, ErrConflict
		}
	}
	// Peer data cannot select trusted keys. Independently configured pins
	// are the only authorization for checkpoint and preparation signatures.
	h.CheckpointSigner = bytes.Clone(c.CheckpointSigner)
	s := req.Slot
	if h.Version != 3 || h.Lane != w.NativeStockPlanLaneV1 || h.CheckpointSignerRef != c.CheckpointSignerRef || h.ReleaseRef != s.ReleaseRef || h.ReleaseEpoch != s.ReleaseEpoch ||
		h.Symbol != s.Symbol || h.WriterID != req.WriterID || h.WriterGeneration != req.WriterGeneration || h.LeaseSHA256 != req.WriterLeaseSHA256 {
		return z, ErrConflict
	}
	v, e := w.VerifyNativePlanPrestateV1(h, in.Reader, in.Checkpoint, in.CheckpointSignature, now)
	if e != nil {
		return z, ErrConflict
	}
	prepared, e := w.PrepareNativeStockOwnerModeV1(v, w.NativePlanPreparationPinV1{SignerRef: p.Ref, GrantRef: in.ExpectedGrantRef, IntentSHA256: in.ExpectedIntentSHA256, Signer: p.Key}, in.Grant, in.GrantSignature, now)
	if e != nil || !bytes.Equal(prepared.Raw, in.Proposal) {
		return z, ErrConflict
	}
	i := prepared.Core.Intent
	if prepared.Core.RefusalReason != "" || i.OwnerID != s.Scope.Owner || i.ClientID != s.ClientID || i.OrderID != s.OrderID || i.ReleaseRef != s.ReleaseRef ||
		i.ReleaseEpoch != s.ReleaseEpoch || i.Symbol != s.Symbol || modeIntentSpec(i) != s.Spec || modeSpecDigest(s.Spec) != s.RequestSHA ||
		prepared.Core.ExpiresUnix > req.NotAfterUnix || prepared.Core.ExpiresUnix <= now {
		return z, ErrConflict
	}
	return stockPreparedSnapshotV1{bytes.Clone(prepared.Raw), in.Checkpoint, in.CheckpointSignature, in.Grant, in.GrantSignature, shaBytes(in.Grant), shaBytes(in.GrantSignature), prepared.Core.ExpiresUnix, h, in.ExpectedGrantRef, in.ExpectedIntentSHA256}, nil
}

// Repeat deterministic plan verification against actual fresh native
// current bytes, after all final detached signatures. No new approval,
// no previous outcome, and no stale historical Book can replace them.
func verifyFreshStockPreparedV1(c NativeBotV3Config, pin DynamicStockSignerPinV1, req DynamicStockPreparationRequestV1, prepared stockPreparedSnapshotV1, reader []byte, now int64) bool {
	in := DynamicStockPreparationReplyV1{
		PrestatePin: prepared.prestatePin, Reader: reader, Checkpoint: prepared.checkpoint, CheckpointSignature: prepared.checkpointSignature,
		ExpectedGrantRef: prepared.expectedGrantRef, ExpectedIntentSHA256: prepared.expectedIntentSHA, Grant: prepared.grant, GrantSignature: prepared.grantSignature, Proposal: prepared.plan,
	}
	current, e := verifyStockPreparedSlotV1(c, pin, req, in, now)
	return e == nil && bytes.Equal(current.plan, prepared.plan) && current.grantSHA == prepared.grantSHA && current.signatureSHA == prepared.signatureSHA && current.expiry == prepared.expiry
}
func verifyStockFinalProofV1(c NativeBotV3Config, p DynamicStockPreparationPinsV1, req DynamicStockPreparationRequestV1, prepared stockPreparedSnapshotV1, in DynamicStockFinalReplyV1, now int64) (NativeDispatchV3, error) {
	var z NativeDispatchV3
	if now < 1 || now >= req.NotAfterUnix || now >= prepared.expiry || len(in.Raw) == 0 || len(in.Raw) > 280<<10 {
		return z, ErrConflict
	}
	raw := bytes.Clone(in.Raw)
	var q w.AtomicV3BotOpenRequest
	if !canonicalNativeRequest(raw, 280<<10, &q) || !bytes.Equal(q.Plan, prepared.plan) || !bytes.Equal(q.CheckpointManifest, prepared.checkpoint) ||
		!bytes.Equal(q.CheckpointSignature, prepared.checkpointSignature) || len(q.OwnerSignature) != 64 || len(q.PolicySignature) != 64 || len(q.GrantSignature) != 64 || q.Makers == nil {
		return z, ErrConflict
	}
	plan, e := w.DecodeOwnerModePlanV3(q.Plan)
	s := req.Slot
	if e != nil || q.Symbol != s.Symbol || plan.Intent.OwnerID != s.Scope.Owner || plan.Intent.ClientID != s.ClientID || plan.Intent.OrderID != s.OrderID ||
		modeIntentSpec(plan.Intent) != s.Spec || len(q.Makers) != len(plan.Fills) {
		return z, ErrConflict
	}
	owner, ok := p.Owners[s.Scope.Owner]
	if !ok || len(owner.Key) != ed25519.PublicKeySize || len(p.Policy.Key) != ed25519.PublicKeySize || !ed25519.Verify(owner.Key, append([]byte("BITDX_FUTURES_V3_OWNER_PLAN_V1\n"), q.Plan...), q.OwnerSignature) ||
		!ed25519.Verify(p.Policy.Key, append([]byte("BITDX_FUTURES_V3_POLICY_PLAN_V1\n"), q.Plan...), q.PolicySignature) {
		return z, ErrConflict
	}
	for k, f := range plan.Fills {
		pin, ok := p.Owners[f.MakerOwnerID]
		mk := q.Makers[k]
		if !ok || len(pin.Key) != ed25519.PublicKeySize || mk.EffectID != f.Effect.EffectID || len(mk.Signature) != 64 ||
			!ed25519.Verify(pin.Key, append([]byte("BITDX_FUTURES_V3_MAKER_PLAN_V1\n"+f.Effect.EffectID+"\n"+f.MakerOwnerID+"\n"), q.Plan...), mk.Signature) {
			return z, ErrConflict
		}
	}
	g, e := DecodeOpeningGrantV1(q.Grant)
	f := in.Fence
	if e != nil || len(c.OpeningVerifier.publicKey) != ed25519.PublicKeySize || g.IssuerRef != c.OpeningVerifier.issuerRef || g.IssuerKeyRef != c.OpeningVerifier.keyRef ||
		!ed25519.Verify(c.OpeningVerifier.publicKey, openingGrantMessageV1(q.Grant), q.GrantSignature) ||
		g.BotID != s.Scope.BotID || g.OwnerID != s.Scope.Owner || g.BotSpecSHA256 != s.SpecSHA || g.BotPlanID != s.ChildPlanID || g.ClientID != s.ClientID || g.OrderID != s.OrderID ||
		g.Symbol != s.Symbol || g.ReleaseRef != s.ReleaseRef || g.ReleaseEpoch != s.ReleaseEpoch || g.PlanSHA256 != shaBytes(q.Plan) || g.IntentSHA256 != plan.IntentSHA256 ||
		g.WriterID != req.WriterID || g.WriterGeneration != req.WriterGeneration || g.WriterLeaseSHA256 != req.WriterLeaseSHA256 ||
		g.SourceHeadSHA256 != plan.SourceHeadSHA256 || g.BookHeadSHA256 != plan.BookHeadSHA256 || g.BookSequence != plan.BookSequence ||
		g.CheckpointRef != plan.CheckpointRef || g.CheckpointSequence != plan.CheckpointSequence || g.IssuedUnix < plan.ObservedUnix || g.IssuedUnix > now ||
		g.ExpiresUnix > plan.ExpiresUnix || g.ExpiresUnix > req.NotAfterUnix || g.ExpiresUnix <= now ||
		f.Symbol != g.Symbol || f.ReleaseRef != g.ReleaseRef || f.ReleaseEpoch != g.ReleaseEpoch || f.WriterID != g.WriterID || f.WriterGeneration != g.WriterGeneration ||
		f.WriterLeaseSHA256 != g.WriterLeaseSHA256 || f.SourceHeadSHA256 != g.SourceHeadSHA256 || f.BookHeadSHA256 != g.BookHeadSHA256 ||
		f.BookSequence != g.BookSequence || f.CheckpointRef != g.CheckpointRef || f.CheckpointSequence != g.CheckpointSequence ||
		f.ObservedUnix < g.IssuedUnix || f.ObservedUnix > now || f.ExpiresUnix <= now {
		return z, ErrConflict
	}
	d, e := PrepareNativeOpeningV3(raw, f)
	if e != nil {
		return z, e
	}
	return d, nil
}
func (a *ProtectedDynamicStockProviderV1) Opening(ctx context.Context, s DynamicProtectedSlotV1) (ProtectedNativeTaskV1, error) {
	var z ProtectedNativeTaskV1
	req, e := a.readSlot(ctx, s)
	if e != nil {
		return z, e
	}
	if !a.prestate.matchesNative(a.native) || a.prestate.writer != req.WriterID {
		return z, ErrConflict
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(req.NotAfterUnix, 0))
	defer cancel()
	in, e := a.approvals.PrepareStockOpening(ctx, req)
	if e != nil || ctx.Err() != nil {
		return z, ErrUnknown
	}
	prepared, e := verifyStockPreparedSlotV1(a.native.cfg, a.pins.Preparation, req, in, time.Now().Unix())
	if e != nil {
		return z, e
	}
	ctx, finalCancel := context.WithDeadline(ctx, time.Unix(prepared.expiry, 0))
	defer finalCancel()
	if latest, e := a.readSlot(ctx, s); e != nil || latest != req {
		return z, ErrUnknown
	}
	// Pass only exact bounded clones and immutable binding, never the
	// native writer token or a request for a generic arbitrary signature.
	final, e := a.approvals.ApproveStockOpening(ctx, DynamicStockFinalRequestV1{req, bytes.Clone(prepared.plan), bytes.Clone(prepared.checkpoint), bytes.Clone(prepared.checkpointSignature), bytes.Clone(prepared.grant), bytes.Clone(prepared.grantSignature), prepared.grantSHA, prepared.signatureSHA})
	if e != nil || ctx.Err() != nil {
		return z, ErrUnknown
	}
	d, e := verifyStockFinalProofV1(a.native.cfg, a.pins, req, prepared, final, time.Now().Unix())
	if e != nil || !a.native.checkPre(d, time.Now().Unix()) {
		return z, ErrConflict
	}
	ctx, leaseCancel := context.WithDeadline(ctx, time.Unix(d.expires, 0))
	defer leaseCancel()
	if latest, e := a.readSlot(ctx, s); e != nil || latest != req {
		return z, ErrUnknown
	}
	lease, e := a.leases.StockWriterLease(ctx, req)
	if e != nil || ctx.Err() != nil || len(lease) < 1 || len(lease) > 4096 || strings.IndexFunc(lease, func(r rune) bool { return r < 33 || r > 126 }) >= 0 ||
		shaBytes([]byte(lease)) != req.WriterLeaseSHA256 {
		return z, ErrUnknown
	}
	// B's approved stock first-dispatch gate performs two fresh exact
	// current reads after final independent signatures. Only the dedicated
	// native reader gets the lease; no approval request is repeated.
	first, e := a.prestate.ReadStockNativePrestate(ctx, req, lease)
	if e != nil || ctx.Err() != nil || !verifyFreshStockPreparedV1(a.native.cfg, a.pins.Preparation, req, prepared, first, time.Now().Unix()) {
		return z, ErrUnknown
	}
	if latest, e := a.readSlot(ctx, s); e != nil || latest != req {
		return z, ErrUnknown
	}
	second, e := a.prestate.ReadStockNativePrestate(ctx, req, lease)
	if e != nil || ctx.Err() != nil || !bytes.Equal(first, second) ||
		!verifyFreshStockPreparedV1(a.native.cfg, a.pins.Preparation, req, prepared, second, time.Now().Unix()) {
		return z, ErrUnknown
	}
	if latest, e := a.readSlot(ctx, s); e != nil || latest != req || ctx.Err() != nil || d.expires <= time.Now().Unix() || !a.native.checkPre(d, time.Now().Unix()) {
		return z, ErrUnknown
	}
	// Return only the one-use native coordinator task. Existing runner
	// checks stop, current owner/revision and durable CAS immediately before
	// the existing exact native send. No effect or status change here.
	return ProtectedNativeTaskV1{Dispatch: d, WriterLease: lease}, nil
}

package futureslifecycle

import (
	"bytes"
	"context"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
)

// A dedicated positive, current-release root inventory source. The actual
// producer must use the separately approved native root and batch readers,
// not a generic order lookup, local projection, or an empty Book. There
// is no inferred route or key provisioning here.
type DynamicStockRootTerminalRequestV1 struct {
	Scope    DynamicStoreScopeV1
	Revision int64
	Expected []w.BotRootTerminalEntryV1
	Batches  []DynamicStockMakerRosterRequestV1
}
type DynamicStockRootTerminalBatchAdmissionV1 struct {
	Scope     w.BotMakerRosterScopeV1
	Admission WorkerPermitInputV1
}
type DynamicStockRootTerminalReplyV1 struct {
	Scope               w.BotRootTerminalScopeV1
	Current             w.OwnerModeRecoveryPinV3
	Inputs              w.BotRootTerminalCoverageInputsV1
	Manifest, Signature []byte
	Admission           WorkerPermitInputV1
	Batches             []DynamicStockRootTerminalBatchAdmissionV1
}
type DynamicStockRootTerminalSourceV1 interface {
	ObserveStockRootTerminal(context.Context, DynamicStockRootTerminalRequestV1) (DynamicStockRootTerminalReplyV1, error)
}

type ProtectedDynamicRootTerminalV1 struct {
	stock  *ProtectedDynamicStockProviderV1
	source DynamicStockRootTerminalSourceV1
	pin    DynamicStockSignerPinV1
	client *NativeStockRootCoverageClientV1
}

func NewProtectedDynamicRootTerminalV1(stock *ProtectedDynamicStockProviderV1, source DynamicStockRootTerminalSourceV1, pin DynamicStockSignerPinV1) (*ProtectedDynamicRootTerminalV1, error) {
	if stock == nil || stock.native == nil || !stock.native.cfg.Enabled || stock.store == nil || nilWorkerDependency(source) {
		return nil, ErrConflict
	}
	m := StrategyMarketVerifierV1{ref: stock.rosterMarket.Ref, key: stock.rosterMarket.Key}
	p, ok := dynamicMakerRosterSignerPinV1(stock.native.cfg, stock.pins, stock.rosterWorker, m, pin)
	if !ok || p.Ref == stock.rosterPin.Ref || bytes.Equal(p.Key, stock.rosterPin.Key) {
		return nil, ErrConflict
	}
	return &ProtectedDynamicRootTerminalV1{stock: stock, source: source, pin: p}, nil
}

// Prefer the fixed concrete transport when separately provisioned. The
// exact existing maker-roster and worker READBACK providers supply only
// the independently verified positive batches and root read admission.
func NewProtectedDynamicRootTerminalTransportV1(stock *ProtectedDynamicStockProviderV1, client *NativeStockRootCoverageClientV1, pin DynamicStockSignerPinV1) (*ProtectedDynamicRootTerminalV1, error) {
	if stock == nil || stock.native == nil || !stock.native.cfg.Enabled || stock.store == nil || nilWorkerDependency(stock.makerRoster) {
		return nil, ErrConflict
	}
	m := StrategyMarketVerifierV1{ref: stock.rosterMarket.Ref, key: stock.rosterMarket.Key}
	p, ok := dynamicMakerRosterSignerPinV1(stock.native.cfg, stock.pins, stock.rosterWorker, m, pin)
	if !ok || p.Ref == stock.rosterPin.Ref || bytes.Equal(p.Key, stock.rosterPin.Key) || !client.matchesStock(stock, p) {
		return nil, ErrConflict
	}
	return &ProtectedDynamicRootTerminalV1{stock: stock, pin: p, client: client}, nil
}

// The complete roster is derived exclusively from the durable root, never
// supplied by the remote reader. Native root proof must additionally show
// that ALL eligible actual grants in this release scope match it.
func dynamicStockRootTerminalRequestV1(j DynamicStrategyJournalV1, scope DynamicStoreScopeV1, r ModeWorkerRunV1, m verifiedStrategyMarketV1, now time.Time) (DynamicStockRootTerminalRequestV1, [][]dynamicMakerLocalEntryV1, error) {
	var z DynamicStockRootTerminalRequestV1
	entries, e := collectKnownDynamicTerminalV1(j, scope, r, now)
	if e != nil {
		return z, nil, e
	}
	q := DynamicStockRootTerminalRequestV1{Scope: scope, Revision: j.Revision, Expected: make([]w.BotRootTerminalEntryV1, 0, len(entries))}
	locals := [][]dynamicMakerLocalEntryV1{}
	for start := 0; start < len(entries); start += 64 {
		stop := min(start+64, len(entries))
		ids := []string{}
		for _, x := range entries[start:stop] {
			q.Expected = append(q.Expected, w.BotRootTerminalEntryV1{BotMakerRosterEntryV1: x.Expected.Entry, OriginalOutcomeSHA256: x.OriginalOutcomeSHA256, CancelPlanSHA256: x.Expected.CancelPlanSHA256, CancelGrantEvidenceSHA256: x.Expected.CancelGrantSHA256, CancelReceiptSHA256: x.CancelReceiptSHA256})
			ids = append(ids, x.Expected.Entry.OrderID)
		}
		b, l, e := dynamicMakerRosterRequestV1(j, scope, r, m, ids, now)
		if e != nil {
			return z, nil, e
		}
		q.Batches = append(q.Batches, b)
		locals = append(locals, l)
	}
	return q, locals, nil
}
func cloneDynamicRootRequestV1(q DynamicStockRootTerminalRequestV1) DynamicStockRootTerminalRequestV1 {
	q.Expected = append([]w.BotRootTerminalEntryV1(nil), q.Expected...)
	q.Batches = append([]DynamicStockMakerRosterRequestV1(nil), q.Batches...)
	for i, b := range q.Batches {
		b.Entries = append([]w.BotMakerRosterExpectedV1(nil), b.Entries...)
		q.Batches[i] = b
	}
	return q
}
func DynamicStockRootTerminalAdmissionDigestV1(q DynamicStockRootTerminalRequestV1, s w.BotRootTerminalScopeV1) string {
	return digest([]any{"bitdx-dynamic-native-root-terminal-readback-v1", q, s})
}

type verifiedCurrentDynamicRootTerminalV1 struct {
	root, proofSHA       string
	revision, expiryUnix int64
	worker               ModeWorkerRunV1
	current              w.OwnerModeRecoveryPinV3
}

func rootTerminalWorkerHeadV1(p WorkerPermitV1, h w.OwnerModeRecoveryPinV3, r ModeWorkerRunV1) bool {
	return workerMatches(p, r) && p.CurrentCheckpointRef == h.CurrentCheckpointRef && p.CurrentSourceSequence == h.CurrentSourceSequence && p.CurrentBookSequence == h.CurrentBookSequence && p.CurrentSourceSHA256 == h.CurrentSourceSHA256 && p.CurrentBookSHA256 == h.CurrentBookSHA256
}

func (a *ProtectedDynamicRootTerminalV1) verify(j DynamicStrategyJournalV1, r ModeWorkerRunV1, m verifiedStrategyMarketV1, q DynamicStockRootTerminalRequestV1, local [][]dynamicMakerLocalEntryV1, b DynamicStockRootTerminalReplyV1, now time.Time) (verifiedCurrentDynamicRootTerminalV1, error) {
	var z verifiedCurrentDynamicRootTerminalV1
	if a == nil || a.stock == nil || len(q.Batches) == 0 || len(q.Batches) > 16 || len(q.Batches) != len(b.Batches) || len(q.Batches) != len(b.Inputs.Batches) || len(q.Batches) != len(local) || len(b.Manifest) == 0 || len(b.Manifest) > 8192 || len(b.Signature) != 64 || len(b.Inputs.Reader) == 0 || len(b.Inputs.Reader) > 2<<20 || len(b.Current.RecoverySigner) != 32 {
		return z, ErrConflict
	}
	stock := a.stock
	c := stock.native.cfg
	p := b.Current
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	s := b.Scope
	if !s.Valid() || s.BotID != q.Scope.BotID || s.OwnerID != q.Scope.Owner || s.RootSHA256 != q.Scope.RootID || s.BotSpecSHA256 != j.SpecSHA ||
		s.ReleaseRef != j.ReleaseRef || s.ReleaseEpoch != j.ReleaseEpoch || s.Symbol != j.Symbol || s.WriterID != r.WriterID || s.WriterGeneration != r.WriterGeneration || s.LeaseSHA256 != r.WriterLeaseSHA256 || !marketRecoveryPinV1(c, m, p) {
		return z, ErrConflict
	}
	helper := ProtectedStrategySupervisorV1{native: stock.native, verifier: stock.rosterWorker}
	rootAdmission, e := helper.verifyPermit(dynamicIdentityView(j), b.Admission, "READBACK", now.Unix())
	if e != nil || !rootTerminalWorkerHeadV1(rootAdmission.p, p, r) || rootAdmission.p.EvidenceSHA256 != DynamicStockRootTerminalAdmissionDigestV1(q, s) {
		return z, ErrConflict
	}
	other := []DynamicStockSignerPinV1{stock.pins.Preparation, stock.pins.Policy, {stock.rosterWorker.signerRef, stock.rosterWorker.key}, stock.rosterMarket, {c.OpeningVerifier.issuerRef, c.OpeningVerifier.publicKey}, {c.CancelVerifier.issuerRef, c.CancelVerifier.publicKey}}
	pin := w.BotRootTerminalCoveragePinV1{Scope: s, Current: p, CoverageSignerRef: a.pin.Ref, CoverageKey: a.pin.Key, Expected: q.Expected}
	for _, x := range other {
		pin.OtherAuthorityRefs = append(pin.OtherAuthorityRefs, x.Ref)
		pin.OtherAuthorityKeys = append(pin.OtherAuthorityKeys, x.Key)
	}
	// Root signer is distinct from the roster signer as well.
	pin.OtherAuthorityRefs = append(pin.OtherAuthorityRefs, stock.rosterPin.Ref)
	pin.OtherAuthorityKeys = append(pin.OtherAuthorityKeys, stock.rosterPin.Key)
	admissions := []WorkerPermitInputV1{}
	for i, br := range b.Batches {
		req := q.Batches[i]
		sp := br.Scope
		if !sp.Valid() || sp.BotID != s.BotID || sp.OwnerID != s.OwnerID || sp.BotSpecSHA256 != s.BotSpecSHA256 || sp.RootSHA256 != s.RootSHA256 || sp.ReleaseRef != s.ReleaseRef || sp.ReleaseEpoch != s.ReleaseEpoch || sp.Symbol != s.Symbol || sp.WriterID != s.WriterID || sp.WriterGeneration != s.WriterGeneration || sp.LeaseSHA256 != s.LeaseSHA256 {
			return z, ErrConflict
		}
		input := br.Admission
		if len(input.Permit) == 0 || len(input.Permit) > 8192 || len(input.Signature) != 64 || len(input.Checkpoint) == 0 || len(input.Checkpoint) > 8192 || len(input.CheckpointSignature) != 64 {
			return z, ErrConflict
		}
		input = WorkerPermitInputV1{bytes.Clone(input.Permit), bytes.Clone(input.Signature), bytes.Clone(input.Checkpoint), bytes.Clone(input.CheckpointSignature)}
		ad, e := helper.verifyPermit(dynamicIdentityView(j), input, "READBACK", now.Unix())
		if e != nil || !rootTerminalWorkerHeadV1(ad.p, p, r) || ad.p.EvidenceSHA256 != DynamicStockMakerRosterAdmissionDigestV1(req, sp) {
			return z, ErrConflict
		}
		admissions = append(admissions, input)
		bp := w.BotMakerRosterPinV1{Scope: sp, Current: p, CheckpointKey: c.CheckpointSigner, RosterKey: stock.rosterPin.Key, RosterSignerRef: stock.rosterPin.Ref, Orders: req.Entries}
		for _, x := range other {
			bp.OtherAuthorityRefs = append(bp.OtherAuthorityRefs, x.Ref)
			bp.OtherAuthorityKeys = append(bp.OtherAuthorityKeys, x.Key)
		}
		pin.BatchPins = append(pin.BatchPins, bp)
	}
	// Snapshot bounded inputs once before using them both in the local
	// complete-roster assembly and native root signature verifier. The
	// exact shared helper bounds the full batch proof data to 64 MiB.
	reader := bytes.Clone(b.Inputs.Reader)
	manifest, sig := bytes.Clone(b.Manifest), bytes.Clone(b.Signature)
	pin, inputs, ok := w.SnapshotBotRootTerminalSigningInputsV1(pin, w.BotRootTerminalCoverageInputsV1{Batches: b.Inputs.Batches})
	if !ok {
		return z, ErrConflict
	}
	inputs.Reader = reader
	// Root signature covers the actual ordered batch proofs, same current
	// native head, all qualifying grants and exact local expected entries.
	v, e := w.VerifyBotRootTerminalCoverageV1(pin, inputs, manifest, sig, now.Unix())
	if e != nil {
		return z, ErrUnknown
	}
	raw, expiry, ok := v.Reader()
	if !ok {
		return z, ErrUnknown
	}
	// Compare independently verified local specs and terminal facts against
	// the same owned batch inputs. No remote proof can omit a local child.
	batches := []verifiedDynamicMakerRosterV1{}
	for i, x := range inputs.Batches {
		req := q.Batches[i]
		y := DynamicStockMakerRosterReplyV1{Scope: pin.BatchPins[i].Scope, Current: pin.Current, Inputs: x.Inputs, Manifest: x.Manifest, Signature: x.Signature, ReadAdmission: admissions[i]}
		// The permit was already independently validated above; the local
		// verifier rechecks its checkpoint at the same proof instant.
		wv, e := stock.verifyStockMakerRosterV1(j, r, m, req, local[i], y, now)
		if e != nil {
			return z, e
		}
		batches = append(batches, wv)
	}
	known, e := assembleKnownDynamicTerminalV1(j, q.Scope, r, m, batches, now)
	if e != nil {
		return z, e
	}
	expiry = min(expiry, rootAdmission.p.ExpiresUnix, known.expiryMillis/1000)
	if expiry <= now.Unix() {
		return z, ErrUnknown
	}
	return verifiedCurrentDynamicRootTerminalV1{j.ID, digest([]any{"bitdx-dynamic-native-current-root-terminal-v1", q, shaBytes(raw), shaBytes(manifest), shaBytes(sig), permitEvidenceV1(rootAdmission), known.proofSHA, expiry}), j.Revision, expiry, r, p}, nil
}

// Positive current scope only. Even an independently verified TERMINAL
// worker permit does not attest all older-release/legacy obligations.
// Thus the returned opaque result cannot drive STOPPED or deletion.
func (a *ProtectedDynamicRootTerminalV1) observe(ctx context.Context, j DynamicStrategyJournalV1, r ModeWorkerRunV1, m verifiedStrategyMarketV1) (verifiedCurrentDynamicRootTerminalV1, error) {
	var z verifiedCurrentDynamicRootTerminalV1
	if a == nil || a.stock == nil || ctx == nil || ctx.Err() != nil {
		return z, ErrConflict
	}
	latest, e := a.stock.store.ReadDynamicV1(ctx)
	if e != nil || latest.ID != j.ID || latest.Revision != j.Revision {
		return z, ErrUnknown
	}
	q, local, e := dynamicStockRootTerminalRequestV1(latest, a.stock.store.DynamicScopeV1(), r, m, time.Now().UTC())
	if e != nil {
		return z, e
	}
	bounded, cancel := context.WithDeadline(ctx, time.Unix(q.Batches[0].ExpiresUnix, 0))
	defer cancel()
	var reply DynamicStockRootTerminalReplyV1
	if a.client != nil {
		reply, e = a.observeRootCoverageTransportV1(bounded, latest, r, m, q, local)
	} else if !nilWorkerDependency(a.source) {
		reply, e = a.source.ObserveStockRootTerminal(bounded, cloneDynamicRootRequestV1(q))
	} else {
		return z, ErrConflict
	}
	if e != nil || bounded.Err() != nil {
		return z, ErrUnknown
	}
	v, e := a.verify(latest, r, m, q, local, reply, time.Now().UTC())
	if e != nil {
		return z, e
	}
	again, e := a.stock.store.ReadDynamicV1(bounded)
	if e != nil || again.ID != j.ID || again.Revision != j.Revision || bounded.Err() != nil || v.expiryUnix <= time.Now().Unix() {
		return z, ErrUnknown
	}
	return v, nil
}

type verifiedDynamicWorkerTerminalV1 struct {
	root, proofSHA, rootProofSHA string
	revision, expiryUnix         int64
}

func (a *ProtectedDynamicRootTerminalV1) verifyWorkerTerminal(j DynamicStrategyJournalV1, v verifiedCurrentDynamicRootTerminalV1, in WorkerPermitInputV1, now time.Time) (verifiedDynamicWorkerTerminalV1, error) {
	var z verifiedDynamicWorkerTerminalV1
	if a == nil || a.stock == nil || j.ID != v.root || j.Revision != v.revision || !validDigest(v.proofSHA) || v.expiryUnix <= now.Unix() || !dynamicStopIntent(j) {
		return z, ErrConflict
	}
	r, ok := dynamicWorker(j)
	if !ok || r != v.worker || r.HeldSHA256 != "" || !validDigest(r.DrainSHA256) {
		return z, ErrConflict
	}
	helper := ProtectedStrategySupervisorV1{native: a.stock.native, verifier: a.stock.rosterWorker}
	p, e := helper.verifyPermit(dynamicIdentityView(j), in, "TERMINAL", now.Unix())
	if e != nil || !rootTerminalWorkerHeadV1(p.p, v.current, r) || p.p.EvidenceSHA256 != v.proofSHA {
		return z, ErrConflict
	}
	return verifiedDynamicWorkerTerminalV1{j.ID, digest([]any{"bitdx-current-root-worker-terminal-v1", v.proofSHA, permitEvidenceV1(p)}), v.proofSHA, j.Revision, min(v.expiryUnix, p.p.ExpiresUnix)}, nil
}

// Independently request only the already defined TERMINAL worker permit
// for the exact current positive inventory. This does not implement a
// historical inventory or assert the actual external authority exists.
func (a *ProtectedDynamicRootTerminalV1) observeWorkerTerminal(ctx context.Context, j DynamicStrategyJournalV1, v verifiedCurrentDynamicRootTerminalV1) (verifiedDynamicWorkerTerminalV1, error) {
	var z verifiedDynamicWorkerTerminalV1
	if a == nil || a.stock == nil || ctx == nil || ctx.Err() != nil || j.ID != v.root || j.Revision != v.revision || !validDigest(v.proofSHA) || v.expiryUnix <= time.Now().Unix() {
		return z, ErrConflict
	}
	bounded, cancel := context.WithDeadline(ctx, time.Unix(v.expiryUnix, 0))
	defer cancel()
	latest, e := a.stock.store.ReadDynamicV1(bounded)
	r, ok := dynamicWorker(latest)
	if e != nil || !ok || r != v.worker || latest.ID != j.ID || latest.Revision != j.Revision || !a.stock.store.DynamicScopeV1().MatchesWorker(latest) || !dynamicStopIntent(latest) || bounded.Err() != nil {
		return z, ErrUnknown
	}
	in, e := a.stock.WorkerPhase(bounded, a.stock.store.DynamicScopeV1(), "TERMINAL", v.proofSHA)
	if e != nil || bounded.Err() != nil {
		return z, ErrUnknown
	}
	result, e := a.verifyWorkerTerminal(latest, v, in, time.Now().UTC())
	if e != nil {
		return z, e
	}
	again, e := a.stock.store.ReadDynamicV1(bounded)
	if e != nil || again.ID != j.ID || again.Revision != j.Revision || bounded.Err() != nil || result.expiryUnix <= time.Now().Unix() {
		return z, ErrUnknown
	}
	return result, nil
}

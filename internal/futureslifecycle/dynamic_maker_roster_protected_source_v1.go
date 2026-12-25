package futureslifecycle

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
)

// Exact positive observed plan-byte lineage, not an arbitrary original
// lookup or general authority to read another maker's order. The separate
// actual protected provider must independently authorize this whole
// roster lineage, including any actual taker original; it does not exist
// in the current mounted runtime. No writer/lease token passes to it.
type DynamicMakerRosterOriginalProofRequestV1 struct {
	Request                                     DynamicStockMakerRosterRequestV1
	Scope                                       w.BotMakerRosterScopeV1
	PlanReaderApprovalRef                       string
	RosterSHA256, PlanReaderSHA256              string
	Roster                                      []byte
	PlanReader, Checkpoint, CheckpointSignature []byte
	Plans                                       []w.BotMakerRosterPlanBytesItemV1
	ExpiresUnix                                 int64
}
type DynamicMakerRosterOriginalProofReplyV1 struct {
	Checkpoint, CheckpointSignature, CurrentBook, CurrentSource []byte
	Originals                                                   []w.AtomicV3SignedObservationReply
	ExpiresUnix                                                 int64
}
type DynamicMakerRosterOriginalProofSourceV1 interface {
	ObserveMakerRosterOriginalProofs(context.Context, DynamicMakerRosterOriginalProofRequestV1) (DynamicMakerRosterOriginalProofReplyV1, error)
}
type DynamicMakerRosterTransportBindingV1 struct {
	Scope     w.BotMakerRosterScopeV1
	Current   w.OwnerModeRecoveryPinV3
	Expected  []w.BotMakerRosterExpectedV1
	Discovery *NativeStockMakerRosterDiscoveryClientV1
	Signer    *NativeStockMakerRosterSignerClientV1
	Original  *NativeStockMakerRosterOriginalClientV1
}
type protectedNativeMakerRosterSourceV1 struct {
	native    *NativeBotCoordinatorV3
	store     DynamicStrategyStoreV1
	phase     DynamicProtectedReadCancelSourceV1
	originals DynamicMakerRosterOriginalProofSourceV1
	bindings  []DynamicMakerRosterTransportBindingV1
	pins      DynamicStockPreparationPinsV1
	roster    DynamicStockSignerPinV1
	worker    WorkerPermitVerifierV1
	market    DynamicStockSignerPinV1
}

func sameExpectedMakerRosterV1(a, b []w.BotMakerRosterExpectedV1) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func uniqueMakerRoleV1(a, b *nativeMakerRosterRoleV1) bool {
	if a == nil || b == nil {
		return false
	}
	aa := [][3]string{{a.clientURI, a.clientCert, a.clientSPKI}, {a.serverURI, a.serverCert, a.serverSPKI}}
	bb := [][3]string{{b.clientURI, b.clientCert, b.clientSPKI}, {b.serverURI, b.serverCert, b.serverSPKI}}
	for _, x := range aa {
		for _, y := range bb {
			for i := range x {
				if x[i] == y[i] {
					return false
				}
			}
		}
	}
	return true
}
func makerRoleIndependentV1(x *nativeMakerRosterRoleV1, c NativeBotV3Config, pre *NativeStockDynamicPrestateClientV1, roster DynamicStockSignerPinV1) bool {
	if x == nil || x.http == nil || pre == nil || x.clientURI == c.BotClientURI || x.serverURI == c.BotClientURI || x.clientURI == pre.readerURI || x.serverURI == pre.readerURI || x.clientCert == c.ClientCertSHA256 || x.serverCert == c.ClientCertSHA256 || x.clientCert == pre.readerCertSHA || x.serverCert == pre.readerCertSHA || x.serverCert == c.ServerCertSHA256 || x.clientCert == c.ServerCertSHA256 || x.clientSPKI == pre.readerPublicKeySHA || x.serverSPKI == pre.readerPublicKeySHA || len(c.ClientCertificate.Certificate) == 0 || len(c.ClientCertificate.Certificate[0]) > 64<<10 {
		return false
	}
	leaf, e := x509.ParseCertificate(c.ClientCertificate.Certificate[0])
	spki, se := x509.MarshalPKIXPublicKey(roster.Key)
	return e == nil && se == nil && x.clientSPKI != shaBytes(leaf.RawSubjectPublicKeyInfo) && x.serverSPKI != shaBytes(leaf.RawSubjectPublicKeyInfo) && x.clientSPKI != shaBytes(spki) && x.serverSPKI != shaBytes(spki)
}

// Snapshot bounded caller-owned keys and entries before comparing their
// identity. Only these exact owned values are subsequently retained.
func ownMakerRosterBindingV1(x DynamicMakerRosterTransportBindingV1) (DynamicMakerRosterTransportBindingV1, bool) {
	if len(x.Current.RecoverySigner) != 32 || len(x.Expected) < 1 || len(x.Expected) > 64 {
		return DynamicMakerRosterTransportBindingV1{}, false
	}
	x.Current.RecoverySigner = bytes.Clone(x.Current.RecoverySigner)
	x.Expected = append([]w.BotMakerRosterExpectedV1(nil), x.Expected...)
	return x, true
}
func newProtectedNativeMakerRosterSourceV1(native *NativeBotCoordinatorV3, readCancel DynamicProtectedReadCancelSourceV1, pre *NativeStockDynamicPrestateClientV1, proofs DynamicMakerRosterOriginalProofSourceV1, pins DynamicStockPreparationPinsV1, v WorkerPermitVerifierV1, m StrategyMarketVerifierV1, rp DynamicStockSignerPinV1, bindings []DynamicMakerRosterTransportBindingV1) (*protectedNativeMakerRosterSourceV1, error) {
	if native == nil || !native.cfg.Enabled || nilWorkerDependency(readCancel) || !pre.matchesNative(native) || len(bindings) < 1 || len(bindings) > 1024 {
		return nil, ErrConflict
	}
	store, ok := native.store.(DynamicStrategyStoreV1)
	if !ok || nilWorkerDependency(store) {
		return nil, ErrConflict
	}
	p, ok := stockPreparationPinsV1(native.cfg, pins, v, m)
	if !ok {
		return nil, ErrConflict
	}
	roster, ok := dynamicMakerRosterSignerPinV1(native.cfg, p, v, m, rp)
	if !ok {
		return nil, ErrConflict
	}
	n := native.cfg
	scope := store.DynamicScopeV1()
	if !scope.Valid() || scope.BotID != n.BotID || scope.Owner != n.OwnerID {
		return nil, ErrConflict
	}
	out := make([]DynamicMakerRosterTransportBindingV1, 0, len(bindings))
	for _, x := range bindings {
		x, ok := ownMakerRosterBindingV1(x)
		if !ok {
			return nil, ErrConflict
		}
		s, h := x.Scope, x.Current
		if x.Discovery == nil || x.Signer == nil || !uniqueMakerRoleV1(x.Discovery.role, x.Signer.role) || !makerRoleIndependentV1(x.Discovery.role, n, pre, roster) || !makerRoleIndependentV1(x.Signer.role, n, pre, roster) ||
			!s.Valid() || x.Discovery.role.scope != s || x.Signer.role.scope != s || s.BotID != scope.BotID || s.OwnerID != scope.Owner || s.RootSHA256 != scope.RootID || s.BotSpecSHA256 != n.SpecSHA256 || s.ReleaseRef != n.ReleaseRef || s.ReleaseEpoch != n.ReleaseEpoch || s.Symbol != n.Symbol ||
			len(x.Expected) < 1 || len(x.Expected) > 64 || len(h.RecoverySigner) != 32 || h.ReleaseRef != s.ReleaseRef || h.ReleaseEpoch != s.ReleaseEpoch || h.Symbol != s.Symbol || h.WriterID != s.WriterID || h.WriterGeneration != s.WriterGeneration || h.LeaseSHA256 != s.LeaseSHA256 || h.CheckpointSignerRef != n.CheckpointSignerRef || h.CheckpointSignerSHA256 != shaBytes(n.CheckpointSigner) || h.RecoverySignerRef != n.RecoverySignerRef || shaBytes(h.RecoverySigner) != n.RecoverySignerSHA256 ||
			!identifier(h.CurrentCheckpointRef) || !validDigest(h.CurrentSourceSHA256) || !validDigest(h.CurrentBookSHA256) || h.CurrentSourceSequence < 1 || h.CurrentBookSequence < 1 || h.ExpiresUnix < 1 {
			return nil, ErrConflict
		}
		// Explicit precedence, never a fallback to an external source
		// after an actual dedicated original-proof refusal.
		if nilWorkerDependency(proofs) {
			if !makerOriginalBindingMatchesV1(x, n, pre, p, v, m, roster) {
				return nil, ErrConflict
			}
		} else if x.Original != nil {
			return nil, ErrConflict
		}
		for _, o := range out {
			if (o.Scope == x.Scope && sameCurrentWorkerPin(o.Current, x.Current) && sameExpectedMakerRosterV1(o.Expected, x.Expected)) || !uniqueMakerRoleV1(x.Discovery.role, o.Signer.role) || !uniqueMakerRoleV1(x.Signer.role, o.Discovery.role) {
				return nil, ErrConflict
			}
			if x.Original != nil && (!uniqueMakerRoleV1(x.Original.role, o.Discovery.role) || !uniqueMakerRoleV1(x.Original.role, o.Signer.role) ||
				!uniqueMakerRoleV1(o.Original.role, x.Discovery.role) || !uniqueMakerRoleV1(o.Original.role, x.Signer.role)) {
				return nil, ErrConflict
			}
		}
		out = append(out, x)
	}
	return &protectedNativeMakerRosterSourceV1{native, store, readCancel, proofs, out, p, roster, WorkerPermitVerifierV1{v.signerRef, bytes.Clone(v.key)}, DynamicStockSignerPinV1{m.ref, bytes.Clone(m.key)}}, nil
}

// Explicit optional actual roster transport composition rather than the
// old externally supplied all-in-one source. All other protected dynamic
// scope and final native opening/cancel guards remain identical.
func NewProtectedDynamicStockProviderWithRosterTransportV1(native *NativeBotCoordinatorV3, readCancel DynamicProtectedReadCancelSourceV1, approvals DynamicStockPlanApprovalSourceV1, leases DynamicStockWriterLeaseSourceV1, pre *NativeStockDynamicPrestateClientV1, proofs DynamicMakerRosterOriginalProofSourceV1, bindings []DynamicMakerRosterTransportBindingV1, rosterPin DynamicStockSignerPinV1, pins DynamicStockPreparationPinsV1, v WorkerPermitVerifierV1, m StrategyMarketVerifierV1) (*ProtectedDynamicStockProviderV1, error) {
	if nilWorkerDependency(proofs) {
		return nil, ErrConflict
	}
	rr, e := newProtectedNativeMakerRosterSourceV1(native, readCancel, pre, proofs, pins, v, m, rosterPin, bindings)
	if e != nil {
		return nil, e
	}
	return NewProtectedDynamicStockProviderV1(native, readCancel, approvals, leases, pre, rr, rosterPin, pins, v, m)
}

// Explicit all-native read-only source composition. Every bounded batch
// must have its independently configured fixed original-proof client;
// an unavailable provider never falls back to a generic original lookup.
func NewProtectedDynamicStockProviderWithNativeRosterProofsV1(native *NativeBotCoordinatorV3, readCancel DynamicProtectedReadCancelSourceV1, approvals DynamicStockPlanApprovalSourceV1, leases DynamicStockWriterLeaseSourceV1, pre *NativeStockDynamicPrestateClientV1, bindings []DynamicMakerRosterTransportBindingV1, rosterPin DynamicStockSignerPinV1, pins DynamicStockPreparationPinsV1, v WorkerPermitVerifierV1, m StrategyMarketVerifierV1) (*ProtectedDynamicStockProviderV1, error) {
	rr, e := newProtectedNativeMakerRosterSourceV1(native, readCancel, pre, nil, pins, v, m, rosterPin, bindings)
	if e != nil {
		return nil, e
	}
	return NewProtectedDynamicStockProviderV1(native, readCancel, approvals, leases, pre, rr, rosterPin, pins, v, m)
}

func makerRosterRequestHeadMatchesV1(q DynamicStockMakerRosterRequestV1, p w.OwnerModeRecoveryPinV3) bool {
	return q.ReleaseRef == p.ReleaseRef && q.ReleaseEpoch == p.ReleaseEpoch && q.Symbol == p.Symbol && q.WriterID == p.WriterID && q.WriterGeneration == p.WriterGeneration && q.WriterLeaseSHA256 == p.LeaseSHA256 && q.CheckpointRef == p.CurrentCheckpointRef && q.SourceSequence == p.CurrentSourceSequence && q.BookSequence == p.CurrentBookSequence && q.SourceSHA256 == p.CurrentSourceSHA256 && q.BookSHA256 == p.CurrentBookSHA256
}
func (a *protectedNativeMakerRosterSourceV1) ObserveStockMakerRoster(ctx context.Context, q DynamicStockMakerRosterRequestV1) (DynamicStockMakerRosterReplyV1, error) {
	var z DynamicStockMakerRosterReplyV1
	if a == nil || ctx == nil || ctx.Err() != nil || len(q.Entries) < 1 || len(q.Entries) > 64 || q.ExpiresUnix <= time.Now().Unix() {
		return z, ErrConflict
	}
	q.Entries = append([]w.BotMakerRosterExpectedV1(nil), q.Entries...)
	j, e := a.store.ReadDynamicV1(ctx)
	r, ok := dynamicWorker(j)
	if e != nil || !ok || j.TerminalClosure != nil || q.Scope != a.store.DynamicScopeV1() || !q.Scope.MatchesWorker(j) || q.Revision != j.Revision || q.SpecSHA != j.SpecSHA || q.ReleaseRef != j.ReleaseRef || q.ReleaseEpoch != j.ReleaseEpoch || q.Symbol != j.Symbol || q.WriterID != r.WriterID || q.WriterGeneration != r.WriterGeneration || q.WriterLeaseSHA256 != r.WriterLeaseSHA256 || q.ExpiresUnix > r.ClaimExpiresUnix || r.HeldSHA256 != "" {
		return z, ErrConflict
	}
	ids := []string{}
	for _, x := range q.Entries {
		ids = append(ids, x.Entry.OrderID)
	}
	local, e := dynamicMakerRosterLocalEntriesV1(j, ids)
	if e != nil {
		return z, e
	}
	for i, x := range local {
		if x.expected != q.Entries[i] {
			return z, ErrConflict
		}
	}
	var b DynamicMakerRosterTransportBindingV1
	found := false
	for _, x := range a.bindings {
		if x.Scope.WriterID != q.WriterID || x.Scope.WriterGeneration != q.WriterGeneration || x.Scope.LeaseSHA256 != q.WriterLeaseSHA256 || !makerRosterRequestHeadMatchesV1(q, x.Current) || !sameExpectedMakerRosterV1(x.Expected, q.Entries) || x.Current.ExpiresUnix <= time.Now().Unix() {
			continue
		}
		if found {
			return z, ErrConflict
		}
		b = x
		found = true
	}
	if !found {
		return z, ErrUnknown
	} // no approved exact new roster binding
	bounded, cancel := context.WithDeadline(ctx, time.Unix(min(q.ExpiresUnix, b.Current.ExpiresUnix), 0))
	defer cancel()
	in, e := a.phase.WorkerPhase(bounded, q.Scope, "READBACK", DynamicStockMakerRosterAdmissionDigestV1(q, b.Scope))
	if e != nil || bounded.Err() != nil {
		return z, ErrUnknown
	}
	admission, ok := ownRootReadAdmissionV1(in)
	if !ok {
		return z, ErrConflict
	}
	helper := ProtectedStrategySupervisorV1{native: a.native, verifier: a.worker}
	permit, e := helper.verifyPermit(dynamicIdentityView(j), admission, "READBACK", time.Now().Unix())
	if e != nil || !rootTerminalWorkerHeadV1(permit.p, b.Current, r) || permit.p.EvidenceSHA256 != DynamicStockMakerRosterAdmissionDigestV1(q, b.Scope) {
		return z, ErrConflict
	}
	fresh := func() bool {
		latest, e := a.store.ReadDynamicV1(bounded)
		rr, ok := dynamicWorker(latest)
		return e == nil && ok && rr == r && latest.ID == j.ID && latest.Revision == j.Revision && q.Scope.MatchesWorker(latest) && bounded.Err() == nil
	}
	if !fresh() {
		return z, ErrUnknown
	}
	data, e := b.Discovery.discover(bounded, b.Scope, permit.p.ExpiresUnix)
	if e != nil || bounded.Err() != nil {
		return z, ErrUnknown
	}
	roster, e := w.DecodeBotMakerRosterV1(data.Roster)
	if e != nil || roster.Scope() != b.Scope || roster.CurrentSourceSequence != q.SourceSequence || roster.CurrentBookSequence != q.BookSequence || roster.CurrentSourceSHA256 != q.SourceSHA256 || roster.CurrentBookSHA256 != q.BookSHA256 || len(roster.Orders) != len(local) {
		return z, ErrConflict
	}
	// The raw native roster must relate to the exact locally approved
	// child and original effects before requesting any original proof.
	for i, raw := range roster.Orders {
		var row w.BotMakerOrderReadV1
		var entry w.BotMakerRosterEntryV1
		x := local[i]
		if json.Unmarshal(raw, &row) != nil || json.Unmarshal(row.Scope, &entry) != nil || entry != x.expected.Entry || row.OriginalOutcomeSHA256 != x.order.NativeOutcomeSHA || row.Side != x.spec.Side || row.OrderType != x.spec.OrderType || row.PriceRaw != x.spec.LimitPriceRaw || row.MaxPriceRaw != x.spec.MaxPriceRaw || row.Leverage != x.spec.Leverage || row.QtyRaw != x.spec.QtyRaw {
			return z, ErrConflict
		}
		if row.State == "CANCELED" && row.OrderType == "LIMIT" {
			var cancel w.BotMakerCancelV1
			if json.Unmarshal(row.Terminal, &cancel) != nil || cancel.PlanSHA256 != x.expected.CancelPlanSHA256 || cancel.GrantEvidenceSHA256 != x.expected.CancelGrantSHA256 || (x.order.NativeExitReceiptSHA != "" && cancel.ReceiptSHA256 != x.order.NativeExitReceiptSHA) {
				return z, ErrConflict
			}
		}
	}
	parsed, e := w.DecodeBotMakerRosterPlanBytesV1(data.PlanBytes, data.Roster, b.Scope, b.Discovery.role.approval, time.Now().Unix())
	if e != nil || !fresh() {
		return z, ErrUnknown
	}
	expiry := min(q.ExpiresUnix, b.Current.ExpiresUnix, permit.p.ExpiresUnix, parsed.PlanReadExpiresUnix, roster.ReadExpiresUnix)
	if expiry <= time.Now().Unix() {
		return z, ErrUnknown
	}
	// Keep exact owned plan bytes, never let an external original provider
	// select additional plan hashes or mutate the local expected request.
	plans := append([]w.BotMakerRosterPlanBytesItemV1(nil), parsed.Plans...)
	for i, x := range plans {
		x.Plan = bytes.Clone(x.Plan)
		plans[i] = x
	}
	request := q
	request.Entries = append([]w.BotMakerRosterExpectedV1(nil), q.Entries...)
	pc, stop := context.WithDeadline(bounded, time.Unix(expiry, 0))
	defer stop()
	proofRequest := DynamicMakerRosterOriginalProofRequestV1{Request: request, Scope: b.Scope, PlanReaderApprovalRef: b.Discovery.role.approval, RosterSHA256: shaBytes(data.Roster), PlanReaderSHA256: shaBytes(data.PlanBytes), Roster: bytes.Clone(data.Roster), PlanReader: bytes.Clone(data.PlanBytes), Checkpoint: bytes.Clone(admission.Checkpoint), CheckpointSignature: bytes.Clone(admission.CheckpointSignature), Plans: plans, ExpiresUnix: expiry}
	var proof DynamicMakerRosterOriginalProofReplyV1
	if b.Original != nil {
		proof, e = b.Original.observe(pc, proofRequest)
		if proof.ExpiresUnix <= time.Now().Unix() {
			return z, ErrUnknown
		}
		expiry = min(expiry, proof.ExpiresUnix)
	} else if !nilWorkerDependency(a.originals) {
		proof, e = a.originals.ObserveMakerRosterOriginalProofs(pc, proofRequest)
	} else {
		return z, ErrUnknown
	}
	if e != nil || pc.Err() != nil || len(proof.Originals) != len(parsed.Plans) {
		return z, ErrUnknown
	}
	inputs := w.BotMakerRosterInputsV1{Checkpoint: proof.Checkpoint, CheckpointSignature: proof.CheckpointSignature, CurrentBook: proof.CurrentBook, CurrentSource: proof.CurrentSource}
	for i, x := range parsed.Plans {
		inputs.Originals = append(inputs.Originals, w.BotMakerRosterOriginalV1{Kind: x.Kind, Plan: x.Plan, Reply: proof.Originals[i]})
	}
	pin := w.BotMakerRosterPinV1{Scope: b.Scope, Current: b.Current, CheckpointKey: a.native.cfg.CheckpointSigner, RosterKey: a.roster.Key, RosterSignerRef: a.roster.Ref, Orders: q.Entries}
	other := []DynamicStockSignerPinV1{a.pins.Preparation, a.pins.Policy, {a.worker.signerRef, a.worker.key}, a.market, {a.native.cfg.OpeningVerifier.issuerRef, a.native.cfg.OpeningVerifier.publicKey}, {a.native.cfg.CancelVerifier.issuerRef, a.native.cfg.CancelVerifier.publicKey}}
	for _, x := range other {
		pin.OtherAuthorityRefs = append(pin.OtherAuthorityRefs, x.Ref)
		pin.OtherAuthorityKeys = append(pin.OtherAuthorityKeys, x.Key)
	}
	pin, owned, ok := w.SnapshotBotMakerRosterSigningInputsV1(pin, inputs)
	if !ok {
		return z, ErrConflict
	}
	owned.Reader = bytes.Clone(data.Roster)
	// This local unsigned preparation verifies current checkpoint and
	// every independently signed original against actual roster before
	// requesting the actual separate signer. It confers no authorization.
	unsigned, e := w.PrepareBotMakerRosterManifestV1(pin, owned, time.Now().Unix())
	var prepared w.BotMakerRosterManifestV1
	if e != nil || !canonicalNativeRequest(unsigned, 8192, &prepared) || !fresh() {
		return z, ErrUnknown
	}
	expiry = min(expiry, prepared.ExpiresUnix)
	if expiry <= time.Now().Unix() {
		return z, ErrUnknown
	}
	owned.Reader = nil
	signed, e := b.Signer.sign(bounded, b.Scope, owned, expiry)
	if e != nil || !bytes.Equal(signed.Reader, data.Roster) || bounded.Err() != nil {
		return z, ErrUnknown
	}
	owned.Reader = signed.Reader
	verified, e := w.VerifyBotMakerRosterV1(pin, owned, signed.Manifest, signed.Signature, time.Now().Unix())
	if e != nil || !fresh() {
		return z, ErrUnknown
	}
	_, ex, ok := verified.Reader()
	if !ok || min(ex, expiry) <= time.Now().Unix() {
		return z, ErrUnknown
	}
	current := b.Current
	current.RecoverySigner = bytes.Clone(current.RecoverySigner)
	return DynamicStockMakerRosterReplyV1{Scope: b.Scope, Current: current, Inputs: owned, Manifest: signed.Manifest, Signature: signed.Signature, ReadAdmission: admission}, nil
}

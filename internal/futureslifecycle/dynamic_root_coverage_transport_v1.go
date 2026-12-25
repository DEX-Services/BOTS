package futureslifecycle

import (
	"bytes"
	"context"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
)

func ownRootReadAdmissionV1(in WorkerPermitInputV1) (WorkerPermitInputV1, bool) {
	if len(in.Permit) == 0 || len(in.Permit) > 8192 || len(in.Signature) != 64 || len(in.Checkpoint) == 0 || len(in.Checkpoint) > 8192 || len(in.CheckpointSignature) != 64 {
		return WorkerPermitInputV1{}, false
	}
	return WorkerPermitInputV1{bytes.Clone(in.Permit), bytes.Clone(in.Signature), bytes.Clone(in.Checkpoint), bytes.Clone(in.CheckpointSignature)}, true
}

// Uses the same existing independent maker-roster authority; no new
// generic source, read approval/worker role or signer is invented. Every
// local batch must be authenticated and complete before the protected
// root signer request, not merely checked after an unauthorized request.
func (a *ProtectedDynamicRootTerminalV1) observeRootCoverageTransportV1(ctx context.Context, j DynamicStrategyJournalV1, r ModeWorkerRunV1, m verifiedStrategyMarketV1, q DynamicStockRootTerminalRequestV1, local [][]dynamicMakerLocalEntryV1) (DynamicStockRootTerminalReplyV1, error) {
	var z DynamicStockRootTerminalReplyV1
	if ctx == nil || ctx.Err() != nil || a == nil || a.client == nil || a.stock == nil || !a.client.matchesStock(a.stock, a.pin) || len(q.Batches) < 1 || len(q.Batches) > 16 || len(q.Batches) != len(local) {
		return z, ErrConflict
	}
	stock := a.stock
	c := stock.native.cfg
	s := a.client.scope
	if s.BotID != q.Scope.BotID || s.OwnerID != q.Scope.Owner || s.RootSHA256 != q.Scope.RootID || s.BotSpecSHA256 != j.SpecSHA || s.ReleaseRef != j.ReleaseRef || s.ReleaseEpoch != j.ReleaseEpoch || s.Symbol != j.Symbol || s.WriterID != r.WriterID || s.WriterGeneration != r.WriterGeneration || s.LeaseSHA256 != r.WriterLeaseSHA256 {
		return z, ErrConflict
	}
	z.Scope = s
	verified := []verifiedDynamicMakerRosterV1{}
	count, total := 0, 0
	other := []DynamicStockSignerPinV1{stock.pins.Preparation, stock.pins.Policy, {stock.rosterWorker.signerRef, stock.rosterWorker.key}, stock.rosterMarket, {c.OpeningVerifier.issuerRef, c.OpeningVerifier.publicKey}, {c.CancelVerifier.issuerRef, c.CancelVerifier.publicKey}}
	fresh := func() bool {
		latest, e := stock.store.ReadDynamicV1(ctx)
		worker, ok := dynamicWorker(latest)
		return e == nil && ok && worker == r && latest.ID == j.ID && latest.Revision == j.Revision && q.Scope.MatchesWorker(latest) && ctx.Err() == nil
	}
	for i, req := range q.Batches {
		if !fresh() || req.ExpiresUnix <= time.Now().Unix() {
			return DynamicStockRootTerminalReplyV1{}, ErrUnknown
		}
		given := req
		given.Entries = append([]w.BotMakerRosterExpectedV1(nil), req.Entries...)
		b, e := stock.makerRoster.ObserveStockMakerRoster(ctx, given)
		if e != nil || ctx.Err() != nil || len(b.Current.RecoverySigner) != 32 {
			return DynamicStockRootTerminalReplyV1{}, ErrUnknown
		}
		p := b.Current
		p.RecoverySigner = bytes.Clone(p.RecoverySigner)
		if !marketRecoveryPinV1(c, m, p) {
			return DynamicStockRootTerminalReplyV1{}, ErrConflict
		}
		if i == 0 {
			z.Current = p
		} else if !sameCurrentWorkerPin(z.Current, p) {
			return DynamicStockRootTerminalReplyV1{}, ErrConflict
		}
		admission, ok := ownRootReadAdmissionV1(b.ReadAdmission)
		if !ok {
			return DynamicStockRootTerminalReplyV1{}, ErrConflict
		}
		bb := w.BotRootTerminalBatchInputV1{Inputs: b.Inputs, Manifest: b.Manifest, Signature: b.Signature}
		n, ok := addRootBatchProofBytesV1(total, bb)
		if !ok {
			return DynamicStockRootTerminalReplyV1{}, ErrConflict
		}
		total = n
		end := count + len(req.Entries)
		if len(req.Entries) == 0 || end > len(q.Expected) {
			return DynamicStockRootTerminalReplyV1{}, ErrConflict
		}
		bp := w.BotMakerRosterPinV1{Scope: b.Scope, Current: p, CheckpointKey: c.CheckpointSigner, RosterKey: stock.rosterPin.Key, RosterSignerRef: stock.rosterPin.Ref, Orders: req.Entries}
		pin := w.BotRootTerminalCoveragePinV1{Scope: s, Current: p, CoverageSignerRef: a.pin.Ref, CoverageKey: a.pin.Key, Expected: q.Expected[count:end]}
		for _, x := range other {
			bp.OtherAuthorityRefs = append(bp.OtherAuthorityRefs, x.Ref)
			bp.OtherAuthorityKeys = append(bp.OtherAuthorityKeys, x.Key)
			pin.OtherAuthorityRefs = append(pin.OtherAuthorityRefs, x.Ref)
			pin.OtherAuthorityKeys = append(pin.OtherAuthorityKeys, x.Key)
		}
		pin.OtherAuthorityRefs = append(pin.OtherAuthorityRefs, stock.rosterPin.Ref)
		pin.OtherAuthorityKeys = append(pin.OtherAuthorityKeys, stock.rosterPin.Key)
		pin.BatchPins = []w.BotMakerRosterPinV1{bp}
		// Own each bounded source batch before any later provider call. The
		// aggregate limit above prevents growing a sixteen-batch unbounded pool.
		_, owned, ok := w.SnapshotBotRootTerminalSigningInputsV1(pin, w.BotRootTerminalCoverageInputsV1{Batches: []w.BotRootTerminalBatchInputV1{bb}})
		if !ok || len(owned.Batches) != 1 {
			return DynamicStockRootTerminalReplyV1{}, ErrConflict
		}
		x := owned.Batches[0]
		y := DynamicStockMakerRosterReplyV1{Scope: b.Scope, Current: p, Inputs: x.Inputs, Manifest: x.Manifest, Signature: x.Signature, ReadAdmission: admission}
		proof, e := stock.verifyStockMakerRosterV1(j, r, m, req, local[i], y, time.Now().UTC())
		if e != nil {
			return DynamicStockRootTerminalReplyV1{}, e
		}
		verified = append(verified, proof)
		z.Batches = append(z.Batches, DynamicStockRootTerminalBatchAdmissionV1{b.Scope, admission})
		z.Inputs.Batches = append(z.Inputs.Batches, x)
		count = end
	}
	if count != len(q.Expected) {
		return DynamicStockRootTerminalReplyV1{}, ErrConflict
	}
	known, e := assembleKnownDynamicTerminalV1(j, q.Scope, r, m, verified, time.Now().UTC())
	if e != nil || !fresh() {
		return DynamicStockRootTerminalReplyV1{}, ErrUnknown
	}
	// The root's scope itself is independently admitted using the existing
	// exact READBACK worker role, not by the response or local roster.
	ad, e := stock.WorkerPhase(ctx, q.Scope, "READBACK", DynamicStockRootTerminalAdmissionDigestV1(q, s))
	if e != nil || ctx.Err() != nil {
		return DynamicStockRootTerminalReplyV1{}, ErrUnknown
	}
	ownedAdmission, ok := ownRootReadAdmissionV1(ad)
	if !ok {
		return DynamicStockRootTerminalReplyV1{}, ErrConflict
	}
	z.Admission = ownedAdmission
	helper := ProtectedStrategySupervisorV1{native: stock.native, verifier: stock.rosterWorker}
	permit, e := helper.verifyPermit(dynamicIdentityView(j), z.Admission, "READBACK", time.Now().Unix())
	if e != nil || !rootTerminalWorkerHeadV1(permit.p, z.Current, r) || permit.p.EvidenceSHA256 != DynamicStockRootTerminalAdmissionDigestV1(q, s) || !fresh() {
		return DynamicStockRootTerminalReplyV1{}, ErrConflict
	}
	expiry := min(known.expiryMillis/1000, permit.p.ExpiresUnix, z.Current.ExpiresUnix)
	if expiry <= time.Now().Unix() {
		return DynamicStockRootTerminalReplyV1{}, ErrUnknown
	}
	reply, e := a.client.signCoverage(ctx, s, z.Inputs.Batches, expiry)
	if e != nil || ctx.Err() != nil {
		return DynamicStockRootTerminalReplyV1{}, ErrUnknown
	}
	z.Inputs.Reader = reply.Reader
	z.Manifest = reply.Manifest
	z.Signature = reply.Signature
	// observe() next independently verifies the exact complete native root,
	// same owned batch and local revision before any TERMINAL request.
	return z, nil
}

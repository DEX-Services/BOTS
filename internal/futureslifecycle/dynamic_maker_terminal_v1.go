package futureslifecycle

import (
	"bytes"
	"crypto/ed25519"
	"math"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
)

// Proposed protected producer input: actual original grid opening and the
// complete ordered native maker fill original reads. No public order
// lookup, execution-status heuristic or assumption from Book absence.
type ProtectedMakerFillObservationV1 struct {
	Plan  []byte
	Pin   w.OwnerModeRecoveryPinV3
	Reply w.AtomicV3SignedObservationReply
}
type ProtectedGridTerminalRosterV1 struct {
	ParentOrderID string
	Opening       ProtectedNativeObservationV1
	Fills         []ProtectedMakerFillObservationV1
}

func marketRecoveryPinV1(c NativeBotV3Config, m verifiedStrategyMarketV1, p w.OwnerModeRecoveryPinV3) bool {
	return p.ReleaseRef == m.m.ReleaseRef && p.ReleaseEpoch == m.m.ReleaseEpoch && p.Symbol == m.m.Symbol && p.WriterID == m.m.WriterID &&
		p.WriterGeneration == m.m.WriterGeneration && p.LeaseSHA256 == m.m.WriterLeaseSHA256 && p.CurrentCheckpointRef == m.m.CheckpointRef &&
		p.CurrentSourceSequence == m.m.SourceSequence && p.CurrentBookSequence == m.m.BookSequence && p.CurrentSourceSHA256 == m.m.SourceSHA256 &&
		p.CurrentBookSHA256 == m.m.BookSHA256 && p.CheckpointSignerRef == c.CheckpointSignerRef && p.CheckpointSignerSHA256 == shaBytes(c.CheckpointSigner) &&
		p.RecoverySignerRef == c.RecoverySignerRef && len(p.RecoverySigner) == ed25519.PublicKeySize && shaBytes(p.RecoverySigner) == c.RecoverySignerSHA256
}
func (c *NativeBotCoordinatorV3) VerifyGridTerminalV1(j DynamicStrategyJournalV1, m verifiedStrategyMarketV1, b ProtectedGridTerminalRosterV1, now time.Time) (VerifiedGridTerminalV1, error) {
	return c.verifyGridTerminal(j, m, b, now, true)
}
func (c *NativeBotCoordinatorV3) verifyGridTerminal(j DynamicStrategyJournalV1, m verifiedStrategyMarketV1, b ProtectedGridTerminalRosterV1, now time.Time, replenish bool) (VerifiedGridTerminalV1, error) {
	var z VerifiedGridTerminalV1
	if c == nil || !c.cfg.Enabled || j.Config.Strategy != "futures_grid" || !identifier(b.ParentOrderID) || len(b.Fills) == 0 || len(b.Fills) > maxOrders {
		return z, ErrDynamicNotDueV1
	}
	var cycle DynamicCycleV1
	var index int
	found := false
	for _, x := range j.Cycles {
		if replenish && x.ParentOrderID == b.ParentOrderID {
			return z, ErrDynamicNotDueV1
		}
		for k, e := range x.Child.Entries {
			if e.OrderID == b.ParentOrderID {
				cycle = x
				index = k
				found = true
			}
		}
	}
	if !found || cycle.FinalSHA == "" || index >= len(cycle.Specs) {
		return z, ErrConflict
	}
	entry := cycle.Child.Entries[index]
	spec := cycle.Specs[index]
	if !spec.PostOnly || spec.ReduceOnly || observedNativeOriginal(entry.OpeningDirectSHA, entry.OpeningConsumptionSHA) == "" ||
		entry.OpeningRecoverySHA == "" || entry.CancelDispatchSHA != "" || b.Opening.Dispatch.sha != entry.OpeningDispatchSHA || b.Opening.Dispatch.path != w.AtomicV3BotOpenPath ||
		shaBytes(b.Opening.Dispatch.plan) != entry.NativePlanSHA {
		return z, ErrConflict
	}
	os, e := c.SnapshotRecovery(b.Opening.Dispatch, b.Opening.Pin, b.Opening.Checkpoint, b.Opening.CheckpointSignature, b.Opening.Reply)
	if e != nil || !marketRecoveryPinV1(c.cfg, m, os.pin) {
		return z, ErrConflict
	}
	ov, e := w.VerifyOwnerModeRecoveryV3(os.pin, os.plan, os.reader, os.manifest, os.signature, now.Unix())
	if e != nil {
		return z, ErrUnknown
	}
	raw, ok := ov.OriginalOutcome()
	if !ok || shaBytes(raw) != entry.NativeOutcomeSHA {
		return z, ErrConflict
	}
	p, e := w.DecodeOwnerModePlanV3(os.plan)
	if e != nil || p.Intent.OrderID != entry.OrderID || p.Intent.OwnerID != j.Owner || modeSpecDigest(modeIntentSpec(p.Intent)) != modeSpecDigest(spec) {
		return z, ErrConflict
	}
	o, e := w.DecodeOwnerModeOutcomeV3(raw, p)
	if e != nil || o.Outcome != "COMMITTED" || o.RestingRaw != spec.QtyRaw || o.FilledRaw != 0 {
		return z, ErrUnknown
	}
	exp, ok := ov.ObservationExpiresUnix()
	if !ok || exp > math.MaxInt64/1000 {
		return z, ErrConflict
	}
	minExp := exp * 1000
	var book []w.OwnerModeRecoveryBookRowV3
	haveBook := false
	rem := spec.QtyRaw
	version := int64(1)
	seenPlan := map[string]bool{}
	seenEffect := map[string]bool{}
	seenTrade := map[string]bool{}
	parts := []string{shaBytes(raw)}
	totalBytes := 0
	for _, f := range b.Fills {
		if len(f.Plan) == 0 || len(f.Plan) > 128<<10 || len(f.Reply.Reader) == 0 || len(f.Reply.Reader) > 3<<20 || len(f.Reply.Manifest) == 0 || len(f.Reply.Manifest) > 8192 || len(f.Reply.Signature) != 64 || len(f.Pin.RecoverySigner) != 32 {
			return z, ErrConflict
		}
		totalBytes += len(f.Plan) + len(f.Reply.Reader) + len(f.Reply.Manifest) + len(f.Reply.Signature)
		if totalBytes > 32<<20 {
			return z, ErrUnknown
		}
		planRaw, reader, manifest, sig := bytes.Clone(f.Plan), bytes.Clone(f.Reply.Reader), bytes.Clone(f.Reply.Manifest), bytes.Clone(f.Reply.Signature)
		pin := f.Pin
		pin.RecoverySigner = bytes.Clone(pin.RecoverySigner)
		if !marketRecoveryPinV1(c.cfg, m, pin) || !sameCurrentWorkerPin(os.pin, pin) {
			return z, ErrConflict
		}
		ph := shaBytes(planRaw)
		if seenPlan[ph] {
			return z, ErrConflict
		}
		seenPlan[ph] = true
		v, e := w.VerifyOwnerModeRecoveryV3(pin, planRaw, reader, manifest, sig, now.Unix())
		if e != nil {
			return z, ErrUnknown
		}
		actual, ok := v.OriginalOutcome()
		if !ok {
			return z, ErrUnknown
		}
		plan, e := w.DecodeOwnerModePlanV3(planRaw)
		if e != nil {
			return z, ErrConflict
		}
		out, e := w.DecodeOwnerModeOutcomeV3(actual, plan)
		if e != nil || out.Outcome != "COMMITTED" {
			return z, ErrUnknown
		}
		match := 0
		for i, x := range plan.Fills {
			if x.MakerOrderID != entry.OrderID {
				continue
			}
			if i >= len(out.Fills) || out.Fills[i].Effect.EffectID != x.Effect.EffectID || out.Fills[i].QtyRaw != x.QtyRaw ||
				x.MakerOwnerID != j.Owner || x.MakerSide != spec.Side || x.PriceRaw != spec.LimitPriceRaw || x.MakerOrderVersion != version ||
				x.MakerAvailableQtyRaw != rem || x.QtyRaw <= 0 || x.QtyRaw > rem || seenEffect[x.Effect.EffectID] || seenTrade[x.TradeID] {
				return z, ErrConflict
			}
			match++
			rem -= x.QtyRaw
			seenEffect[x.Effect.EffectID] = true
			seenTrade[x.TradeID] = true
			if rem > 0 {
				if version == math.MaxInt64 {
					return z, ErrConflict
				}
				version++
			}
			parts = append(parts, digest([]any{ph, x.Effect.EffectID, out.Fills[i].ReceiptSHA256, x.TradeID, x.QtyRaw, shaBytes(actual)}))
		}
		if match != 1 {
			return z, ErrConflict
		}
		exp, ok := v.ObservationExpiresUnix()
		if !ok || exp > math.MaxInt64/1000 {
			return z, ErrConflict
		}
		if exp*1000 < minExp {
			minExp = exp * 1000
		}
		if _, rows, ok := v.CurrentBook(); ok {
			book = rows
			haveBook = true
		}
	}
	// Full actual quantity and exact continuous maker version/remaining
	// chain, then independently proven current Book absence. A canceled
	// residual or missing/partial chain is never replenished by inference.
	if rem != 0 || !haveBook || minExp <= now.UnixMilli() {
		return z, ErrDynamicNotDueV1
	}
	for _, row := range book {
		if row.ID == entry.OrderID {
			return z, ErrConflict
		}
	}
	if m.m.ExpiresMillis < minExp {
		minExp = m.m.ExpiresMillis
	}
	return VerifiedGridTerminalV1{rootID: j.ID, revision: j.Revision, orderID: entry.OrderID, proofSHA: digest([]any{"bitdx-full-grid-maker-terminal-v1", entry.OrderID, parts, m.m.CheckpointRef, m.m.SourceSHA256, m.m.BookSHA256}), parentLevel: cycle.Levels[index], parentSide: spec.Side, expiresMillis: minExp}, nil
}

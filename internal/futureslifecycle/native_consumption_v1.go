package futureslifecycle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
	"github.com/dex/bots/internal/models"
)

// Original independently configured historical issuer key pins (read-only
// verification after rotation). They never authorize a new native send.
type HistoricalBotGrantPinV1 struct {
	Kind, IssuerRef, KeyRef string
	PublicKey               ed25519.PublicKey
}

func prepareConsumptionPinsV1(c NativeBotV3Config) (NativeBotV3Config, bool) {
	if c.ConsumptionSignerRef == "" && c.ConsumptionSignerSHA256 == "" && c.ConsumptionReaderApprovalRef == "" && len(c.HistoricalGrantPins) == 0 {
		return c, true
	}
	if !identifier(c.ConsumptionSignerRef) || !identifier(c.ConsumptionReaderApprovalRef) || !validDigest(c.ConsumptionSignerSHA256) || c.ConsumptionSignerRef == c.RecoverySignerRef ||
		c.ConsumptionSignerRef == c.CheckpointSignerRef || c.ConsumptionSignerRef == c.OpeningVerifier.issuerRef || c.ConsumptionSignerRef == c.CancelVerifier.issuerRef ||
		c.ConsumptionSignerSHA256 == c.RecoverySignerSHA256 || c.ConsumptionSignerSHA256 == shaBytes(c.CheckpointSigner) ||
		c.ConsumptionSignerSHA256 == shaBytes(c.OpeningVerifier.publicKey) || c.ConsumptionSignerSHA256 == shaBytes(c.CancelVerifier.publicKey) || len(c.HistoricalGrantPins) > 64 {
		return c, false
	}
	pins := append([]HistoricalBotGrantPinV1(nil), c.HistoricalGrantPins...)
	seen := map[string]bool{
		digest([]any{"OPEN", c.OpeningVerifier.issuerRef, c.OpeningVerifier.keyRef}): true,
		digest([]any{"CANCEL", c.CancelVerifier.issuerRef, c.CancelVerifier.keyRef}): true,
	}
	keyRole := map[string]string{shaBytes(c.OpeningVerifier.publicKey): "OPEN", shaBytes(c.CancelVerifier.publicKey): "CANCEL"}
	for i, p := range pins {
		if len(p.PublicKey) != 32 {
			return c, false
		}
		p.PublicKey = bytes.Clone(p.PublicKey)
		id := digest([]any{p.Kind, p.IssuerRef, p.KeyRef})
		keyHash := shaBytes(p.PublicKey)
		if seen[id] || (p.Kind != "OPEN" && p.Kind != "CANCEL") || !identifier(p.IssuerRef) || !identifier(p.KeyRef) || bytes.Equal(p.PublicKey, make([]byte, 32)) ||
			p.IssuerRef == c.ConsumptionSignerRef || p.IssuerRef == c.RecoverySignerRef || p.IssuerRef == c.CheckpointSignerRef ||
			(keyRole[keyHash] != "" && keyRole[keyHash] != p.Kind) ||
			keyHash == c.ConsumptionSignerSHA256 || keyHash == c.RecoverySignerSHA256 || bytes.Equal(p.PublicKey, c.CheckpointSigner) ||
			(p.Kind == "OPEN" && bytes.Equal(p.PublicKey, c.CancelVerifier.publicKey)) || (p.Kind == "CANCEL" && bytes.Equal(p.PublicKey, c.OpeningVerifier.publicKey)) {
			return c, false
		}
		seen[id] = true
		keyRole[keyHash] = p.Kind
		pins[i] = p
	}
	c.HistoricalGrantPins = pins
	return c, true
}
func (c *NativeBotCoordinatorV3) grantPinMatches(kind string, p w.BotConsumptionRecoveryPinV1) bool {
	if kind == "OPEN" && p.GrantIssuerRef == c.cfg.OpeningVerifier.issuerRef && p.GrantKeyRef == c.cfg.OpeningVerifier.keyRef && bytes.Equal(p.GrantKey, c.cfg.OpeningVerifier.publicKey) {
		return true
	}
	if kind == "CANCEL" && p.GrantIssuerRef == c.cfg.CancelVerifier.issuerRef && p.GrantKeyRef == c.cfg.CancelVerifier.keyRef && bytes.Equal(p.GrantKey, c.cfg.CancelVerifier.publicKey) {
		return true
	}
	for _, x := range c.cfg.HistoricalGrantPins {
		if x.Kind == kind && x.IssuerRef == p.GrantIssuerRef && x.KeyRef == p.GrantKeyRef && bytes.Equal(x.PublicKey, p.GrantKey) {
			return true
		}
	}
	return false
}
func observedNativeOriginal(direct, consumption string) string {
	if direct != "" {
		return direct
	}
	return consumption
}

type ProtectedBotConsumptionObservationV1 struct {
	Dispatch                                                     NativeDispatchV3
	Pin                                                          w.BotConsumptionRecoveryPinV1
	Reader, Manifest, Signature, Checkpoint, CheckpointSignature []byte
	Original                                                     w.AtomicV3SignedObservationReply
}
type NativeConsumptionEvidenceV1 struct {
	d             NativeDispatchV3
	pin           w.BotConsumptionRecoveryPinV1
	in            w.BotConsumptionInputsV1
	manifest, sig []byte
}

func (c *NativeBotCoordinatorV3) SnapshotConsumption(o ProtectedBotConsumptionObservationV1) (NativeConsumptionEvidenceV1, error) {
	var z NativeConsumptionEvidenceV1
	p, d := o.Pin, o.Dispatch
	if c == nil || !c.cfg.Enabled || !validDigest(c.cfg.ConsumptionSignerSHA256) ||
		len(p.ConsumptionKey) != 32 || len(p.GrantKey) != 32 || len(p.CheckpointKey) != 32 || len(p.Current.RecoverySigner) != 32 ||
		len(o.Reader) == 0 || len(o.Reader) > 16384 || len(o.Manifest) == 0 || len(o.Manifest) > 8192 || len(o.Signature) != 64 ||
		len(o.Checkpoint) == 0 || len(o.Checkpoint) > 8192 || len(o.CheckpointSignature) != 64 || len(o.Original.Reader) == 0 || len(o.Original.Reader) > 3<<20 ||
		len(o.Original.Manifest) == 0 || len(o.Original.Manifest) > 8192 || len(o.Original.Signature) != 64 {
		return z, ErrConflict
	}
	// Snapshot all caller-owned keys and raw bytes before identity checks or
	// a possible row lock; compare and verify precisely those copies.
	p.ConsumptionKey = bytes.Clone(p.ConsumptionKey)
	p.GrantKey = bytes.Clone(p.GrantKey)
	p.CheckpointKey = bytes.Clone(p.CheckpointKey)
	p.Current.RecoverySigner = bytes.Clone(p.Current.RecoverySigner)
	if p.ConsumptionSignerRef != c.cfg.ConsumptionSignerRef || p.ReaderApprovalRef != c.cfg.ConsumptionReaderApprovalRef || shaBytes(p.ConsumptionKey) != c.cfg.ConsumptionSignerSHA256 ||
		p.Current.RecoverySignerRef != c.cfg.RecoverySignerRef || shaBytes(p.Current.RecoverySigner) != c.cfg.RecoverySignerSHA256 ||
		p.Current.CheckpointSignerRef != c.cfg.CheckpointSignerRef || !bytes.Equal(p.CheckpointKey, c.cfg.CheckpointSigner) ||
		p.BotID != c.cfg.BotID || p.OwnerID != c.cfg.OwnerID || p.SpecSHA256 != c.cfg.SpecSHA256 ||
		p.Current.ReleaseRef != c.cfg.ReleaseRef || p.Current.ReleaseEpoch != c.cfg.ReleaseEpoch || p.Current.Symbol != c.cfg.Symbol ||
		d.botID != p.BotID || d.owner != p.OwnerID || d.specSHA != p.SpecSHA256 || d.symbol != p.Current.Symbol || d.release != p.Current.ReleaseRef || d.epoch != p.Current.ReleaseEpoch {
		return z, ErrConflict
	}
	var kind string
	var grant, sig []byte
	switch d.path {
	case w.AtomicV3BotOpenPath:
		kind = "OPEN"
		grant, sig = d.open.grant, d.open.signature
	case w.AtomicV3BotCancelPath:
		kind = "CANCEL"
		grant, sig = d.cancel.grant, d.cancel.signature
	default:
		return z, ErrConflict
	}
	if !c.grantPinMatches(kind, p) || len(d.plan) == 0 || len(d.plan) > 128<<10 || len(grant) == 0 || len(grant) > 8192 || len(sig) != 64 {
		return z, ErrConflict
	}
	in := w.BotConsumptionInputsV1{Kind: kind, Plan: bytes.Clone(d.plan), Grant: bytes.Clone(grant), GrantSignature: bytes.Clone(sig), Reader: bytes.Clone(o.Reader),
		Checkpoint: bytes.Clone(o.Checkpoint), CheckpointSignature: bytes.Clone(o.CheckpointSignature), Original: w.AtomicV3SignedObservationReply{
			Reader: bytes.Clone(o.Original.Reader), Manifest: bytes.Clone(o.Original.Manifest), Signature: bytes.Clone(o.Original.Signature)}}
	return NativeConsumptionEvidenceV1{d: d, pin: p, in: in, manifest: bytes.Clone(o.Manifest), sig: bytes.Clone(o.Signature)}, nil
}

// A separately signed positive global consumption proof can restore the
// exact original after lost direct ACK. It is NOT a direct response and
// is stored in a distinct marker. Absence, stale proof, conflicting
// caller shape or uncertain native effect never authorizes a retry.
func RecordNativeConsumptionV1(b *models.Bot, j ModeJournalV3, index int, s NativeConsumptionEvidenceV1, now time.Time) (ModeJournalV3, error) {
	if j.Validate(b) != nil || index < 0 || index >= len(j.Entries) || s.pin.LocalPlanSHA256 != j.PlanID {
		return ModeJournalV3{}, ErrConflict
	}
	d := s.d
	e := j.Entries[index]
	v, err := w.VerifyBotConsumptionRecoveryV1(s.pin, s.in, s.manifest, s.sig, now.Unix())
	if err != nil {
		return ModeJournalV3{}, ErrUnknown
	}
	raw, ok := v.Original()
	if !ok {
		return ModeJournalV3{}, ErrUnknown
	}
	r, ok := v.Reader()
	if !ok || r.OrderID != e.OrderID || r.ClientID != e.ClientID || r.BotID != j.Plan.BotID || r.OwnerID != j.Plan.Owner ||
		r.BotSpecSHA256 != j.Plan.SpecSHA || r.BotPlanID != j.PlanID {
		return ModeJournalV3{}, ErrConflict
	}
	h := digest([]any{"bitdx-native-bot-global-consumption-v1", shaBytes(s.in.Reader), shaBytes(s.manifest), shaBytes(s.sig)})
	recovery := digest([]any{"bitdx-futures-bot-current-native-recovery-v3", shaBytes(s.in.Original.Manifest), shaBytes(s.in.Original.Signature), shaBytes(s.in.Original.Reader)})
	var n ModeJournalV3
	switch d.path {
	case w.AtomicV3BotOpenPath:
		if e.OpeningDispatchSHA == "" || e.OpeningDispatchSHA != d.sha || e.NativePlanSHA != r.PlanSHA256 || e.OpeningGrantSHA != r.GrantEvidenceSHA256 {
			return ModeJournalV3{}, ErrConflict
		}
		if e.OpeningConsumptionSHA != "" {
			if e.OpeningConsumptionSHA == h {
				return j, nil
			}
			return ModeJournalV3{}, ErrConflict
		}
		n, err = ObserveModeV3Snapshot(b, j, index, ModeEvidenceV3{plan: d.plan, outcome: raw})
		if err != nil {
			return ModeJournalV3{}, err
		}
		n.Entries = append([]ModeEntryV3(nil), n.Entries...)
		n.Entries[index].OpeningConsumptionSHA = h
		p, err := w.DecodeOwnerModePlanV3(d.plan)
		if err != nil {
			return ModeJournalV3{}, ErrConflict
		}
		o, err := w.DecodeOwnerModeOutcomeV3(raw, p)
		if err != nil {
			return ModeJournalV3{}, ErrConflict
		}
		if v.ImmediateCurrentImage() && o.Outcome == "COMMITTED" && e.OpeningRecoverySHA == "" {
			n.Entries[index].OpeningRecoverySHA = recovery
			n.Revision++
		}
	case w.AtomicV3BotCancelPath:
		if e.CancelDispatchSHA == "" || e.CancelDispatchSHA != d.sha || e.NativeExitPlanSHA != r.PlanSHA256 || e.CancelGrantSHA != r.GrantEvidenceSHA256 ||
			e.NativePlanSHA != r.OpeningPlanSHA256 || e.OpeningGrantSHA != r.OpeningGrantSHA256 || e.NativeOutcomeSHA != r.OpeningOutcomeSHA256 {
			return ModeJournalV3{}, ErrConflict
		}
		if e.CancelConsumptionSHA != "" {
			if e.CancelConsumptionSHA == h {
				return j, nil
			}
			return ModeJournalV3{}, ErrConflict
		}
		n, err = ObserveModeCancelReceiptV1(b, j, index, CancelReceiptEvidenceV1{plan: d.plan, receipt: raw})
		if err != nil {
			return ModeJournalV3{}, err
		}
		n.Entries = append([]ModeEntryV3(nil), n.Entries...)
		n.Entries[index].CancelConsumptionSHA = h
		if v.ImmediateCurrentImage() && e.CancelRecoverySHA == "" {
			n.Entries[index].CancelRecoverySHA = recovery
			n.Revision++
		}
	default:
		return ModeJournalV3{}, ErrConflict
	}
	n.Revision++
	if n.Validate(b) != nil {
		return ModeJournalV3{}, ErrConflict
	}
	return n, nil
}

type NativeConsumptionStoreV1 interface {
	RecordFuturesNativeConsumptionV1(context.Context, string, string, string, int64, int, NativeConsumptionEvidenceV1) (ModeJournalV3, error)
}

func (c *NativeBotCoordinatorV3) RecoverConsumed(ctx context.Context, j ModeJournalV3, index int, o ProtectedBotConsumptionObservationV1) (ModeJournalV3, error) {
	if ctx == nil || ctx.Err() != nil || c == nil || j.Plan.BotID != c.cfg.BotID || j.Plan.Owner != c.cfg.OwnerID || j.Plan.SpecSHA != c.cfg.SpecSHA256 {
		return ModeJournalV3{}, ErrConflict
	}
	s, e := c.SnapshotConsumption(o)
	if e != nil {
		return ModeJournalV3{}, e
	}
	cs, ok := c.store.(NativeConsumptionStoreV1)
	if !ok || ctx.Err() != nil {
		return ModeJournalV3{}, ErrConflict
	}
	return cs.RecordFuturesNativeConsumptionV1(ctx, j.Plan.BotID, j.Plan.Owner, j.PlanID, j.Revision, index, s)
}

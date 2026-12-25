package futuresv2wire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"math"
)

const BotConsumptionRecoveryDomainV1 = "BITDX_FUTURES_V3_BOT_CONSUMPTION_RECOVERY_V1\n"

// Separately provisioned protected pins, never chosen from reader output.
// The historical original grant key must be independently retained if rotated.
// The recovery and consumption signatures establish separate evidence, not
// a new executor, writer lease, owner/maker consent or ongoing authority.
type BotConsumptionRecoveryPinV1 struct {
	Current                                                        OwnerModeRecoveryPinV3
	ReaderApprovalRef, BotID, OwnerID, SpecSHA256, LocalPlanSHA256 string
	GrantIssuerRef, GrantKeyRef                                    string
	GrantKey                                                       ed25519.PublicKey
	CheckpointKey                                                  ed25519.PublicKey
	ConsumptionSignerRef                                           string
	ConsumptionKey                                                 ed25519.PublicKey
}

type BotConsumptionLookupV1 struct {
	Kind, ReaderApprovalRef, BotID, OwnerID, SpecSHA256, LocalPlanSHA256, IssuerRef, Nonce, GrantRef, PlanSHA256, GrantEvidenceSHA256 string
}

func (l BotConsumptionLookupV1) Valid() bool {
	return (l.Kind == "OPEN" || l.Kind == "CANCEL") && ownerModeIDsV3(l.ReaderApprovalRef, l.BotID, l.OwnerID, l.IssuerRef, l.Nonce, l.GrantRef) &&
		ownerModeDigestsV3(l.SpecSHA256, l.LocalPlanSHA256, l.PlanSHA256, l.GrantEvidenceSHA256)
}

type BotConsumptionReaderV1 struct {
	Version               int    `json:"version"`
	GrantKind             string `json:"grantKind"`
	ReaderApprovalRef     string `json:"readerApprovalRef"`
	ReleaseRef            string `json:"releaseRef"`
	ReleaseEpoch          int64  `json:"releaseEpoch"`
	Symbol                string `json:"symbol"`
	WriterID              string `json:"writerId"`
	WriterGeneration      int64  `json:"writerGeneration"`
	LeaseSHA256           string `json:"leaseSha256"`
	BotID                 string `json:"botId"`
	OwnerID               string `json:"ownerId"`
	BotSpecSHA256         string `json:"botSpecSha256"`
	BotPlanID             string `json:"botPlanId"`
	ClientID              string `json:"clientId"`
	OrderID               string `json:"orderId"`
	ActionKey             string `json:"actionKey"`
	IssuerRef             string `json:"issuerRef"`
	IssuerKeyRef          string `json:"issuerKeyRef"`
	IssuerKeySHA256       string `json:"issuerKeySha256"`
	GrantRef              string `json:"grantRef"`
	Nonce                 string `json:"nonce"`
	GrantEvidenceSHA256   string `json:"grantEvidenceSha256"`
	PlanSHA256            string `json:"planSha256"`
	OutcomeSHA256         string `json:"outcomeSha256"`
	NativeTxSHA256        string `json:"nativeTxSha256"`
	OpeningPlanSHA256     string `json:"openingPlanSha256"`
	OpeningGrantSHA256    string `json:"openingGrantSha256"`
	OpeningOutcomeSHA256  string `json:"openingOutcomeSha256"`
	PreSourceSequence     int64  `json:"preSourceSequence"`
	PreBookSequence       int64  `json:"preBookSequence"`
	PreSourceSHA256       string `json:"preSourceSha256"`
	PreBookSHA256         string `json:"preBookSha256"`
	PostSourceSequence    int64  `json:"postSourceSequence"`
	PostBookSequence      int64  `json:"postBookSequence"`
	PostSourceSHA256      string `json:"postSourceSha256"`
	PostBookSHA256        string `json:"postBookSha256"`
	CurrentSourceSequence int64  `json:"currentSourceSequence"`
	CurrentBookSequence   int64  `json:"currentBookSequence"`
	CurrentSourceSHA256   string `json:"currentSourceSha256"`
	CurrentBookSHA256     string `json:"currentBookSha256"`
}

func DecodeBotConsumptionReaderV1(raw []byte) (BotConsumptionReaderV1, error) {
	var r BotConsumptionReaderV1
	if len(raw) == 0 || len(raw) > 16384 || !ownerModeReadObjectV3(raw, &r, "version", "grantKind", "readerApprovalRef", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "leaseSha256",
		"botId", "ownerId", "botSpecSha256", "botPlanId", "clientId", "orderId", "actionKey", "issuerRef", "issuerKeyRef", "issuerKeySha256", "grantRef", "nonce", "grantEvidenceSha256",
		"planSha256", "outcomeSha256", "nativeTxSha256", "openingPlanSha256", "openingGrantSha256", "openingOutcomeSha256", "preSourceSequence", "preBookSequence", "preSourceSha256", "preBookSha256",
		"postSourceSequence", "postBookSequence", "postSourceSha256", "postBookSha256", "currentSourceSequence", "currentBookSequence", "currentSourceSha256", "currentBookSha256") ||
		r.Version != 1 || !r.Lookup().Valid() || !ownerModeIDsV3(r.ReleaseRef, r.WriterID, r.ClientID, r.OrderID, r.IssuerKeyRef) || !atomicV3ExitID(r.ActionKey) ||
		!ownerModeStockV3(r.Symbol) || r.ReleaseEpoch < 1 || r.WriterGeneration < 1 || r.OrderID != OwnerModeOrderIDV3(r.Symbol, r.ReleaseRef, r.OwnerID, r.ClientID) ||
		!ownerModeDigestsV3(r.LeaseSHA256, r.OutcomeSHA256, r.NativeTxSHA256, r.IssuerKeySHA256, r.PreSourceSHA256, r.PreBookSHA256, r.PostSourceSHA256, r.PostBookSHA256, r.CurrentSourceSHA256, r.CurrentBookSHA256) ||
		r.PreSourceSequence < 1 || r.PreBookSequence < 1 || r.PreSourceSequence == math.MaxInt64 || r.PostSourceSequence != r.PreSourceSequence+1 ||
		(r.PostBookSequence != r.PreBookSequence && (r.PreBookSequence == math.MaxInt64 || r.PostBookSequence != r.PreBookSequence+1)) ||
		r.CurrentSourceSequence < r.PostSourceSequence || r.CurrentBookSequence < r.PostBookSequence ||
		(r.GrantKind == "OPEN" && (r.OpeningPlanSHA256 != "" || r.OpeningGrantSHA256 != "" || r.OpeningOutcomeSHA256 != "")) ||
		(r.GrantKind == "CANCEL" && !ownerModeDigestsV3(r.OpeningPlanSHA256, r.OpeningGrantSHA256, r.OpeningOutcomeSHA256)) {
		return BotConsumptionReaderV1{}, ErrOwnerModeInvalidV3
	}
	return r, nil
}
func (r BotConsumptionReaderV1) Lookup() BotConsumptionLookupV1 {
	return BotConsumptionLookupV1{r.GrantKind, r.ReaderApprovalRef, r.BotID, r.OwnerID, r.BotSpecSHA256, r.BotPlanID, r.IssuerRef, r.Nonce, r.GrantRef, r.PlanSHA256, r.GrantEvidenceSHA256}
}

// Exact ordered canonical signature input binds the actual positive
// dedicated consumption observation, native original recovery witness and
// current independently signed checkpoint. Nothing signs raw caller data.
type BotConsumptionManifestV1 struct {
	Version                   int    `json:"version"`
	SignerRef                 string `json:"signerRef"`
	ReaderSHA256              string `json:"readerSha256"`
	RecoveryReaderSHA256      string `json:"recoveryReaderSha256"`
	RecoveryManifestSHA256    string `json:"recoveryManifestSha256"`
	RecoverySignatureSHA256   string `json:"recoverySignatureSha256"`
	CheckpointSHA256          string `json:"checkpointSha256"`
	CheckpointSignatureSHA256 string `json:"checkpointSignatureSha256"`
	ObservedUnix              int64  `json:"observedUnix"`
	ExpiresUnix               int64  `json:"expiresUnix"`
}
type BotConsumptionInputsV1 struct {
	Kind                                                                 string
	Plan, Grant, GrantSignature, Reader, Checkpoint, CheckpointSignature []byte
	Original                                                             AtomicV3SignedObservationReply
}
type botConsumptionCheckpointV1 struct {
	Version          int    `json:"version"`
	CheckpointRef    string `json:"checkpointRef"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
	SourceSequence   int64  `json:"sourceSequence"`
	BookSequence     int64  `json:"bookSequence"`
	SourceSHA256     string `json:"sourceSha256"`
	BookSHA256       string `json:"bookSha256"`
	ObservedUnix     int64  `json:"observedUnix"`
	ExpiresUnix      int64  `json:"expiresUnix"`
}

func validBotConsumptionPin(p BotConsumptionRecoveryPinV1) bool {
	if !ownerModeRecoveryPinValidV3(p.Current) || !ownerModeIDsV3(p.ReaderApprovalRef, p.BotID, p.OwnerID, p.GrantIssuerRef, p.GrantKeyRef, p.ConsumptionSignerRef) ||
		!ownerModeDigestsV3(p.SpecSHA256, p.LocalPlanSHA256) || len(p.GrantKey) != ed25519.PublicKeySize || len(p.CheckpointKey) != ed25519.PublicKeySize ||
		len(p.ConsumptionKey) != ed25519.PublicKeySize || ownerModeDigestV3(p.CheckpointKey) != p.Current.CheckpointSignerSHA256 ||
		p.ConsumptionSignerRef == p.Current.RecoverySignerRef || p.ConsumptionSignerRef == p.Current.CheckpointSignerRef || p.ConsumptionSignerRef == p.GrantIssuerRef {
		return false
	}
	ks := []ed25519.PublicKey{p.GrantKey, p.CheckpointKey, p.ConsumptionKey, p.Current.RecoverySigner}
	for i, k := range ks {
		if bytes.Equal(k, make([]byte, ed25519.PublicKeySize)) {
			return false
		}
		for j := 0; j < i; j++ {
			if bytes.Equal(k, ks[j]) {
				return false
			}
		}
	}
	return true
}
func snapshotBotConsumption(p BotConsumptionRecoveryPinV1, in BotConsumptionInputsV1) (BotConsumptionRecoveryPinV1, BotConsumptionInputsV1, bool) {
	if len(p.GrantKey) != 32 || len(p.CheckpointKey) != 32 || len(p.ConsumptionKey) != 32 || len(p.Current.RecoverySigner) != 32 ||
		len(in.Plan) == 0 || len(in.Plan) > 128<<10 || len(in.Grant) == 0 || len(in.Grant) > 8192 || len(in.GrantSignature) != 64 ||
		len(in.Reader) == 0 || len(in.Reader) > 16384 || len(in.Checkpoint) == 0 || len(in.Checkpoint) > 8192 || len(in.CheckpointSignature) != 64 ||
		len(in.Original.Reader) == 0 || len(in.Original.Reader) > 3<<20 || len(in.Original.Manifest) == 0 || len(in.Original.Manifest) > 8192 || len(in.Original.Signature) != 64 {
		return p, BotConsumptionInputsV1{}, false
	}
	p.GrantKey = bytes.Clone(p.GrantKey)
	p.CheckpointKey = bytes.Clone(p.CheckpointKey)
	p.ConsumptionKey = bytes.Clone(p.ConsumptionKey)
	p.Current.RecoverySigner = bytes.Clone(p.Current.RecoverySigner)
	in.Plan = bytes.Clone(in.Plan)
	in.Grant = bytes.Clone(in.Grant)
	in.GrantSignature = bytes.Clone(in.GrantSignature)
	in.Reader = bytes.Clone(in.Reader)
	in.Checkpoint = bytes.Clone(in.Checkpoint)
	in.CheckpointSignature = bytes.Clone(in.CheckpointSignature)
	in.Original.Reader = bytes.Clone(in.Original.Reader)
	in.Original.Manifest = bytes.Clone(in.Original.Manifest)
	in.Original.Signature = bytes.Clone(in.Original.Signature)
	return p, in, validBotConsumptionPin(p)
}

type botConsumptionIdentityV1 struct {
	lookup                                                          BotConsumptionLookupV1
	client, order, action, keyRef, openPlan, openGrant, openOutcome string
}

func botConsumptionGrantV1(p BotConsumptionRecoveryPinV1, in BotConsumptionInputsV1) (botConsumptionIdentityV1, bool) {
	var x botConsumptionIdentityV1
	l := BotConsumptionLookupV1{Kind: in.Kind, ReaderApprovalRef: p.ReaderApprovalRef, BotID: p.BotID, OwnerID: p.OwnerID, SpecSHA256: p.SpecSHA256, LocalPlanSHA256: p.LocalPlanSHA256, IssuerRef: p.GrantIssuerRef, PlanSHA256: ownerModeDigestV3(in.Plan)}
	switch in.Kind {
	case "OPEN":
		q, e := DecodeOwnerModePlanV3(in.Plan)
		if e != nil || q.Intent.ReduceOnly {
			return x, false
		}
		g, e := DecodeOpeningGrantV1(in.Grant)
		if e != nil || g.BotID != p.BotID || g.OwnerID != p.OwnerID || g.BotSpecSHA256 != p.SpecSHA256 || g.BotPlanID != p.LocalPlanSHA256 ||
			g.IssuerRef != p.GrantIssuerRef || g.IssuerKeyRef != p.GrantKeyRef || g.PlanSHA256 != l.PlanSHA256 || g.IntentSHA256 != q.IntentSHA256 ||
			g.ClientID != q.Intent.ClientID || g.OrderID != q.Intent.OrderID || g.OwnerID != q.Intent.OwnerID ||
			g.Symbol != q.Intent.Symbol || g.ReleaseRef != q.Intent.ReleaseRef || g.ReleaseEpoch != q.Intent.ReleaseEpoch ||
			g.Symbol != p.Current.Symbol || g.ReleaseRef != p.Current.ReleaseRef || g.ReleaseEpoch != p.Current.ReleaseEpoch {
			return x, false
		}
		msg := append([]byte(OpeningGrantDomainV1), in.Grant...)
		if !ed25519.Verify(p.GrantKey, msg, in.GrantSignature) {
			return x, false
		}
		l.GrantEvidenceSHA256 = ownerModeDigestV3(append(msg, in.GrantSignature...))
		l.Nonce = g.Nonce
		l.GrantRef = g.GrantRef
		x.client = g.ClientID
		x.order = g.OrderID
		x.action = q.PlanRef
		x.keyRef = g.IssuerKeyRef
	case "CANCEL":
		q, e := DecodeAtomicV3CancelPlan(in.Plan)
		if e != nil || q.Kind != "CANCEL" {
			return x, false
		}
		g, e := DecodeCancelGrantV1(in.Grant)
		if e != nil || g.BotID != p.BotID || g.OwnerID != p.OwnerID || g.BotSpecSHA256 != p.SpecSHA256 || g.BotPlanID != p.LocalPlanSHA256 ||
			g.IssuerRef != p.GrantIssuerRef || g.IssuerKeyRef != p.GrantKeyRef || g.ExitPlanSHA256 != l.PlanSHA256 ||
			g.ExitActionRef != q.ActionRef || g.ExitEffectID != q.EffectID || g.OwnerID != q.First.OwnerID || g.OrderID != q.First.OrderID ||
			g.Symbol != q.Symbol || g.ReleaseRef != q.ReleaseRef || g.ReleaseEpoch != q.ReleaseEpoch ||
			g.Symbol != p.Current.Symbol || g.ReleaseRef != p.Current.ReleaseRef || g.ReleaseEpoch != p.Current.ReleaseEpoch {
			return x, false
		}
		msg := append([]byte(CancelGrantDomainV1), in.Grant...)
		if !ed25519.Verify(p.GrantKey, msg, in.GrantSignature) {
			return x, false
		}
		l.GrantEvidenceSHA256 = ownerModeDigestV3(append(msg, in.GrantSignature...))
		l.Nonce = g.Nonce
		l.GrantRef = g.GrantRef
		x.client = g.ClientID
		x.order = g.OrderID
		x.action = q.ActionRef
		x.keyRef = g.IssuerKeyRef
		x.openPlan = g.OpeningPlanSHA256
		x.openGrant = g.OpeningGrantSHA256
		x.openOutcome = g.OpeningOutcomeSHA256
	default:
		return x, false
	}
	x.lookup = l
	return x, l.Valid()
}

// Historical grant signatures are checked against separately retained actual
// issuer key, not current grant expiry (this is read-only, never execution).
func BotConsumptionLookupForV1(p BotConsumptionRecoveryPinV1, kind string, plan, grant, sig []byte) (BotConsumptionLookupV1, error) {
	if len(plan) == 0 || len(plan) > 128<<10 || len(grant) == 0 || len(grant) > 8192 || len(sig) != 64 || len(p.GrantKey) != 32 {
		return BotConsumptionLookupV1{}, ErrOwnerModeInvalidV3
	}
	p.GrantKey = bytes.Clone(p.GrantKey)
	x, ok := botConsumptionGrantV1(p, BotConsumptionInputsV1{Kind: kind, Plan: bytes.Clone(plan), Grant: bytes.Clone(grant), GrantSignature: bytes.Clone(sig)})
	if !ok {
		return BotConsumptionLookupV1{}, ErrOwnerModeInvalidV3
	}
	return x.lookup, nil
}

type VerifiedBotConsumptionV1 struct {
	reader   BotConsumptionReaderV1
	original []byte
	current  bool
}

func (v VerifiedBotConsumptionV1) Original() ([]byte, bool) {
	if len(v.original) == 0 {
		return nil, false
	}
	return bytes.Clone(v.original), true
}
func (v VerifiedBotConsumptionV1) Reader() (BotConsumptionReaderV1, bool) {
	return v.reader, len(v.original) > 0
}

// No worker/terminal authority is conferred by this proof; it only tells
// whether the exact verified original recovery image still matches current.
func (v VerifiedBotConsumptionV1) ImmediateCurrentImage() bool {
	return len(v.original) > 0 && v.current
}

func verifyBotConsumptionInputsV1(p BotConsumptionRecoveryPinV1, in BotConsumptionInputsV1, now int64) (VerifiedBotConsumptionV1, int64, error) {
	var z VerifiedBotConsumptionV1
	fail := ErrOwnerModeInvalidV3
	if now < 1 || now >= p.Current.ExpiresUnix {
		return z, 0, fail
	}
	var cp botConsumptionCheckpointV1
	h := p.Current
	if !ownerModeDecodeV3(in.Checkpoint, &cp, 8192) || !ed25519.Verify(p.CheckpointKey, append([]byte("BITDX_FUTURES_V3_CHECKPOINT_V1\n"), in.Checkpoint...), in.CheckpointSignature) ||
		cp.Version != 3 || cp.CheckpointRef != h.CurrentCheckpointRef || cp.ReleaseRef != h.ReleaseRef || cp.ReleaseEpoch != h.ReleaseEpoch || cp.Symbol != h.Symbol ||
		cp.WriterID != h.WriterID || cp.WriterGeneration != h.WriterGeneration || cp.SourceSequence != h.CurrentSourceSequence || cp.BookSequence != h.CurrentBookSequence ||
		cp.SourceSHA256 != h.CurrentSourceSHA256 || cp.BookSHA256 != h.CurrentBookSHA256 || cp.ObservedUnix < 1 || cp.ObservedUnix > now || cp.ExpiresUnix != h.ExpiresUnix || cp.ExpiresUnix <= now {
		return z, 0, fail
	}
	x, ok := botConsumptionGrantV1(p, in)
	if !ok {
		return z, 0, fail
	}
	r, e := DecodeBotConsumptionReaderV1(in.Reader)
	if e != nil || r.Lookup() != x.lookup || r.ClientID != x.client || r.OrderID != x.order || r.ActionKey != x.action ||
		r.IssuerKeyRef != x.keyRef || r.IssuerKeySHA256 != ownerModeDigestV3(p.GrantKey) || r.OpeningPlanSHA256 != x.openPlan ||
		r.OpeningGrantSHA256 != x.openGrant || r.OpeningOutcomeSHA256 != x.openOutcome || r.ReleaseRef != h.ReleaseRef || r.ReleaseEpoch != h.ReleaseEpoch || r.Symbol != h.Symbol ||
		r.WriterID != h.WriterID || r.WriterGeneration != h.WriterGeneration || r.LeaseSHA256 != h.LeaseSHA256 || r.CurrentSourceSequence != h.CurrentSourceSequence ||
		r.CurrentBookSequence != h.CurrentBookSequence || r.CurrentSourceSHA256 != h.CurrentSourceSHA256 || r.CurrentBookSHA256 != h.CurrentBookSHA256 {
		return z, 0, fail
	}
	// Exact signed stock peer recovery also checks original outcome bytes,
	// source/Book images and every relevant opening or CANCEL semantic.
	var original []byte
	var current bool
	var expires int64
	var rr ownerModeRecoveryReadV3
	if json.Unmarshal(in.Original.Reader, &rr) != nil {
		return z, 0, fail
	}
	if r.PlanSHA256 != rr.PlanSHA256 || r.OutcomeSHA256 != rr.OutcomeSHA256 || r.PreSourceSequence != rr.PreSourceSequence || r.PreBookSequence != rr.PreBookSequence ||
		r.PreSourceSHA256 != rr.PreSourceSHA256 || r.PreBookSHA256 != rr.PreBookSHA256 || r.PostSourceSequence != rr.PostSourceSequence || r.PostBookSequence != rr.PostBookSequence ||
		r.PostSourceSHA256 != rr.PostSourceSHA256 || r.PostBookSHA256 != rr.PostBookSHA256 || r.CurrentSourceSequence != rr.CurrentSourceSequence ||
		r.CurrentBookSequence != rr.CurrentBookSequence || r.CurrentSourceSHA256 != rr.CurrentSourceSHA256 || r.CurrentBookSHA256 != rr.CurrentBookSHA256 {
		return z, 0, fail
	}
	if in.Kind == "OPEN" {
		v, e := VerifyOwnerModeRecoveryV3(h, in.Plan, in.Original.Reader, in.Original.Manifest, in.Original.Signature, now)
		if e != nil {
			return z, 0, fail
		}
		original, ok = v.OriginalOutcome()
		if !ok {
			return z, 0, fail
		}
		_, _, current = v.CurrentBook()
		expires, ok = v.ObservationExpiresUnix()
		if !ok {
			return z, 0, fail
		}
	} else {
		v, e := VerifyAtomicV3ExitRecovery(h, in.Plan, in.Original.Reader, in.Original.Manifest, in.Original.Signature, now)
		if e != nil {
			return z, 0, fail
		}
		original, ok = v.OriginalReceipt()
		if !ok {
			return z, 0, fail
		}
		_, _, current = v.CurrentBook()
		expires, ok = v.ObservationExpiresUnix()
		if !ok {
			return z, 0, fail
		}
	}
	if ownerModeDigestV3(original) != r.OutcomeSHA256 || expires <= now {
		return z, 0, fail
	}
	return VerifiedBotConsumptionV1{r, original, current}, expires, nil
}
func buildBotConsumptionManifestV1(p BotConsumptionRecoveryPinV1, in BotConsumptionInputsV1, now, expires int64) BotConsumptionManifestV1 {
	return BotConsumptionManifestV1{1, p.ConsumptionSignerRef, ownerModeDigestV3(in.Reader), ownerModeDigestV3(in.Original.Reader),
		ownerModeDigestV3(in.Original.Manifest), ownerModeDigestV3(in.Original.Signature), ownerModeDigestV3(in.Checkpoint), ownerModeDigestV3(in.CheckpointSignature), now, expires}
}

// Construct only an unsigned canonical candidate after all substantive
// independent stock proofs validate. Only the distinct protected signer
// with its own exact current dedicated reads may sign it.
func PrepareBotConsumptionManifestV1(p BotConsumptionRecoveryPinV1, in BotConsumptionInputsV1, now int64) ([]byte, error) {
	p, in, ok := snapshotBotConsumption(p, in)
	if !ok {
		return nil, ErrOwnerModeInvalidV3
	}
	_, exp, e := verifyBotConsumptionInputsV1(p, in, now)
	if e != nil {
		return nil, e
	}
	if exp > p.Current.ExpiresUnix {
		exp = p.Current.ExpiresUnix
	}
	if now > math.MaxInt64-5 {
		return nil, ErrOwnerModeInvalidV3
	}
	if exp > now+5 {
		exp = now + 5
	}
	return json.Marshal(buildBotConsumptionManifestV1(p, in, now, exp))
}
func VerifyBotConsumptionRecoveryV1(p BotConsumptionRecoveryPinV1, in BotConsumptionInputsV1, manifest, sig []byte, now int64) (VerifiedBotConsumptionV1, error) {
	var z VerifiedBotConsumptionV1
	if len(manifest) == 0 || len(manifest) > 8192 || len(sig) != 64 {
		return z, ErrOwnerModeInvalidV3
	}
	manifest = bytes.Clone(manifest)
	sig = bytes.Clone(sig)
	p, in, ok := snapshotBotConsumption(p, in)
	if !ok {
		return z, ErrOwnerModeInvalidV3
	}
	var m BotConsumptionManifestV1
	if !ownerModeDecodeV3(manifest, &m, 8192) || !ed25519.Verify(p.ConsumptionKey, append([]byte(BotConsumptionRecoveryDomainV1), manifest...), sig) ||
		m.ObservedUnix < 1 || m.ObservedUnix > now || m.ExpiresUnix <= now || m.ExpiresUnix > p.Current.ExpiresUnix ||
		m.ExpiresUnix-m.ObservedUnix > 5 || m != buildBotConsumptionManifestV1(p, in, m.ObservedUnix, m.ExpiresUnix) {
		return z, ErrOwnerModeInvalidV3
	}
	v, exp, e := verifyBotConsumptionInputsV1(p, in, m.ObservedUnix)
	if e != nil || m.ExpiresUnix > exp {
		return z, ErrOwnerModeInvalidV3
	}
	return v, nil
}

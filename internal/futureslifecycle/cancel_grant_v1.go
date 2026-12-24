package futureslifecycle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"strings"
	"time"

	"github.com/dex/bots/internal/futuresv2wire"
	"github.com/dex/bots/internal/models"
)

const (
	CancelGrantDomainV1     = "BITDX_FUTURES_V3_BOT_CANCEL_GRANT_V1\n"
	CancelGrantPurposeV1    = "V3_CANCEL"
	CancelGrantIssuerRoleV1 = "BOT_CANCEL_GRANT_ISSUER_V1"
	maxCancelGrantBytesV1   = 8192
)

// CancelGrantV1 is a separately signed additional bot CANCEL grant, not
// an opening grant or native owner/exit consent. The ordered canonical
// fields bind the original opening evidence and exact current exit plan.
// The receipt digest cannot be predicted in this pre-execution grant.
type CancelGrantV1 struct {
	Version              int    `json:"version"`
	Purpose              string `json:"purpose"`
	GrantRef             string `json:"grantRef"`
	Nonce                string `json:"nonce"`
	IssuerRef            string `json:"issuerRef"`
	IssuerKeyRef         string `json:"issuerKeyRef"`
	IssuerRole           string `json:"issuerRole"`
	BotID                string `json:"botId"`
	OwnerID              string `json:"ownerId"`
	BotSpecSHA256        string `json:"botSpecSha256"`
	BotPlanID            string `json:"botPlanId"`
	ClientID             string `json:"clientId"`
	OrderID              string `json:"orderId"`
	Symbol               string `json:"symbol"`
	ReleaseRef           string `json:"releaseRef"`
	ReleaseEpoch         int64  `json:"releaseEpoch"`
	OpeningIntentSHA256  string `json:"openingIntentSha256"`
	OpeningPlanSHA256    string `json:"openingPlanSha256"`
	OpeningGrantSHA256   string `json:"openingGrantSha256"`
	OpeningOutcomeSHA256 string `json:"openingOutcomeSha256"`
	ExitActionRef        string `json:"exitActionRef"`
	ExitEffectID         string `json:"exitEffectId"`
	ExitPlanSHA256       string `json:"exitPlanSha256"`
	ExpectedOrderVersion int64  `json:"expectedOrderVersion"`
	RemainingQtyRaw      int64  `json:"remainingQtyRaw"`
	RemainingRiskRaw     int64  `json:"remainingRiskRaw"`
	RemainingFeeRaw      int64  `json:"remainingFeeRaw"`
	WriterID             string `json:"writerId"`
	WriterGeneration     int64  `json:"writerGeneration"`
	WriterLeaseSHA256    string `json:"writerLeaseSha256"`
	SourceSHA256         string `json:"sourceSha256"`
	BookSHA256           string `json:"bookSha256"`
	SourceSequence       int64  `json:"sourceSequence"`
	BookSequence         int64  `json:"bookSequence"`
	CheckpointRef        string `json:"checkpointRef"`
	IssuedUnix           int64  `json:"issuedUnix"`
	ExpiresUnix          int64  `json:"expiresUnix"`
}

func (g CancelGrantV1) validEnvelope() bool {
	if g.Version != 1 || g.Purpose != CancelGrantPurposeV1 || g.IssuerRole != CancelGrantIssuerRoleV1 ||
		!ordinaryStockSymbol(g.Symbol) || g.ReleaseEpoch < 1 || g.WriterGeneration < 1 || g.SourceSequence < 1 || g.BookSequence < 1 ||
		g.ExpectedOrderVersion < 1 || g.ExpectedOrderVersion == math.MaxInt64 || g.RemainingQtyRaw < 1 || g.RemainingRiskRaw < 1 ||
		g.RemainingFeeRaw < 0 || g.RemainingFeeRaw > math.MaxInt64-g.RemainingRiskRaw ||
		g.IssuedUnix < 1 || g.ExpiresUnix <= g.IssuedUnix {
		return false
	}
	for _, s := range []string{g.GrantRef, g.Nonce, g.IssuerRef, g.IssuerKeyRef, g.BotID, g.OwnerID, g.ClientID, g.OrderID, g.ReleaseRef,
		g.WriterID, g.CheckpointRef} {
		if !identifier(s) {
			return false
		}
	}
	// Native exit references use the actual 128-character exit ID limit.
	for _, s := range []string{g.ExitActionRef, g.ExitEffectID} {
		if len(s) > 128 || !strings.HasPrefix(s, "exit-") {
			return false
		}
		for _, c := range s {
			if !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:-", c) {
				return false
			}
		}
	}
	for _, s := range []string{g.BotSpecSHA256, g.BotPlanID, g.OpeningIntentSHA256, g.OpeningPlanSHA256, g.OpeningGrantSHA256, g.OpeningOutcomeSHA256,
		g.ExitPlanSHA256, g.WriterLeaseSHA256, g.SourceSHA256, g.BookSHA256} {
		if !validDigest(s) {
			return false
		}
	}
	return g.OrderID == futuresv2wire.OwnerModeOrderIDV3(g.Symbol, g.ReleaseRef, g.OwnerID, g.ClientID)
}

func EncodeCancelGrantV1(g CancelGrantV1) ([]byte, error) {
	if !g.validEnvelope() {
		return nil, ErrConflict
	}
	raw, err := json.Marshal(g)
	if err != nil || len(raw) > maxCancelGrantBytesV1 {
		return nil, ErrConflict
	}
	return raw, nil
}

func DecodeCancelGrantV1(raw []byte) (CancelGrantV1, error) {
	var g CancelGrantV1
	if len(raw) == 0 || len(raw) > maxCancelGrantBytesV1 {
		return g, ErrConflict
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&g) != nil || d.Decode(new(any)) != io.EOF {
		return CancelGrantV1{}, ErrConflict
	}
	canonical, err := EncodeCancelGrantV1(g)
	if err != nil || !bytes.Equal(raw, canonical) {
		return CancelGrantV1{}, ErrConflict
	}
	return g, nil
}

// The fixed role requires separately admitted issuer/key configuration;
// the distinct label/key is not proof of actual independent role custody.
type CancelGrantVerifierV1 struct {
	issuerRef, keyRef string
	publicKey         ed25519.PublicKey
}

func NewCancelGrantVerifierV1(issuerRef, keyRef, role string, key ed25519.PublicKey) (CancelGrantVerifierV1, error) {
	if role != CancelGrantIssuerRoleV1 || !identifier(issuerRef) || !identifier(keyRef) || len(key) != ed25519.PublicKeySize ||
		bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) {
		return CancelGrantVerifierV1{}, ErrConflict
	}
	return CancelGrantVerifierV1{issuerRef: issuerRef, keyRef: keyRef, publicKey: append(ed25519.PublicKey(nil), key...)}, nil
}

// CancelCurrentFenceV1 must come from independently authenticated current
// native source/readback, not an echo of the exit plan or grant. This
// unmounted source compares exact expected fields but cannot establish
// provenance from caller-provided data.
type CancelCurrentFenceV1 struct {
	Symbol, ReleaseRef, WriterID, WriterLeaseSHA256, SourceSHA256, BookSHA256, CheckpointRef string
	ReleaseEpoch, WriterGeneration, SourceSequence, BookSequence                             int64
	OwnerID, OrderID, CustodyRef, CustodySHA256, PolicyRef, PolicySHA256                     string
	OrderVersion, RemainingQtyRaw, RemainingRiskRaw, RemainingFeeRaw, CustodyVersion         int64
	ObservedUnix, ExpiresUnix                                                                int64
}

type CancelGrantSnapshotV1 struct{ grant, signature, openingPlan, openingOutcome, exitPlan []byte }

func SnapshotCancelGrantV1(grant, signature, openingPlan, openingOutcome, exitPlan []byte) (CancelGrantSnapshotV1, error) {
	if len(grant) == 0 || len(grant) > maxCancelGrantBytesV1 || len(signature) != ed25519.SignatureSize ||
		len(openingPlan) == 0 || len(openingPlan) > 128<<10 || len(openingOutcome) == 0 || len(openingOutcome) > 512<<10 ||
		len(exitPlan) == 0 || len(exitPlan) > 16384 {
		return CancelGrantSnapshotV1{}, ErrConflict
	}
	return CancelGrantSnapshotV1{append([]byte(nil), grant...), append([]byte(nil), signature...), append([]byte(nil), openingPlan...),
		append([]byte(nil), openingOutcome...), append([]byte(nil), exitPlan...)}, nil
}

func cancelGrantMessageV1(raw []byte) []byte {
	msg := append([]byte(nil), CancelGrantDomainV1...)
	return append(msg, raw...)
}
func cancelGrantEvidenceSHA256V1(raw, sig []byte) string {
	h := sha256.New()
	_, _ = h.Write(cancelGrantMessageV1(raw))
	_, _ = h.Write(sig)
	return hex.EncodeToString(h.Sum(nil))
}

// Binding this grant adds local signed evidence only. Native global nonce
// CAS and independent owner/exit signatures remain mandatory. No cancel
// dispatch, order modification, release, stop or deletion is authorized.
func BindModeCancelGrantV1(b *models.Bot, j ModeJournalV3, index int, snapshot CancelGrantSnapshotV1, verifier CancelGrantVerifierV1,
	fence CancelCurrentFenceV1, now time.Time) (ModeJournalV3, error) {
	if len(verifier.publicKey) != ed25519.PublicKeySize || len(snapshot.signature) != ed25519.SignatureSize ||
		j.Validate(b) != nil || index < 0 || index >= len(j.Entries) {
		return ModeJournalV3{}, ErrConflict
	}
	e := j.Entries[index]
	if e.OpeningGrantSHA == "" || e.NativeOutcomeSHA == "" || e.NativePlanSHA == "" {
		return ModeJournalV3{}, ErrConflict
	}
	g, err := DecodeCancelGrantV1(snapshot.grant)
	if err != nil || g.IssuerRef != verifier.issuerRef || g.IssuerKeyRef != verifier.keyRef ||
		!ed25519.Verify(verifier.publicKey, cancelGrantMessageV1(snapshot.grant), snapshot.signature) {
		return ModeJournalV3{}, ErrConflict
	}
	open, err := futuresv2wire.DecodeOwnerModePlanV3(snapshot.openingPlan)
	if err != nil || !open.Intent.PostOnly || open.Intent.ReduceOnly || open.Intent.OrderID != e.OrderID ||
		open.Intent.ClientID != e.ClientID || open.Intent.OwnerID != b.UserID || open.Intent.Symbol != b.Symbol ||
		open.Intent.ReleaseRef != j.Plan.ReleaseRef || open.Intent.ReleaseEpoch != j.Plan.ReleaseEpoch ||
		modeSpecDigest(modeIntentSpec(open.Intent)) != j.Plan.RequestSHA[index] ||
		e.NativePlanSHA != shaBytes(snapshot.openingPlan) || e.IntentSHA != open.IntentSHA256 {
		return ModeJournalV3{}, ErrConflict
	}
	outcome, err := futuresv2wire.DecodeOwnerModeOutcomeV3(snapshot.openingOutcome, open)
	if err != nil || outcome.Outcome != "COMMITTED" || outcome.RestingRaw <= 0 || e.NativeOutcomeSHA != shaBytes(snapshot.openingOutcome) {
		return ModeJournalV3{}, ErrConflict
	}
	exit, err := futuresv2wire.DecodeAtomicV3CancelPlan(snapshot.exitPlan)
	if err != nil {
		return ModeJournalV3{}, ErrConflict
	}
	leg := exit.First
	current := now.UTC().Unix()
	if current < 1 || g.IssuedUnix < exit.ObservedUnix || g.ExpiresUnix > exit.ExpiresUnix || current < g.IssuedUnix || current >= g.ExpiresUnix ||
		fence.ObservedUnix < g.IssuedUnix || fence.ObservedUnix > current || fence.ExpiresUnix <= current || !validDigest(fence.WriterLeaseSHA256) {
		return ModeJournalV3{}, ErrConflict
	}
	if g.BotID != b.ID || g.OwnerID != b.UserID || g.BotSpecSHA256 != j.Plan.SpecSHA || g.BotPlanID != j.PlanID ||
		g.ClientID != e.ClientID || g.OrderID != e.OrderID || g.Symbol != j.Plan.Symbol || g.ReleaseRef != j.Plan.ReleaseRef || g.ReleaseEpoch != j.Plan.ReleaseEpoch ||
		g.OpeningIntentSHA256 != e.IntentSHA || g.OpeningPlanSHA256 != e.NativePlanSHA || g.OpeningGrantSHA256 != e.OpeningGrantSHA ||
		g.OpeningOutcomeSHA256 != e.NativeOutcomeSHA || g.ExitPlanSHA256 != shaBytes(snapshot.exitPlan) ||
		g.ExitActionRef != exit.ActionRef || g.ExitEffectID != exit.EffectID ||
		g.Symbol != exit.Symbol || g.ReleaseRef != exit.ReleaseRef || g.ReleaseEpoch != exit.ReleaseEpoch ||
		g.OwnerID != leg.OwnerID || g.OrderID != leg.OrderID || leg.Side != open.Intent.Side || leg.QtyRaw > outcome.RestingRaw ||
		g.ExpectedOrderVersion != leg.Version || g.RemainingQtyRaw != leg.QtyRaw || g.RemainingRiskRaw != leg.RiskRaw || g.RemainingFeeRaw != leg.FeeRaw ||
		g.WriterID != exit.WriterID || g.WriterGeneration != exit.WriterGeneration || g.SourceSHA256 != exit.SourceSHA256 ||
		g.BookSHA256 != exit.BookSHA256 || g.SourceSequence != exit.SourceSequence || g.BookSequence != exit.BookSequence || g.CheckpointRef != exit.CheckpointRef ||
		g.Symbol != fence.Symbol || g.ReleaseRef != fence.ReleaseRef || g.ReleaseEpoch != fence.ReleaseEpoch ||
		g.WriterID != fence.WriterID || g.WriterGeneration != fence.WriterGeneration || g.WriterLeaseSHA256 != fence.WriterLeaseSHA256 ||
		g.SourceSHA256 != fence.SourceSHA256 || g.BookSHA256 != fence.BookSHA256 || g.SourceSequence != fence.SourceSequence ||
		g.BookSequence != fence.BookSequence || g.CheckpointRef != fence.CheckpointRef || g.OwnerID != fence.OwnerID || g.OrderID != fence.OrderID ||
		leg.Version != fence.OrderVersion || leg.QtyRaw != fence.RemainingQtyRaw || leg.RiskRaw != fence.RemainingRiskRaw ||
		leg.FeeRaw != fence.RemainingFeeRaw || leg.CustodyRef != fence.CustodyRef || leg.CustodyVersion != fence.CustodyVersion ||
		leg.CustodySHA256 != fence.CustodySHA256 || leg.PolicyRef != fence.PolicyRef || leg.PolicySHA256 != fence.PolicySHA256 {
		return ModeJournalV3{}, ErrConflict
	}
	grantSHA := cancelGrantEvidenceSHA256V1(snapshot.grant, snapshot.signature)
	// Share the stable issuer uniqueness domain with opening grants;
	// another role or rotated key cannot recycle the same issuer nonce/ref.
	nonceSHA := digest([]any{"bitdx-futures-bot-grant-nonce-v1", g.IssuerRef, g.Nonce})
	refSHA := digest([]any{"bitdx-futures-bot-grant-ref-v1", g.IssuerRef, g.GrantRef})
	if e.CancelGrantSHA != "" {
		if e.CancelGrantSHA != grantSHA || e.CancelGrantNonceSHA != nonceSHA || e.CancelGrantRefSHA != refSHA ||
			e.NativeExitPlanSHA != g.ExitPlanSHA256 {
			return ModeJournalV3{}, ErrConflict
		}
		return j, nil
	}
	for _, prior := range j.Entries {
		if prior.OpeningGrantNonceSHA == nonceSHA || prior.OpeningGrantRefSHA == refSHA ||
			prior.CancelGrantNonceSHA == nonceSHA || prior.CancelGrantRefSHA == refSHA {
			return ModeJournalV3{}, ErrConflict
		}
	}
	next := j
	next.Entries = append([]ModeEntryV3(nil), j.Entries...)
	e.CancelGrantSHA, e.CancelGrantNonceSHA, e.CancelGrantRefSHA, e.NativeExitPlanSHA = grantSHA, nonceSHA, refSHA, g.ExitPlanSHA256
	next.Entries[index] = e
	next.Revision++
	if next.Validate(b) != nil {
		return ModeJournalV3{}, ErrConflict
	}
	return next, nil
}

// Original exit receipt snapshot: native JSONB bytes are retained only by
// the authority. This local journal retains an exact shape digest; it must
// not be interpreted as independently verified current terminal state.
type CancelReceiptEvidenceV1 struct{ plan, receipt []byte }

func SnapshotCancelReceiptV1(plan, receipt []byte) (CancelReceiptEvidenceV1, error) {
	if len(plan) == 0 || len(plan) > 16384 || len(receipt) == 0 || len(receipt) > 8192 {
		return CancelReceiptEvidenceV1{}, ErrConflict
	}
	return CancelReceiptEvidenceV1{append([]byte(nil), plan...), append([]byte(nil), receipt...)}, nil
}
func ObserveModeCancelReceiptV1(b *models.Bot, j ModeJournalV3, index int, snapshot CancelReceiptEvidenceV1) (ModeJournalV3, error) {
	if j.Validate(b) != nil || index < 0 || index >= len(j.Entries) {
		return ModeJournalV3{}, ErrConflict
	}
	e := j.Entries[index]
	if e.CancelGrantSHA == "" || e.NativeExitPlanSHA != shaBytes(snapshot.plan) {
		return ModeJournalV3{}, ErrConflict
	}
	p, err := futuresv2wire.DecodeAtomicV3CancelPlan(snapshot.plan)
	if err != nil || p.First.OwnerID != b.UserID || p.First.OrderID != e.OrderID || p.Symbol != j.Plan.Symbol ||
		p.ReleaseRef != j.Plan.ReleaseRef || p.ReleaseEpoch != j.Plan.ReleaseEpoch {
		return ModeJournalV3{}, ErrConflict
	}
	if _, err := futuresv2wire.DecodeAtomicV3CancelReceipt(snapshot.receipt, snapshot.plan, p); err != nil {
		return ModeJournalV3{}, ErrConflict
	}
	h := shaBytes(snapshot.receipt)
	if e.NativeExitReceiptSHA != "" {
		if e.NativeExitReceiptSHA != h {
			return ModeJournalV3{}, ErrConflict
		}
		return j, nil
	}
	next := j
	next.Entries = append([]ModeEntryV3(nil), j.Entries...)
	e.NativeExitReceiptSHA = h
	next.Entries[index] = e
	next.Revision++
	if next.Validate(b) != nil {
		return ModeJournalV3{}, ErrConflict
	}
	return next, nil
}

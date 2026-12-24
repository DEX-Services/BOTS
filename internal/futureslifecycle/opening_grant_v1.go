package futureslifecycle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"time"

	"github.com/dex/bots/internal/futuresv2wire"
	"github.com/dex/bots/internal/models"
)

const (
	OpeningGrantDomainV1     = "BITDX_FUTURES_V3_BOT_GRANT_V1\n"
	OpeningGrantPurposeV1    = "V3_OPEN_MODE"
	OpeningGrantIssuerRoleV1 = "BOT_GRANT_ISSUER_V1"
	maxOpeningGrantBytesV1   = 8192
)

// OpeningGrantV1 is the agreed additional bot-specific opening grant
// envelope. Its JSON field order is part of the canonical signing contract.
// This is not a replacement for owner/maker consent, actual custody/policy,
// the canonical atomic executor or the independent current source proof.
type OpeningGrantV1 struct {
	Version            int    `json:"version"`
	Purpose            string `json:"purpose"`
	GrantRef           string `json:"grantRef"`
	Nonce              string `json:"nonce"`
	IssuerRef          string `json:"issuerRef"`
	IssuerKeyRef       string `json:"issuerKeyRef"`
	IssuerRole         string `json:"issuerRole"`
	BotID              string `json:"botId"`
	OwnerID            string `json:"ownerId"`
	BotSpecSHA256      string `json:"botSpecSha256"`
	BotPlanID          string `json:"botPlanId"`
	ClientID           string `json:"clientId"`
	OrderID            string `json:"orderId"`
	Symbol             string `json:"symbol"`
	ReleaseRef         string `json:"releaseRef"`
	ReleaseEpoch       int64  `json:"releaseEpoch"`
	WriterID           string `json:"writerId"`
	WriterGeneration   int64  `json:"writerGeneration"`
	WriterLeaseSHA256  string `json:"writerLeaseSha256"`
	SourceHeadSHA256   string `json:"sourceHeadSha256"`
	BookHeadSHA256     string `json:"bookHeadSha256"`
	BookSequence       int64  `json:"bookSequence"`
	CheckpointRef      string `json:"checkpointRef"`
	CheckpointSequence int64  `json:"checkpointSequence"`
	IntentSHA256       string `json:"intentSha256"`
	PlanSHA256         string `json:"planSha256"`
	IssuedUnix         int64  `json:"issuedUnix"`
	ExpiresUnix        int64  `json:"expiresUnix"`
}

func (g OpeningGrantV1) validEnvelope() bool {
	if g.Version != 1 || g.Purpose != OpeningGrantPurposeV1 || g.IssuerRole != OpeningGrantIssuerRoleV1 ||
		!ordinaryStockSymbol(g.Symbol) || g.ReleaseEpoch < 1 || g.WriterGeneration < 1 || g.BookSequence < 1 ||
		g.CheckpointSequence < 1 || g.IssuedUnix < 1 || g.ExpiresUnix <= g.IssuedUnix {
		return false
	}
	for _, s := range []string{g.GrantRef, g.Nonce, g.IssuerRef, g.IssuerKeyRef, g.BotID, g.OwnerID, g.ClientID, g.OrderID, g.ReleaseRef, g.WriterID, g.CheckpointRef} {
		if !identifier(s) {
			return false
		}
	}
	for _, s := range []string{g.BotSpecSHA256, g.BotPlanID, g.WriterLeaseSHA256, g.SourceHeadSHA256, g.BookHeadSHA256, g.IntentSHA256, g.PlanSHA256} {
		if !validDigest(s) {
			return false
		}
	}
	return g.OrderID == futuresv2wire.OwnerModeOrderIDV3(g.Symbol, g.ReleaseRef, g.OwnerID, g.ClientID)
}

func EncodeOpeningGrantV1(g OpeningGrantV1) ([]byte, error) {
	if !g.validEnvelope() {
		return nil, ErrConflict
	}
	raw, err := json.Marshal(g)
	if err != nil || len(raw) > maxOpeningGrantBytesV1 {
		return nil, ErrConflict
	}
	return raw, nil
}

func DecodeOpeningGrantV1(raw []byte) (OpeningGrantV1, error) {
	var g OpeningGrantV1
	if len(raw) == 0 || len(raw) > maxOpeningGrantBytesV1 {
		return g, ErrConflict
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&g) != nil || dec.Decode(new(any)) != io.EOF {
		return OpeningGrantV1{}, ErrConflict
	}
	canonical, err := EncodeOpeningGrantV1(g)
	if err != nil || !bytes.Equal(raw, canonical) {
		return OpeningGrantV1{}, ErrConflict
	}
	return g, nil
}

// OpeningGrantVerifierV1 is configured exclusively from independently
// approved bot-issuer role material. The role label and distinct key alone
// do not establish actual independent custody, provisioning or authority.
// No signing key, issuer implementation, user-gateway token or network
// transport exists here.
type OpeningGrantVerifierV1 struct {
	issuerRef, keyRef string
	publicKey         ed25519.PublicKey
}

func NewOpeningGrantVerifierV1(issuerRef, keyRef, role string, publicKey ed25519.PublicKey) (OpeningGrantVerifierV1, error) {
	if role != OpeningGrantIssuerRoleV1 || !identifier(issuerRef) || !identifier(keyRef) ||
		len(publicKey) != ed25519.PublicKeySize || bytes.Equal(publicKey, make([]byte, ed25519.PublicKeySize)) {
		return OpeningGrantVerifierV1{}, ErrConflict
	}
	return OpeningGrantVerifierV1{issuerRef: issuerRef, keyRef: keyRef, publicKey: append(ed25519.PublicKey(nil), publicKey...)}, nil
}

// OpeningCurrentFenceV1 is the independently authenticated expected native
// pre-source/lease/checkpoint context. This source verifies exact binding
// and time bounds, not the provenance of caller-provided fence data. A
// future mounted adapter must obtain it from the real separate authority
// before invoking the verifier, never from a plan/grant echo.
type OpeningCurrentFenceV1 struct {
	Symbol, ReleaseRef, WriterID, WriterLeaseSHA256                  string
	SourceHeadSHA256, BookHeadSHA256, CheckpointRef                  string
	ReleaseEpoch, WriterGeneration, BookSequence, CheckpointSequence int64
	ObservedUnix, ExpiresUnix                                        int64
}

// OpeningGrantSnapshotV1 owns bounded canonical grant/plan and detached
// signature copies before a potential database lock wait. No private
// credential or entire native receipt is persisted in the bot state.
type OpeningGrantSnapshotV1 struct{ grant, signature, plan []byte }

func SnapshotOpeningGrantV1(grant, signature, plan []byte) (OpeningGrantSnapshotV1, error) {
	if len(grant) == 0 || len(grant) > maxOpeningGrantBytesV1 || len(signature) != ed25519.SignatureSize ||
		len(plan) == 0 || len(plan) > 128<<10 {
		return OpeningGrantSnapshotV1{}, ErrConflict
	}
	return OpeningGrantSnapshotV1{grant: append([]byte(nil), grant...), signature: append([]byte(nil), signature...), plan: append([]byte(nil), plan...)}, nil
}

func openingGrantMessageV1(raw []byte) []byte {
	msg := make([]byte, 0, len(OpeningGrantDomainV1)+len(raw))
	msg = append(msg, OpeningGrantDomainV1...)
	return append(msg, raw...)
}

func grantEvidenceSHA256V1(raw, signature []byte) string {
	h := sha256.New()
	_, _ = h.Write(openingGrantMessageV1(raw))
	_, _ = h.Write(signature)
	return hex.EncodeToString(h.Sum(nil))
}

// BindModeOpeningGrantV1 verifies the additional detached signature and
// exact local plan, canonical V3 bytes and independently supplied current
// fence. It records only the grant and nonce evidence digests. Backend must
// still independently consume the nonce once for the exact plan under its
// own protected role, verify original owner/maker proofs and atomic commit,
// and supply current independently signed readback. No native order is
// sent or marked running/stopped by this method.
func BindModeOpeningGrantV1(b *models.Bot, j ModeJournalV3, index int, snapshot OpeningGrantSnapshotV1,
	verifier OpeningGrantVerifierV1, fence OpeningCurrentFenceV1, now time.Time) (ModeJournalV3, error) {
	if len(verifier.publicKey) != ed25519.PublicKeySize || len(snapshot.signature) != ed25519.SignatureSize ||
		j.Validate(b) != nil || index < 0 || index >= len(j.Entries) {
		return ModeJournalV3{}, ErrConflict
	}
	g, err := DecodeOpeningGrantV1(snapshot.grant)
	if err != nil || g.IssuerRef != verifier.issuerRef || g.IssuerKeyRef != verifier.keyRef ||
		!ed25519.Verify(verifier.publicKey, openingGrantMessageV1(snapshot.grant), snapshot.signature) {
		return ModeJournalV3{}, ErrConflict
	}
	p, err := futuresv2wire.DecodeOwnerModePlanV3(snapshot.plan)
	if err != nil || p.Intent.ReduceOnly {
		return ModeJournalV3{}, ErrConflict
	}
	current := now.UTC().Unix()
	if current < 1 || g.IssuedUnix < p.ObservedUnix || g.IssuedUnix < p.Intent.NotBeforeUnix ||
		g.ExpiresUnix > p.ExpiresUnix || g.ExpiresUnix > p.Intent.ExpiresUnix ||
		current < g.IssuedUnix || current >= g.ExpiresUnix || fence.ObservedUnix < g.IssuedUnix || fence.ObservedUnix > current ||
		fence.ExpiresUnix <= current || !validDigest(fence.WriterLeaseSHA256) {
		return ModeJournalV3{}, ErrConflict
	}
	e := j.Entries[index]
	if g.BotID != b.ID || g.OwnerID != b.UserID || g.BotSpecSHA256 != j.Plan.SpecSHA || g.BotPlanID != j.PlanID ||
		g.ClientID != e.ClientID || g.OrderID != e.OrderID || g.Symbol != p.Intent.Symbol || g.OwnerID != p.Intent.OwnerID ||
		g.ClientID != p.Intent.ClientID || g.OrderID != p.Intent.OrderID || g.ReleaseRef != p.Intent.ReleaseRef ||
		g.ReleaseEpoch != p.Intent.ReleaseEpoch || g.IntentSHA256 != p.IntentSHA256 || g.PlanSHA256 != shaBytes(snapshot.plan) ||
		g.WriterID != p.WriterID || g.WriterGeneration != p.WriterGeneration || g.SourceHeadSHA256 != p.SourceHeadSHA256 ||
		g.BookHeadSHA256 != p.BookHeadSHA256 || g.BookSequence != p.BookSequence || g.CheckpointRef != p.CheckpointRef ||
		g.CheckpointSequence != p.CheckpointSequence ||
		g.Symbol != fence.Symbol || g.ReleaseRef != fence.ReleaseRef || g.ReleaseEpoch != fence.ReleaseEpoch ||
		g.WriterID != fence.WriterID || g.WriterGeneration != fence.WriterGeneration || g.WriterLeaseSHA256 != fence.WriterLeaseSHA256 ||
		g.SourceHeadSHA256 != fence.SourceHeadSHA256 || g.BookHeadSHA256 != fence.BookHeadSHA256 ||
		g.BookSequence != fence.BookSequence || g.CheckpointRef != fence.CheckpointRef || g.CheckpointSequence != fence.CheckpointSequence {
		return ModeJournalV3{}, ErrConflict
	}
	next, err := ObserveModeV3Snapshot(b, j, index, ModeEvidenceV3{plan: snapshot.plan})
	if err != nil {
		return ModeJournalV3{}, err
	}
	grantSHA := grantEvidenceSHA256V1(snapshot.grant, snapshot.signature)
	// Issuer reference, not rotatable key reference, scopes local uniqueness:
	// rotating a signing key cannot make an already seen grant/nonce new.
	nonceSHA := digest([]any{"bitdx-futures-bot-grant-nonce-v1", g.IssuerRef, g.Nonce})
	refSHA := digest([]any{"bitdx-futures-bot-grant-ref-v1", g.IssuerRef, g.GrantRef})
	e = next.Entries[index]
	if e.OpeningGrantSHA != "" {
		if e.OpeningGrantSHA != grantSHA || e.OpeningGrantNonceSHA != nonceSHA || e.OpeningGrantRefSHA != refSHA {
			return ModeJournalV3{}, ErrConflict
		}
		return next, nil
	}
	for n, prior := range next.Entries {
		if n != index && (prior.OpeningGrantNonceSHA == nonceSHA || prior.OpeningGrantRefSHA == refSHA) {
			return ModeJournalV3{}, ErrConflict
		}
	}
	e.OpeningGrantSHA, e.OpeningGrantNonceSHA, e.OpeningGrantRefSHA = grantSHA, nonceSHA, refSHA
	next.Entries[index] = e
	next.Revision++
	if next.Validate(b) != nil {
		return ModeJournalV3{}, ErrConflict
	}
	return next, nil
}

package futuresv2wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strings"
)

var ErrCancelGrantInvalidV1 = errors.New("invalid independent bot cancel grant")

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
		!ownerModeStockV3(g.Symbol) || g.ReleaseEpoch < 1 || g.WriterGeneration < 1 || g.SourceSequence < 1 || g.BookSequence < 1 ||
		g.ExpectedOrderVersion < 1 || g.ExpectedOrderVersion == math.MaxInt64 || g.RemainingQtyRaw < 1 || g.RemainingRiskRaw < 1 ||
		g.RemainingFeeRaw < 0 || g.RemainingFeeRaw > math.MaxInt64-g.RemainingRiskRaw ||
		g.IssuedUnix < 1 || g.ExpiresUnix <= g.IssuedUnix {
		return false
	}
	for _, s := range []string{g.GrantRef, g.Nonce, g.IssuerRef, g.IssuerKeyRef, g.BotID, g.OwnerID, g.ClientID, g.OrderID, g.ReleaseRef,
		g.WriterID, g.CheckpointRef} {
		if !ownerModeIDsV3(s) {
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
		if !ownerModeValidDigestV3(s) {
			return false
		}
	}
	return g.OrderID == OwnerModeOrderIDV3(g.Symbol, g.ReleaseRef, g.OwnerID, g.ClientID)
}

func EncodeCancelGrantV1(g CancelGrantV1) ([]byte, error) {
	if !g.validEnvelope() {
		return nil, ErrCancelGrantInvalidV1
	}
	raw, err := json.Marshal(g)
	if err != nil || len(raw) > maxCancelGrantBytesV1 {
		return nil, ErrCancelGrantInvalidV1
	}
	return raw, nil
}

func DecodeCancelGrantV1(raw []byte) (CancelGrantV1, error) {
	var g CancelGrantV1
	if len(raw) == 0 || len(raw) > maxCancelGrantBytesV1 {
		return g, ErrCancelGrantInvalidV1
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&g) != nil || d.Decode(new(any)) != io.EOF {
		return CancelGrantV1{}, ErrCancelGrantInvalidV1
	}
	canonical, err := EncodeCancelGrantV1(g)
	if err != nil || !bytes.Equal(raw, canonical) {
		return CancelGrantV1{}, ErrCancelGrantInvalidV1
	}
	return g, nil
}

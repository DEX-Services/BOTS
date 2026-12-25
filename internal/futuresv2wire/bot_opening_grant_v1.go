package futuresv2wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

var ErrOpeningGrantInvalidV1 = errors.New("invalid independent bot opening grant")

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
		!ownerModeStockV3(g.Symbol) || g.ReleaseEpoch < 1 || g.WriterGeneration < 1 || g.BookSequence < 1 ||
		g.CheckpointSequence < 1 || g.IssuedUnix < 1 || g.ExpiresUnix <= g.IssuedUnix {
		return false
	}
	for _, s := range []string{g.GrantRef, g.Nonce, g.IssuerRef, g.IssuerKeyRef, g.BotID, g.OwnerID, g.ClientID, g.OrderID, g.ReleaseRef, g.WriterID, g.CheckpointRef} {
		if !ownerModeIDsV3(s) {
			return false
		}
	}
	for _, s := range []string{g.BotSpecSHA256, g.BotPlanID, g.WriterLeaseSHA256, g.SourceHeadSHA256, g.BookHeadSHA256, g.IntentSHA256, g.PlanSHA256} {
		if !ownerModeValidDigestV3(s) {
			return false
		}
	}
	return g.OrderID == OwnerModeOrderIDV3(g.Symbol, g.ReleaseRef, g.OwnerID, g.ClientID)
}

func EncodeOpeningGrantV1(g OpeningGrantV1) ([]byte, error) {
	if !g.validEnvelope() {
		return nil, ErrOpeningGrantInvalidV1
	}
	raw, err := json.Marshal(g)
	if err != nil || len(raw) > maxOpeningGrantBytesV1 {
		return nil, ErrOpeningGrantInvalidV1
	}
	return raw, nil
}

func DecodeOpeningGrantV1(raw []byte) (OpeningGrantV1, error) {
	var g OpeningGrantV1
	if len(raw) == 0 || len(raw) > maxOpeningGrantBytesV1 {
		return g, ErrOpeningGrantInvalidV1
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&g) != nil || dec.Decode(new(any)) != io.EOF {
		return OpeningGrantV1{}, ErrOpeningGrantInvalidV1
	}
	canonical, err := EncodeOpeningGrantV1(g)
	if err != nil || !bytes.Equal(raw, canonical) {
		return OpeningGrantV1{}, ErrOpeningGrantInvalidV1
	}
	return g, nil
}

package futuresv2wire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"regexp"
	"strings"
)

// Exact CANCEL subset of backend AtomicV3ExitPlan and AtomicV3ExitReceipt,
// ad1b94cd342c37a7f1ef6fe5c56fcfeee1b2293b file SHA256
// ddf08127c184ec8d67730c29f513f0c5f50b3254e84da036d5552759e0b59c0f.
// Retain original field order/roster, but do not accept paired-close modes.
// PostgreSQL JSONB receipts retain their original bytes; never remarshal them
// into a substitute receipt. This codec never authenticates native storage.
var ErrAtomicV3CancelInvalid = errors.New("invalid dedicated V3 cancel plan or original receipt")
var atomicV3CancelWriterID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$`)

type AtomicV3ExitLeg struct {
	OwnerID          string `json:"ownerId"`
	OrderID          string `json:"orderId"`
	LotID            string `json:"lotId"`
	Side             string `json:"side"`
	Version          int64  `json:"version"`
	QtyRaw           int64  `json:"qtyRaw"`
	RiskRaw          int64  `json:"riskRaw"`
	FeeRaw           int64  `json:"feeRaw"`
	EntryNotionalRaw int64  `json:"entryNotionalRaw"`
	CustodyRef       string `json:"custodyRef"`
	CustodyVersion   int64  `json:"custodyVersion"`
	CustodySHA256    string `json:"custodySha256"`
	PolicyRef        string `json:"policyRef"`
	PolicySHA256     string `json:"policySha256"`
	InstructionRef   string `json:"instructionRef"`
	LimitRaw         int64  `json:"limitRaw"`
}
type AtomicV3ExitClearing struct {
	OwnerID       string `json:"ownerId"`
	CustodyRef    string `json:"custodyRef"`
	Version       int64  `json:"version"`
	CustodySHA256 string `json:"custodySha256"`
	FundedRaw     int64  `json:"fundedRaw"`
	PrincipalRaw  int64  `json:"principalRaw"`
	SurplusRaw    int64  `json:"surplusRaw"`
}
type AtomicV3ExitPlan struct {
	Version             int                   `json:"version"`
	ActionRef           string                `json:"actionRef"`
	EffectID            string                `json:"effectId"`
	Kind                string                `json:"kind"`
	ReleaseRef          string                `json:"releaseRef"`
	ReleaseEpoch        int64                 `json:"releaseEpoch"`
	Symbol              string                `json:"symbol"`
	WriterID            string                `json:"writerId"`
	WriterGeneration    int64                 `json:"writerGeneration"`
	ApprovalRef         string                `json:"approvalRef"`
	ApprovalSHA256      string                `json:"approvalSha256"`
	CheckpointRef       string                `json:"checkpointRef"`
	SourceSequence      int64                 `json:"sourceSequence"`
	BookSequence        int64                 `json:"bookSequence"`
	SourceSHA256        string                `json:"sourceSha256"`
	BookSHA256          string                `json:"bookSha256"`
	ObservedUnix        int64                 `json:"observedUnix"`
	ExpiresUnix         int64                 `json:"expiresUnix"`
	First               AtomicV3ExitLeg       `json:"first"`
	Second              *AtomicV3ExitLeg      `json:"second"`
	Clearing            *AtomicV3ExitClearing `json:"clearing"`
	PriceRaw            int64                 `json:"priceRaw"`
	MakerSide           string                `json:"makerSide"`
	TradeID             string                `json:"tradeId"`
	MatchEvidenceRef    string                `json:"matchEvidenceRef"`
	MatchEvidenceSHA256 string                `json:"matchEvidenceSha256"`
	CloseQtyRaw         int64                 `json:"closeQtyRaw,omitempty"` // Nonfinal paired partial only. Old canonical whole/cancel bytes unchanged.
}

func atomicV3ExitDigest(s string) bool {
	if len(s) != 64 || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

var atomicV3ExitIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)

func atomicV3ExitID(s string) bool { return atomicV3ExitIDPattern.MatchString(s) }
func atomicV3ExitSymbol(s string) bool {
	switch s {
	case "BTC-BI2XUSD", "ETH-BI2XUSD", "AVAX-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "DOGE-BI2XUSD", "TAO-BI2XUSD", "ADA-BI2XUSD", "XRP-BI2XUSD":
		return true
	}
	return false
}
func atomicV3ExitValidLeg(l AtomicV3ExitLeg) bool {
	return atomicV3ExitID(l.OwnerID) && atomicV3ExitID(l.OrderID) && (l.Side == "LONG" || l.Side == "SHORT") && l.Version > 0 && l.Version < math.MaxInt64 && l.QtyRaw > 0 && l.RiskRaw > 0 && l.FeeRaw >= 0 && l.FeeRaw <= math.MaxInt64-l.RiskRaw &&
		atomicV3ExitID(l.CustodyRef) && l.CustodyVersion > 0 && l.CustodyVersion < math.MaxInt64 && atomicV3ExitDigest(l.CustodySHA256) && atomicV3ExitID(l.PolicyRef) && atomicV3ExitDigest(l.PolicySHA256)
}

func EncodeAtomicV3CancelPlan(p AtomicV3ExitPlan) ([]byte, error) {
	if p.Version != 3 || !atomicV3ExitID(p.ActionRef) || !atomicV3ExitID(p.EffectID) || !strings.HasPrefix(p.ActionRef, "exit-") || !strings.HasPrefix(p.EffectID, "exit-") ||
		!atomicV3ExitID(p.ReleaseRef) || p.ReleaseEpoch < 1 || !atomicV3ExitSymbol(p.Symbol) || !atomicV3CancelWriterID.MatchString(p.WriterID) || p.WriterGeneration < 1 ||
		!atomicV3ExitID(p.ApprovalRef) || !atomicV3ExitDigest(p.ApprovalSHA256) || !atomicV3ExitID(p.CheckpointRef) || p.SourceSequence < 1 || p.BookSequence < 1 ||
		!atomicV3ExitDigest(p.SourceSHA256) || !atomicV3ExitDigest(p.BookSHA256) || p.ObservedUnix < 1 || p.ExpiresUnix <= p.ObservedUnix || p.ExpiresUnix > 999999999999 || !atomicV3ExitValidLeg(p.First) {
		return nil, ErrAtomicV3CancelInvalid
	}
	switch p.Kind {
	case "CANCEL":
		if p.CloseQtyRaw != 0 || p.Second != nil || p.Clearing != nil || p.PriceRaw != 0 || p.MakerSide != "" || p.TradeID != "" || p.MatchEvidenceRef != "" || p.MatchEvidenceSHA256 != "" || p.First.LotID != "" || p.First.EntryNotionalRaw != 0 || p.First.InstructionRef != "" || p.First.LimitRaw != 0 {
			return nil, ErrAtomicV3CancelInvalid
		}
	default:
		return nil, ErrAtomicV3CancelInvalid
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > 16384 {
		return nil, ErrAtomicV3CancelInvalid
	}
	return raw, nil
}

func DecodeAtomicV3CancelPlan(raw []byte) (AtomicV3ExitPlan, error) {
	var p AtomicV3ExitPlan
	if len(raw) == 0 || len(raw) > 16384 {
		return p, ErrAtomicV3CancelInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
		return AtomicV3ExitPlan{}, ErrAtomicV3CancelInvalid
	}
	canonical, e := EncodeAtomicV3CancelPlan(p)
	if e != nil || !bytes.Equal(raw, canonical) {
		return AtomicV3ExitPlan{}, ErrAtomicV3CancelInvalid
	}
	return p, nil
}

type AtomicV3ExitReceipt struct {
	Version            int                          `json:"version"`
	Kind               string                       `json:"kind"`
	ActionRef          string                       `json:"actionRef"`
	EffectID           string                       `json:"effectId"`
	PlanSHA256         string                       `json:"planSha256"`
	Status             string                       `json:"status"`
	WriterGeneration   int64                        `json:"writerGeneration"`
	DecisionUnix       int64                        `json:"decisionUnix"`
	QtyRaw             int64                        `json:"qtyRaw"`
	CanceledOrderID    string                       `json:"canceledOrderId"`
	CanceledVersion    int64                        `json:"canceledVersion"`
	CancelHeldReleased int64                        `json:"cancelHeldReleased"`
	LongLotID          string                       `json:"longLotId"`
	ShortLotID         string                       `json:"shortLotId"`
	TradeID            string                       `json:"tradeId"`
	LongPnLRaw         int64                        `json:"longPnlRaw"`
	ShortPnLRaw        int64                        `json:"shortPnlRaw"`
	LongHeldReleased   int64                        `json:"longHeldReleased"`
	ShortHeldReleased  int64                        `json:"shortHeldReleased"`
	PoolPrincipalAfter int64                        `json:"poolPrincipalAfter"`
	PoolSurplusAfter   int64                        `json:"poolSurplusAfter"`
	PoolVersionAfter   int64                        `json:"poolVersionAfter"`
	ExecutionFeeRaw    int64                        `json:"executionFeeRaw"`
	Slice              *AtomicV3PartialSliceReceipt `json:"slice,omitempty"`
}
type AtomicV3PartialLegReceipt struct {
	LotVersionBefore int64 `json:"lotVersionBefore"`
	LotVersionAfter  int64 `json:"lotVersionAfter"`
	QuantityBefore   int64 `json:"quantityBefore"`
	QuantityClosed   int64 `json:"quantityClosed"`
	QuantityAfter    int64 `json:"quantityAfter"`
	BasisBefore      int64 `json:"basisBefore"`
	BasisReleased    int64 `json:"basisReleased"`
	BasisAfter       int64 `json:"basisAfter"`
	RiskBefore       int64 `json:"riskBefore"`
	RiskReleased     int64 `json:"riskReleased"`
	RiskAfter        int64 `json:"riskAfter"`
	FeeBefore        int64 `json:"feeBefore"`
	FeeReleased      int64 `json:"feeReleased"`
	FeeAfter         int64 `json:"feeAfter"`
}
type AtomicV3PartialSliceReceipt struct {
	Long  AtomicV3PartialLegReceipt `json:"long"`
	Short AtomicV3PartialLegReceipt `json:"short"`
}

func uniqueCancelReceiptFields(raw []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	first, e := d.Token()
	if e != nil || first != json.Delim('{') {
		return nil, ErrAtomicV3CancelInvalid
	}
	fields := map[string]json.RawMessage{}
	for d.More() {
		token, e := d.Token()
		key, ok := token.(string)
		if e != nil || !ok {
			return nil, ErrAtomicV3CancelInvalid
		}
		if _, ok := fields[key]; ok {
			return nil, ErrAtomicV3CancelInvalid
		}
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return nil, ErrAtomicV3CancelInvalid
		}
		fields[key] = v
	}
	end, e := d.Token()
	if e != nil || end != json.Delim('}') || d.Decode(new(any)) != io.EOF {
		return nil, ErrAtomicV3CancelInvalid
	}
	return fields, nil
}
func DecodeAtomicV3CancelReceipt(raw, planBytes []byte, p AtomicV3ExitPlan) (AtomicV3ExitReceipt, error) {
	var r AtomicV3ExitReceipt
	canonical, err := EncodeAtomicV3CancelPlan(p)
	if err != nil || !bytes.Equal(canonical, planBytes) {
		return r, ErrAtomicV3CancelInvalid
	}
	if len(raw) == 0 || len(raw) > 8192 {
		return r, ErrAtomicV3CancelInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF {
		return AtomicV3ExitReceipt{}, ErrAtomicV3CancelInvalid
	}
	fields, err := uniqueCancelReceiptFields(raw)
	if err != nil || len(fields) != 23 {
		return AtomicV3ExitReceipt{}, ErrAtomicV3CancelInvalid
	}
	// PostgreSQL JSONB source is unique-key data; explicitly match its complete
	// known roster including expected zero-valued fields.
	shape, _ := json.Marshal(AtomicV3ExitReceipt{})
	var expected map[string]json.RawMessage
	_ = json.Unmarshal(shape, &expected)
	for k := range expected {
		if v, ok := fields[k]; !ok || bytes.Equal(v, []byte("null")) {
			return AtomicV3ExitReceipt{}, ErrAtomicV3CancelInvalid
		}
	}
	if _, ok := fields["slice"]; ok {
		return AtomicV3ExitReceipt{}, ErrAtomicV3CancelInvalid
	}
	qty := p.First.QtyRaw
	h := sha256.Sum256(planBytes)
	if r.Version != 3 || r.Kind != p.Kind || r.ActionRef != p.ActionRef || r.EffectID != p.EffectID || r.PlanSHA256 != hex.EncodeToString(h[:]) || r.Status != "COMMITTED" ||
		r.WriterGeneration != p.WriterGeneration || r.DecisionUnix < p.ObservedUnix || r.DecisionUnix >= p.ExpiresUnix || r.QtyRaw != qty || r.ExecutionFeeRaw != 0 {
		return AtomicV3ExitReceipt{}, ErrAtomicV3CancelInvalid
	}
	if p.Kind == "CANCEL" {
		if r.CanceledOrderID != p.First.OrderID || r.CanceledVersion != p.First.Version+1 || r.CancelHeldReleased != p.First.RiskRaw+p.First.FeeRaw ||
			r.LongLotID != "" || r.ShortLotID != "" || r.TradeID != "" || r.LongPnLRaw != 0 || r.ShortPnLRaw != 0 || r.LongHeldReleased != 0 || r.ShortHeldReleased != 0 || r.PoolPrincipalAfter != 0 || r.PoolSurplusAfter != 0 || r.PoolVersionAfter != 0 {
			return AtomicV3ExitReceipt{}, ErrAtomicV3CancelInvalid
		}
	}
	return r, nil
}

package futuresv2wire

// Stock-only source parity with matcher 35b95a9, native_plan_prestate_v1.go
// (SHA256 d848d701352a598eb850d44ac4cb8ec11f8bfee8e9d0c9afc6c36f9868f69041).
// No BI2X, Cross, fee-mode or signer/provider implementation here.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"sort"
)

const NativeStockPlanLaneV1 = "STOCK_ZERO_V3"
const NativePlanPreparationDomainV1 = "BITDX_FUTURES_NATIVE_PLAN_PREPARATION_V1\n"
const nativeStockCheckpointDomainV1 = "BITDX_FUTURES_V3_CHECKPOINT_V1\n"

// Independently provisioned current checkpoint role and exact expected head.
// Native prestate is a separate read-only operation: not original recovery,
// not a request supplied by an arbitrary user, and not execution authority.
type NativePlanPrestatePinV1 struct {
	Version                                                      int
	Lane, ReleaseRef, Symbol, WriterID, CheckpointRef            string
	ReleaseEpoch, WriterGeneration, SourceSequence, BookSequence int64
	SourceSHA256, BookSHA256, LeaseSHA256, CheckpointSignerRef   string
	CheckpointSigner                                             ed25519.PublicKey
	ExpiresUnix                                                  int64
}
type NativePlanCheckpointV1 struct {
	Version          int    `json:"version"`
	CustodyLane      string `json:"custodyLane,omitempty"`
	Lane             string `json:"lane,omitempty"`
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
type nativePlanPrestateReadV1 struct {
	Version          int    `json:"version"`
	CustodyLane      string `json:"custodyLane,omitempty"`
	Lane             string `json:"lane,omitempty"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
	SourceSequence   int64  `json:"sourceSequence"`
	BookSequence     int64  `json:"bookSequence"`
	SourceSHA256     string `json:"sourceSha256"`
	BookSHA256       string `json:"bookSha256"`
	SourceBytes      string `json:"sourceBytes"`
	BookBytes        string `json:"bookBytes"`
}
type NativePlanVerifiedPrestateV1 struct {
	pin         NativePlanPrestatePinV1
	checkpoint  NativePlanCheckpointV1
	currentRows []OwnerModeRecoveryBookRowV3
	custody     map[string]ownerModeRecoveryCustodyV3
	lots        map[string]ownerModeRecoveryLotV3
	effects     map[string]bool
	valid       bool
}

func (v NativePlanVerifiedPrestateV1) CurrentBook(nowUnix int64) ([]OwnerModeRecoveryBookRowV3, bool) {
	if !v.valid || nowUnix < v.checkpoint.ObservedUnix || nowUnix >= v.checkpoint.ExpiresUnix || nowUnix >= v.pin.ExpiresUnix {
		return nil, false
	}
	return append([]OwnerModeRecoveryBookRowV3{}, v.currentRows...), true
}
func (v NativePlanVerifiedPrestateV1) ExpiryUnix() (int64, bool) {
	if !v.valid {
		return 0, false
	}
	return min(v.pin.ExpiresUnix, v.checkpoint.ExpiresUnix), true
}
func VerifyNativePlanPrestateV1(pin NativePlanPrestatePinV1, readerRaw, checkpointRaw, signature []byte, nowUnix int64) (NativePlanVerifiedPrestateV1, error) {
	var zero NativePlanVerifiedPrestateV1
	if pin.Version != 3 || pin.Lane != NativeStockPlanLaneV1 || !ownerModeStockV3(pin.Symbol) || len(pin.CheckpointSigner) != ed25519.PublicKeySize || len(readerRaw) == 0 || len(readerRaw) > 4<<20 || len(checkpointRaw) == 0 || len(checkpointRaw) > 8192 || len(signature) != ed25519.SignatureSize || nowUnix < 1 || nowUnix >= pin.ExpiresUnix {
		return zero, ErrOwnerModeInvalidV3
	}
	pin.CheckpointSigner = bytes.Clone(pin.CheckpointSigner)
	readerRaw, checkpointRaw, signature = bytes.Clone(readerRaw), bytes.Clone(checkpointRaw), bytes.Clone(signature)
	if bytes.Equal(pin.CheckpointSigner, make([]byte, 32)) || !ownerModeIDsV3(pin.ReleaseRef, pin.WriterID, pin.CheckpointRef, pin.CheckpointSignerRef) || pin.ReleaseEpoch < 1 || pin.WriterGeneration < 1 || pin.SourceSequence < 1 || pin.BookSequence < 1 || !ownerModeDigestsV3(pin.SourceSHA256, pin.BookSHA256, pin.LeaseSHA256) {
		return zero, ErrOwnerModeInvalidV3
	}
	var c NativePlanCheckpointV1
	if !ownerModeDecodeV3(checkpointRaw, &c, 8192) || !ed25519.Verify(pin.CheckpointSigner, append([]byte(nativeStockCheckpointDomainV1), checkpointRaw...), signature) || c.Version != pin.Version || c.CheckpointRef != pin.CheckpointRef || c.ReleaseRef != pin.ReleaseRef || c.ReleaseEpoch != pin.ReleaseEpoch || c.Symbol != pin.Symbol || c.WriterID != pin.WriterID || c.WriterGeneration != pin.WriterGeneration || c.SourceSequence != pin.SourceSequence || c.BookSequence != pin.BookSequence || c.SourceSHA256 != pin.SourceSHA256 || c.BookSHA256 != pin.BookSHA256 || c.ObservedUnix < 1 || c.ObservedUnix > nowUnix || c.ObservedUnix > 999999999999 || c.ExpiresUnix <= nowUnix || c.ExpiresUnix > 999999999999 || c.ExpiresUnix > pin.ExpiresUnix {
		return zero, ErrOwnerModeInvalidV3
	}
	var r nativePlanPrestateReadV1
	keys := []string{"version", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "sourceSha256", "bookSha256", "sourceBytes", "bookBytes"}
	if c.CustodyLane != "" || c.Lane != "" {
		return zero, ErrOwnerModeInvalidV3
	}
	if !ownerModeReadObjectV3(readerRaw, &r, keys...) || r.Version != c.Version || r.CustodyLane != c.CustodyLane || r.Lane != c.Lane || r.ReleaseRef != c.ReleaseRef || r.ReleaseEpoch != c.ReleaseEpoch || r.Symbol != c.Symbol || r.WriterID != c.WriterID || r.WriterGeneration != c.WriterGeneration || r.SourceSequence != c.SourceSequence || r.BookSequence != c.BookSequence || r.SourceSHA256 != c.SourceSHA256 || r.BookSHA256 != c.BookSHA256 {
		return zero, ErrOwnerModeInvalidV3
	}
	b, ok := ownerModeRecoveryB64V3(r.BookBytes, ownerModeMaxRecoveryBookV3)
	if !ok || ownerModeDigestV3(b) != c.BookSHA256 {
		return zero, ErrOwnerModeInvalidV3
	}
	s, ok := ownerModeRecoveryB64V3(r.SourceBytes, ownerModeMaxRecoverySourceV3)
	if !ok || ownerModeDigestV3(s) != c.SourceSHA256 {
		return zero, ErrOwnerModeInvalidV3
	}
	v := NativePlanVerifiedPrestateV1{pin: pin, checkpoint: c, effects: map[string]bool{}, valid: true}
	image, ok := readOwnerModeNativeImagesV3(c.ReleaseRef, c.Symbol, c.WriterID, c.ReleaseEpoch, c.WriterGeneration, ownerModeRecoveryReadV3{PostSourceSequence: c.SourceSequence, PostBookSequence: c.BookSequence, PostBookSHA256: c.BookSHA256}, b, s, false)
	if !ok {
		return zero, ErrOwnerModeInvalidV3
	}
	v.currentRows = image.book
	v.custody = image.cust
	v.lots = image.lots
	for id := range image.effects {
		v.effects[id] = true
	}
	return v, nil
}

// An externally supplied allocation is not a maker approval. Every ID is
// specifically preallocated by the admitted preparation authority; final
// native signatures still bind the resulting exact canonical plan.
type NativePlanFillAllocationV1 struct {
	MakerOrderID        string `json:"makerOrderId"`
	MakerVersion        int64  `json:"makerVersion"`
	EffectID            string `json:"effectId"`
	TradeID             string `json:"tradeId"`
	EvidenceID          string `json:"evidenceId"`
	EvidenceSHA256      string `json:"evidenceSha256"`
	MakerFeeTermsSHA256 string `json:"makerFeeTermsSha256"`
}
type NativePlanPreparationV1 struct {
	Version             int                          `json:"version"`
	Lane                string                       `json:"lane"`
	GrantRef            string                       `json:"grantRef"`
	SignerRef           string                       `json:"signerRef"`
	Intent              OwnerModeIntentV3            `json:"intent"`
	IntentSHA256        string                       `json:"intentSha256"`
	PlanRef             string                       `json:"planRef"`
	ApprovalRef         string                       `json:"approvalRef"`
	ApprovalSHA256      string                       `json:"approvalSha256"`
	WriterID            string                       `json:"writerId"`
	WriterGeneration    int64                        `json:"writerGeneration"`
	CheckpointRef       string                       `json:"checkpointRef"`
	SourceSequence      int64                        `json:"sourceSequence"`
	BookSequence        int64                        `json:"bookSequence"`
	SourceSHA256        string                       `json:"sourceSha256"`
	BookSHA256          string                       `json:"bookSha256"`
	LeaseSHA256         string                       `json:"leaseSha256"`
	ReserveEffectID     string                       `json:"reserveEffectId"`
	RemainderEffectID   string                       `json:"remainderEffectId"`
	Fills               []NativePlanFillAllocationV1 `json:"fills"`
	MarkSHA256          string                       `json:"markSha256"`
	TakerFeeTermsSHA256 string                       `json:"takerFeeTermsSha256"`
	ObservedUnix        int64                        `json:"observedUnix"`
	ExpiresUnix         int64                        `json:"expiresUnix"`
}
type NativePlanPreparationPinV1 struct {
	SignerRef, GrantRef, IntentSHA256 string
	Signer                            ed25519.PublicKey
}

// Exact native command bytes, not a generated approval or a new effect ID.
// All IDs in these fields have already passed the native ASCII wire grammar.
type nativePlanCommandV1 struct {
	Version          int    `json:"version"`
	CustodyLane      string `json:"custodyLane,omitempty"`
	PlanRef          string `json:"planRef"`
	IntentSHA256     string `json:"intentSha256"`
	MarkSHA256       string `json:"markSha256,omitempty"`
	EffectID         string `json:"effectId"`
	Kind             string `json:"kind"`
	Symbol           string `json:"symbol"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	WriterGeneration int64  `json:"writerGeneration"`
	OrderID          string `json:"orderId"`
	OwnerID          string `json:"ownerId"`
	MakerOrderID     string `json:"makerOrderId"`
	MakerOwnerID     string `json:"makerOwnerId"`
	MakerVersion     int64  `json:"makerVersion"`
	TradeID          string `json:"tradeId"`
	EvidenceID       string `json:"evidenceId"`
	QtyRaw           int64  `json:"qtyRaw"`
	PriceRaw         int64  `json:"priceRaw"`
}

func nativePlanExpectedEffectV1(g NativePlanPreparationV1, id, kind string, m OwnerModeRecoveryBookRowV3, a NativePlanFillAllocationV1, q, px int64) (OwnerModeEffectV3, bool) {
	v := nativePlanCommandV1{Version: g.Intent.Version, PlanRef: g.PlanRef, IntentSHA256: g.IntentSHA256, EffectID: id, Kind: kind, Symbol: g.Intent.Symbol, ReleaseRef: g.Intent.ReleaseRef, ReleaseEpoch: g.Intent.ReleaseEpoch, WriterGeneration: g.WriterGeneration, OrderID: g.Intent.OrderID, OwnerID: g.Intent.OwnerID, MakerOrderID: m.ID, MakerOwnerID: m.Account, MakerVersion: m.Version, TradeID: a.TradeID, EvidenceID: a.EvidenceID, QtyRaw: q, PriceRaw: px}
	raw, e := json.Marshal(v)
	return OwnerModeEffectV3{EffectID: id, CommandSHA256: ownerModeDigestV3(raw)}, e == nil && len(raw) > 0 && len(raw) <= 4096 && ownerModeIDsV3(id)
}

// Read-only price/FIFO results are independently determined from the exact
// signed native Book. The engine must additionally compare its real private
// serialized Book traversal to these results before exposing the proposal.
type NativePlanPreparedV1 struct {
	Core OwnerModePlanV3
	Raw  []byte
}

func PrepareNativeStockOwnerModeV1(v NativePlanVerifiedPrestateV1, pin NativePlanPreparationPinV1, grantRaw, signature []byte, nowUnix int64) (NativePlanPreparedV1, error) {
	var zero NativePlanPreparedV1
	deny := ErrOwnerModeInvalidV3
	if !v.valid || len(pin.Signer) != 32 || len(grantRaw) == 0 || len(grantRaw) > 128<<10 || len(signature) != 64 || nowUnix < 1 {
		return zero, deny
	}
	pin.Signer = bytes.Clone(pin.Signer)
	grantRaw = bytes.Clone(grantRaw)
	signature = bytes.Clone(signature)
	if !ownerModeIDsV3(pin.SignerRef, pin.GrantRef) || !ownerModeDigestsV3(pin.IntentSHA256) || pin.SignerRef == v.pin.CheckpointSignerRef || bytes.Equal(pin.Signer, v.pin.CheckpointSigner) || bytes.Equal(pin.Signer, make([]byte, 32)) {
		return zero, deny
	}
	var g NativePlanPreparationV1
	if !ownerModeDecodeV3(grantRaw, &g, 128<<10) || !ed25519.Verify(pin.Signer, append([]byte(NativePlanPreparationDomainV1), grantRaw...), signature) || g.Version != 1 || g.GrantRef != pin.GrantRef || g.SignerRef != pin.SignerRef || g.IntentSHA256 != pin.IntentSHA256 || g.Lane != v.pin.Lane || g.WriterID != v.pin.WriterID || g.WriterGeneration != v.pin.WriterGeneration || g.CheckpointRef != v.pin.CheckpointRef || g.SourceSequence != v.pin.SourceSequence || g.BookSequence != v.pin.BookSequence || g.SourceSHA256 != v.pin.SourceSHA256 || g.BookSHA256 != v.pin.BookSHA256 || g.LeaseSHA256 != v.pin.LeaseSHA256 || g.Fills == nil || len(g.Fills) > OwnerModeMaxFillsV3 || !ownerModeIDsV3(g.PlanRef, g.ApprovalRef) || !ownerModeDigestsV3(g.ApprovalSHA256) || g.ObservedUnix < v.checkpoint.ObservedUnix || g.ObservedUnix > nowUnix || g.ExpiresUnix <= nowUnix || g.ExpiresUnix > min(v.pin.ExpiresUnix, v.checkpoint.ExpiresUnix) {
		return zero, deny
	}
	i := g.Intent
	if v.pin.Version != 3 || v.pin.Lane != NativeStockPlanLaneV1 || i.ReduceOnly || i.ReleaseRef != v.pin.ReleaseRef || i.ReleaseEpoch != v.pin.ReleaseEpoch || i.Symbol != v.pin.Symbol || i.ValidateEnvelope() != nil || g.ObservedUnix < i.NotBeforeUnix || g.ExpiresUnix > i.ExpiresUnix {
		return zero, deny
	}
	d, e := OwnerModeIntentDigestV3(i)
	if e != nil || d != g.IntentSHA256 {
		return zero, deny
	}
	c, exists := v.custody[i.OwnerID]
	if !exists || c.CustodyRef != i.CustodyRef || c.Version != i.CustodyVersion || c.CustodySHA256 != i.CustodySHA256 {
		return zero, deny
	}
	opposed := func(owner, side string) bool {
		for _, l := range v.lots {
			if l.Account == owner && l.Side != side {
				return true
			}
		}
		return false
	}
	if opposed(i.OwnerID, i.Side) {
		return zero, deny
	}
	// An already resting order ID cannot be proposed again. The executor
	// must independently enforce historical cross-mode identity as well.
	opposite := make([]OwnerModeRecoveryBookRowV3, 0, len(v.currentRows))
	for _, r := range v.currentRows {
		if r.ID == i.OrderID {
			return zero, deny
		}
		if r.Side != i.Side {
			opposite = append(opposite, r)
		}
	}
	// Original complete image was verified ordered by CreatedNS,ID; stable
	// price ordering preserves exact FIFO for equal prices.
	sort.SliceStable(opposite, func(a, b int) bool {
		if i.Side == "LONG" {
			return opposite[a].PriceRaw < opposite[b].PriceRaw
		}
		return opposite[a].PriceRaw > opposite[b].PriceRaw
	})
	core := OwnerModePlanV3{Version: i.Version, PlanRef: g.PlanRef, Intent: i, IntentSHA256: g.IntentSHA256, ApprovalRef: g.ApprovalRef, ApprovalSHA256: g.ApprovalSHA256, WriterID: g.WriterID, WriterGeneration: g.WriterGeneration, CheckpointRef: g.CheckpointRef, CheckpointSequence: g.SourceSequence, SourceHeadSHA256: g.SourceSHA256, BookHeadSHA256: g.BookSHA256, BookSequence: g.BookSequence, ObservedUnix: g.ObservedUnix, ExpiresUnix: g.ExpiresUnix, Fills: []OwnerModeFillV3{}}
	if i.PostOnly {
		if len(opposite) > 0 {
			core.BestOpposingPriceRaw = opposite[0].PriceRaw
		}
		crossing := core.BestOpposingPriceRaw > 0 && ((i.Side == "LONG" && core.BestOpposingPriceRaw <= i.LimitPriceRaw) || (i.Side == "SHORT" && core.BestOpposingPriceRaw >= i.LimitPriceRaw))
		if crossing {
			if !i.PostOnly {
				return zero, deny
			}
			core.RefusalReason = "POST_ONLY_CROSS"
		}
	} else {
		remaining := i.QtyRaw
		bound := i.LimitPriceRaw
		if i.OrderType == "MARKET" {
			bound = i.MarketWorstPriceRaw
		}
		for _, r := range opposite {
			if (i.Side == "LONG" && r.PriceRaw > bound) || (i.Side == "SHORT" && r.PriceRaw < bound) {
				break
			}
			// Never skip a higher-priority price that exceeds the approved risk
			// cap, nor an owned maker. Refuse this entire proposal.
			if !i.acceptsPriceV3(r.PriceRaw) || r.Account == i.OwnerID || len(core.Fills) == OwnerModeMaxFillsV3 {
				return zero, deny
			}
			q := min(remaining, r.RemainingRaw)
			if q < 1 {
				return zero, deny
			}
			remaining -= q
			core.Fills = append(core.Fills, OwnerModeFillV3{MakerOrderID: r.ID, MakerOwnerID: r.Account, MakerOrderVersion: r.Version, MakerCustodyVersion: r.CustodyVersion, MakerCustodySHA256: r.CustodySHA256, MakerPolicySHA256: r.PolicySHA256, MakerSide: r.Side, MakerAvailableQtyRaw: r.RemainingRaw, PriceRaw: r.PriceRaw, QtyRaw: q})
			if remaining == 0 {
				break
			}
		}
		core.MatchableQtyRaw = i.QtyRaw - remaining
		if i.TimeInForce == "FOK" && remaining != 0 {
			core.RefusalReason = "FOK_UNFILLABLE"
			core.Fills = []OwnerModeFillV3{}
		}
	}
	use := map[string]bool{}
	claim := func(id string) bool {
		if !ownerModeIDsV3(id) || use[id] || v.effects[id] {
			return false
		}
		use[id] = true
		return true
	}
	if len(g.Fills) != len(core.Fills) {
		return zero, deny
	}
	if core.RefusalReason != "" {
		if g.ReserveEffectID != "" || g.RemainderEffectID != "" {
			return zero, deny
		}
	} else {
		if !claim(g.ReserveEffectID) {
			return zero, deny
		}
		a, ok := nativePlanExpectedEffectV1(g, g.ReserveEffectID, "reserve", OwnerModeRecoveryBookRowV3{}, NativePlanFillAllocationV1{}, i.QtyRaw, i.MaxPriceRaw)
		if !ok {
			return zero, deny
		}
		core.Reserve = &a
		remaining := i.QtyRaw
		for j := range core.Fills {
			f, a := &core.Fills[j], g.Fills[j]
			if opposed(f.MakerOwnerID, f.MakerSide) {
				return zero, deny
			}
			if a.MakerOrderID != f.MakerOrderID || a.MakerVersion != f.MakerOrderVersion || !claim(a.EffectID) || !claim(a.TradeID) || !claim(a.EvidenceID) || !ownerModeDigestsV3(a.EvidenceSHA256) {
				return zero, deny
			}
			if _, exists := v.lots[a.TradeID+":LONG"]; exists {
				return zero, deny
			}
			if _, exists := v.lots[a.TradeID+":SHORT"]; exists {
				return zero, deny
			}
			f.TradeID, f.EvidenceID, f.EvidenceSHA256 = a.TradeID, a.EvidenceID, a.EvidenceSHA256
			ef, ok := nativePlanExpectedEffectV1(g, a.EffectID, "execute", OwnerModeRecoveryBookRowV3{ID: f.MakerOrderID, Account: f.MakerOwnerID, Version: f.MakerOrderVersion}, a, f.QtyRaw, f.PriceRaw)
			if !ok {
				return zero, deny
			}
			f.Effect = ef
			remaining -= f.QtyRaw
		}
		if !i.PostOnly && i.TimeInForce == "IOC" && remaining > 0 {
			if !claim(g.RemainderEffectID) {
				return zero, deny
			}
			ef, ok := nativePlanExpectedEffectV1(g, g.RemainderEffectID, "cancel", OwnerModeRecoveryBookRowV3{}, NativePlanFillAllocationV1{}, remaining, 0)
			if !ok {
				return zero, deny
			}
			core.Remainder = &ef
		} else if g.RemainderEffectID != "" {
			return zero, deny
		}
	}
	if core.ValidateEnvelope() != nil {
		return zero, deny
	}
	if g.MarkSHA256 != "" || g.TakerFeeTermsSHA256 != "" {
		return zero, deny
	}
	for _, a := range g.Fills {
		if a.MakerFeeTermsSHA256 != "" {
			return zero, deny
		}
	}
	raw, e := EncodeOwnerModePlanV3(core)
	if e != nil {
		return zero, e
	}
	return NativePlanPreparedV1{core, raw}, nil
}

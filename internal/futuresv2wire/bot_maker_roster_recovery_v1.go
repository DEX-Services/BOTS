package futuresv2wire

// Exact stock native maker roster wire from backend 1d358c77, SHA256
// 0b722403b5cb77c3fa0984b094cd4ea1fedebf8d69ea181e378e31e9fb91b732.
// Bots admit CANCEL only in the existing narrower stock exit decoder.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"math"
)

const BotMakerRosterDomainV1 = "BITDX_FUTURES_V3_BOT_MAKER_ROSTER_RECOVERY_V1\n"

type BotMakerRosterScopeV1 struct {
	ReaderApprovalRef string `json:"readerApprovalRef"`
	BotID             string `json:"botId"`
	OwnerID           string `json:"ownerId"`
	BotSpecSHA256     string `json:"botSpecSha256"`
	RootSHA256        string `json:"rootSha256"`
	RosterSHA256      string `json:"rosterSha256"`
	ReleaseRef        string `json:"releaseRef"`
	ReleaseEpoch      int64  `json:"releaseEpoch"`
	Symbol            string `json:"symbol"`
	WriterID          string `json:"writerId"`
	WriterGeneration  int64  `json:"writerGeneration"`
	LeaseSHA256       string `json:"leaseSha256"`
}

type BotMakerRosterEntryV1 struct {
	OrderID             string `json:"orderId"`
	ClientID            string `json:"clientId"`
	ChildPlanID         string `json:"childPlanId"`
	CycleBindingSHA256  string `json:"cycleBindingSha256"`
	PlanSHA256          string `json:"planSha256"`
	GrantEvidenceSHA256 string `json:"grantEvidenceSha256"`
}

type BotMakerFillV1 struct {
	PlanSHA256         string `json:"planSha256"`
	OutcomeSHA256      string `json:"outcomeSha256"`
	EffectID           string `json:"effectId"`
	TradeID            string `json:"tradeId"`
	ReceiptSHA256      string `json:"receiptSha256"`
	NativeTxSHA256     string `json:"nativeTxSha256"`
	VersionBefore      int64  `json:"versionBefore"`
	VersionAfter       int64  `json:"versionAfter"`
	AvailableQtyRaw    int64  `json:"availableQtyRaw"`
	QtyRaw             int64  `json:"qtyRaw"`
	PriceRaw           int64  `json:"priceRaw"`
	PostSourceSequence int64  `json:"postSourceSequence"`
	PostBookSequence   int64  `json:"postBookSequence"`
	PostSourceSHA256   string `json:"postSourceSha256"`
	PostBookSHA256     string `json:"postBookSha256"`
}

type BotMakerCancelV1 struct {
	Kind                string `json:"kind"`
	PlanSHA256          string `json:"planSha256"`
	ReceiptSHA256       string `json:"receiptSha256"`
	EffectID            string `json:"effectId"`
	NativeTxSHA256      string `json:"nativeTxSha256"`
	GrantEvidenceSHA256 string `json:"grantEvidenceSha256"`
	VersionBefore       int64  `json:"versionBefore"`
	VersionAfter        int64  `json:"versionAfter"`
	QtyRaw              int64  `json:"qtyRaw"`
	PostSourceSequence  int64  `json:"postSourceSequence"`
	PostBookSequence    int64  `json:"postBookSequence"`
	PostSourceSHA256    string `json:"postSourceSha256"`
	PostBookSHA256      string `json:"postBookSha256"`
}

type BotMakerOrderReadV1 struct {
	Scope                      json.RawMessage   `json:"scope"`
	State                      string            `json:"state"`
	OrderType                  string            `json:"orderType"`
	Side                       string            `json:"side"`
	PriceRaw                   int64             `json:"priceRaw"`
	MaxPriceRaw                int64             `json:"maxPriceRaw"`
	Leverage                   int64             `json:"leverage"`
	QtyRaw                     int64             `json:"qtyRaw"`
	FilledRaw                  int64             `json:"filledRaw"`
	RemainingRaw               int64             `json:"remainingRaw"`
	CanceledRaw                int64             `json:"canceledRaw"`
	OrderVersion               int64             `json:"orderVersion"`
	OriginalOutcomeSHA256      string            `json:"originalOutcomeSha256"`
	OriginalTxSHA256           string            `json:"originalTxSha256"`
	OriginalPostSourceSequence int64             `json:"originalPostSourceSequence"`
	OriginalPostBookSequence   int64             `json:"originalPostBookSequence"`
	OriginalPostSourceSHA256   string            `json:"originalPostSourceSha256"`
	OriginalPostBookSHA256     string            `json:"originalPostBookSha256"`
	MakerFills                 []json.RawMessage `json:"makerFills"`
	Terminal                   json.RawMessage   `json:"terminal"`
}

type BotMakerRosterManifestV1 struct {
	Version                   int    `json:"version"`
	SignerRef                 string `json:"signerRef"`
	ReaderSHA256              string `json:"readerSha256"`
	CheckpointSHA256          string `json:"checkpointSha256"`
	CheckpointSignatureSHA256 string `json:"checkpointSignatureSha256"`
	OriginalProofsSHA256      string `json:"originalProofsSha256"`
	ObservedUnix              int64  `json:"observedUnix"`
	ExpiresUnix               int64  `json:"expiresUnix"`
}

type BotMakerRosterReadV1 struct {
	Version int `json:"version"`
	BotMakerRosterScopeV1
	CurrentSourceSequence int64             `json:"currentSourceSequence"`
	CurrentBookSequence   int64             `json:"currentBookSequence"`
	CurrentSourceSHA256   string            `json:"currentSourceSha256"`
	CurrentBookSHA256     string            `json:"currentBookSha256"`
	ReadExpiresUnix       int64             `json:"readExpiresUnix"`
	Orders                []json.RawMessage `json:"orders"`
}

func (s BotMakerRosterScopeV1) Valid() bool {
	return ownerModeIDsV3(s.ReaderApprovalRef, s.BotID, s.OwnerID, s.ReleaseRef, s.WriterID) && ownerModeDigestsV3(s.BotSpecSHA256, s.RootSHA256, s.RosterSHA256, s.LeaseSHA256) &&
		ownerModeStockV3(s.Symbol) && s.ReleaseEpoch > 0 && s.WriterGeneration > 0
}
func (r BotMakerRosterReadV1) Scope() BotMakerRosterScopeV1 { return r.BotMakerRosterScopeV1 }
func DecodeBotMakerRosterV1(raw []byte) (BotMakerRosterReadV1, error) {
	var r BotMakerRosterReadV1
	if len(raw) == 0 || len(raw) > 1<<20 || !ownerModeReadObjectV3(raw, &r, "version", "readerApprovalRef", "botId", "ownerId", "botSpecSha256", "rootSha256", "rosterSha256", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "leaseSha256", "currentSourceSequence", "currentBookSequence", "currentSourceSha256", "currentBookSha256", "readExpiresUnix", "orders") || r.Version != 1 || !r.Scope().Valid() || r.CurrentSourceSequence < 1 || r.CurrentBookSequence < 1 || r.ReadExpiresUnix < 1 || !ownerModeDigestsV3(r.CurrentSourceSHA256, r.CurrentBookSHA256) || len(r.Orders) < 1 || len(r.Orders) > 64 {
		return BotMakerRosterReadV1{}, ErrOwnerModeInvalidV3
	}
	seen := map[string]bool{}
	effects := map[string]bool{}
	trades := map[string]bool{}
	total := 0
	for _, b := range r.Orders {
		o, e := decodeBotMakerOrderV1(b)
		if e != nil {
			return BotMakerRosterReadV1{}, e
		}
		var s BotMakerRosterEntryV1
		if !ownerModeReadObjectV3(o.Scope, &s, "orderId", "clientId", "childPlanId", "cycleBindingSha256", "planSha256", "grantEvidenceSha256") || !ownerModeIDsV3(s.OrderID, s.ClientID) || !ownerModeDigestsV3(s.ChildPlanID, s.CycleBindingSHA256, s.PlanSHA256, s.GrantEvidenceSHA256) ||
			s.OrderID != OwnerModeOrderIDV3(r.Symbol, r.ReleaseRef, r.OwnerID, s.ClientID) || seen[s.OrderID] || o.OriginalPostSourceSequence > r.CurrentSourceSequence || o.OriginalPostBookSequence > r.CurrentBookSequence {
			return BotMakerRosterReadV1{}, ErrOwnerModeInvalidV3
		}
		seen[s.OrderID] = true
		rem, ver, source, book := o.QtyRaw, int64(1), o.OriginalPostSourceSequence, o.OriginalPostBookSequence
		for _, fb := range o.MakerFills {
			f, e := decodeBotMakerFillV1(fb)
			total++
			if e != nil || total > 1024 || rem <= 0 || ver == math.MaxInt64 || f.VersionBefore != ver || f.VersionAfter != ver+1 || f.AvailableQtyRaw != rem || f.QtyRaw <= 0 || f.QtyRaw > rem || f.PriceRaw != o.PriceRaw ||
				f.PostSourceSequence <= source || f.PostBookSequence <= book || f.PostSourceSequence > r.CurrentSourceSequence || f.PostBookSequence > r.CurrentBookSequence || effects[f.EffectID] || trades[f.TradeID] {
				return BotMakerRosterReadV1{}, ErrOwnerModeInvalidV3
			}
			rem -= f.QtyRaw
			ver++
			source = f.PostSourceSequence
			book = f.PostBookSequence
			effects[f.EffectID] = true
			trades[f.TradeID] = true
		}
		var k struct {
			Kind string `json:"kind"`
		}
		if json.Unmarshal(o.Terminal, &k) != nil {
			return BotMakerRosterReadV1{}, ErrOwnerModeInvalidV3
		}
		switch o.OrderType {
		case "LIMIT":
			if o.FilledRaw != o.QtyRaw-rem {
				return BotMakerRosterReadV1{}, ErrOwnerModeInvalidV3
			}
			switch o.State {
			case "OPEN", "FILLED":
				if !ownerModeReadObjectV3(o.Terminal, &k, "kind") || k.Kind != "NONE" || o.OrderVersion != ver || o.RemainingRaw != rem || o.CanceledRaw != 0 ||
					(o.State == "OPEN" && rem <= 0) || (o.State == "FILLED" && rem != 0) {
					return BotMakerRosterReadV1{}, ErrOwnerModeInvalidV3
				}
			case "CANCELED":
				var c BotMakerCancelV1
				if !ownerModeReadObjectV3(o.Terminal, &c, "kind", "planSha256", "receiptSha256", "effectId", "nativeTxSha256", "grantEvidenceSha256", "versionBefore", "versionAfter", "qtyRaw", "postSourceSequence", "postBookSequence", "postSourceSha256", "postBookSha256") || c.Kind != "BOT_CANCEL" || !atomicV3ExitID(c.EffectID) ||
					!ownerModeDigestsV3(c.PlanSHA256, c.ReceiptSHA256, c.NativeTxSHA256, c.GrantEvidenceSHA256, c.PostSourceSHA256, c.PostBookSHA256) ||
					rem <= 0 || ver == math.MaxInt64 || c.VersionBefore != ver || c.VersionAfter != ver+1 || o.OrderVersion != ver+1 || o.RemainingRaw != 0 || o.CanceledRaw != rem || c.QtyRaw != rem ||
					c.PostSourceSequence <= source || c.PostBookSequence <= book || c.PostSourceSequence > r.CurrentSourceSequence || c.PostBookSequence > r.CurrentBookSequence {
					return BotMakerRosterReadV1{}, ErrOwnerModeInvalidV3
				}
			default:
				return BotMakerRosterReadV1{}, ErrOwnerModeInvalidV3
			}
		case "MARKET":
			var q struct {
				Kind          string `json:"kind"`
				PlanSHA256    string `json:"planSha256"`
				OutcomeSHA256 string `json:"outcomeSha256"`
			}
			if len(o.MakerFills) != 0 || o.State == "OPEN" || o.RemainingRaw != 0 ||
				!ownerModeReadObjectV3(o.Terminal, &q, "kind", "planSha256", "outcomeSha256") || q.Kind != "ORIGINAL_IOC" || q.PlanSHA256 != s.PlanSHA256 || q.OutcomeSHA256 != o.OriginalOutcomeSHA256 {
				return BotMakerRosterReadV1{}, ErrOwnerModeInvalidV3
			}
		default:
			return BotMakerRosterReadV1{}, ErrOwnerModeInvalidV3
		}
	}
	return r, nil
}
func decodeBotMakerOrderV1(raw []byte) (BotMakerOrderReadV1, error) {
	var o BotMakerOrderReadV1
	if !ownerModeReadObjectV3(raw, &o, "scope", "state", "orderType", "side", "priceRaw", "maxPriceRaw", "leverage", "qtyRaw", "filledRaw", "remainingRaw", "canceledRaw", "orderVersion", "originalOutcomeSha256", "originalTxSha256", "originalPostSourceSequence", "originalPostBookSequence", "originalPostSourceSha256", "originalPostBookSha256", "makerFills", "terminal") || (o.Side != "LONG" && o.Side != "SHORT") ||
		o.QtyRaw <= 0 || o.FilledRaw < 0 || o.FilledRaw > o.QtyRaw || o.RemainingRaw < 0 || o.RemainingRaw > o.QtyRaw-o.FilledRaw || o.CanceledRaw != o.QtyRaw-o.FilledRaw-o.RemainingRaw ||
		o.PriceRaw < 0 || o.MaxPriceRaw <= 0 || o.Leverage < 1 || o.Leverage > 100 || o.OrderVersion < 1 || o.OriginalPostSourceSequence < 1 || o.OriginalPostBookSequence < 1 || o.MakerFills == nil || len(o.MakerFills) > 64 ||
		!ownerModeDigestsV3(o.OriginalOutcomeSHA256, o.OriginalTxSHA256, o.OriginalPostSourceSHA256, o.OriginalPostBookSHA256) ||
		(o.State != "OPEN" && o.State != "CANCELED" && o.State != "FILLED") ||
		(o.State == "FILLED" && o.FilledRaw != o.QtyRaw) || (o.State == "CANCELED" && o.CanceledRaw <= 0) || (o.State == "OPEN" && (o.RemainingRaw <= 0 || o.CanceledRaw != 0)) {
		return BotMakerOrderReadV1{}, ErrOwnerModeInvalidV3
	}
	return o, nil
}
func decodeBotMakerFillV1(raw []byte) (BotMakerFillV1, error) {
	var f BotMakerFillV1
	if !ownerModeReadObjectV3(raw, &f, "planSha256", "outcomeSha256", "effectId", "tradeId", "receiptSha256", "nativeTxSha256", "versionBefore", "versionAfter", "availableQtyRaw", "qtyRaw", "priceRaw", "postSourceSequence", "postBookSequence", "postSourceSha256", "postBookSha256") || !atomicV3ExitID(f.EffectID) || !atomicV3ExitID(f.TradeID) ||
		!ownerModeDigestsV3(f.PlanSHA256, f.OutcomeSHA256, f.ReceiptSHA256, f.NativeTxSHA256, f.PostSourceSHA256, f.PostBookSHA256) {
		return BotMakerFillV1{}, ErrOwnerModeInvalidV3
	}
	return f, nil
}

type BotMakerRosterExpectedV1 struct {
	Entry BotMakerRosterEntryV1
	// An exact previously deliberately attempted native cancel, not inferred
	// from current absence; both empty for untouched or completely filled.
	CancelPlanSHA256, CancelGrantSHA256 string
}
type BotMakerRosterPinV1 struct {
	Scope                    BotMakerRosterScopeV1
	Current                  OwnerModeRecoveryPinV3
	CheckpointKey, RosterKey ed25519.PublicKey
	RosterSignerRef          string
	Orders                   []BotMakerRosterExpectedV1
	// Independently admitted role pin roster, not discovery. Includes actual
	// owner, maker, policy, bot grant, worker and consumption signer pins.
	OtherAuthorityRefs []string
	OtherAuthorityKeys []ed25519.PublicKey
}
type BotMakerRosterOriginalV1 struct {
	Kind  string
	Plan  []byte
	Reply AtomicV3SignedObservationReply
}
type BotMakerRosterInputsV1 struct {
	Reader, Checkpoint, CheckpointSignature, CurrentBook, CurrentSource []byte
	Originals                                                           []BotMakerRosterOriginalV1
}
type VerifiedBotMakerRosterV1 struct {
	reader []byte
	exp    int64
}

func (v VerifiedBotMakerRosterV1) Reader() ([]byte, int64, bool) {
	if len(v.reader) == 0 {
		return nil, 0, false
	}
	return bytes.Clone(v.reader), v.exp, true
}
func snapshotMakerRosterV1(p BotMakerRosterPinV1, in BotMakerRosterInputsV1) (BotMakerRosterPinV1, BotMakerRosterInputsV1, bool) {
	if len(p.CheckpointKey) != 32 || len(p.RosterKey) != 32 || len(p.Current.RecoverySigner) != 32 || len(p.Orders) < 1 || len(p.Orders) > 64 || len(p.OtherAuthorityRefs) == 0 || len(p.OtherAuthorityRefs) > 64 || len(p.OtherAuthorityRefs) != len(p.OtherAuthorityKeys) ||
		len(in.Reader) > 1<<20 || len(in.Checkpoint) == 0 || len(in.Checkpoint) > 8192 || len(in.CheckpointSignature) != 64 ||
		len(in.CurrentBook) == 0 || len(in.CurrentBook) > 1<<20 || len(in.CurrentSource) == 0 || len(in.CurrentSource) > 2<<20 || len(in.Originals) < 1 || len(in.Originals) > 1088 {
		return p, BotMakerRosterInputsV1{}, false
	}
	p.CheckpointKey = bytes.Clone(p.CheckpointKey)
	p.RosterKey = bytes.Clone(p.RosterKey)
	p.Current.RecoverySigner = bytes.Clone(p.Current.RecoverySigner)
	p.Orders = append([]BotMakerRosterExpectedV1(nil), p.Orders...)
	p.OtherAuthorityRefs = append([]string(nil), p.OtherAuthorityRefs...)
	p.OtherAuthorityKeys = append([]ed25519.PublicKey(nil), p.OtherAuthorityKeys...)
	for k, key := range p.OtherAuthorityKeys {
		if len(key) != 32 {
			return p, BotMakerRosterInputsV1{}, false
		}
		key = bytes.Clone(key)
		if bytes.Equal(key, make([]byte, 32)) || !ownerModeIDsV3(p.OtherAuthorityRefs[k]) || bytes.Equal(key, p.RosterKey) || p.OtherAuthorityRefs[k] == p.RosterSignerRef {
			return p, BotMakerRosterInputsV1{}, false
		}
		p.OtherAuthorityKeys[k] = key
	}
	in.Reader = bytes.Clone(in.Reader)
	in.Checkpoint = bytes.Clone(in.Checkpoint)
	in.CheckpointSignature = bytes.Clone(in.CheckpointSignature)
	in.CurrentBook = bytes.Clone(in.CurrentBook)
	in.CurrentSource = bytes.Clone(in.CurrentSource)
	in.Originals = append([]BotMakerRosterOriginalV1(nil), in.Originals...)
	total := 0
	for k, x := range in.Originals {
		if (x.Kind != "OPEN" && x.Kind != "CANCEL") || len(x.Plan) == 0 || len(x.Plan) > 128<<10 || len(x.Reply.Reader) == 0 || len(x.Reply.Reader) > 3<<20 ||
			len(x.Reply.Manifest) == 0 || len(x.Reply.Manifest) > 8192 || len(x.Reply.Signature) != 64 {
			return p, BotMakerRosterInputsV1{}, false
		}
		total += len(x.Plan) + len(x.Reply.Reader) + len(x.Reply.Manifest) + len(x.Reply.Signature)
		if total > 32<<20 {
			return p, BotMakerRosterInputsV1{}, false
		}
		x.Plan = bytes.Clone(x.Plan)
		x.Reply.Reader = bytes.Clone(x.Reply.Reader)
		x.Reply.Manifest = bytes.Clone(x.Reply.Manifest)
		x.Reply.Signature = bytes.Clone(x.Reply.Signature)
		in.Originals[k] = x
	}
	return p, in, true
}

type makerRosterOriginalVerifiedV1 struct {
	input  BotMakerRosterOriginalV1
	reader ownerModeRecoveryReadV3
	actual []byte
	exp    int64
}

func prepareMakerRosterObservationV1(p BotMakerRosterPinV1, in BotMakerRosterInputsV1, now int64) (BotMakerRosterManifestV1, VerifiedBotMakerRosterV1, error) {
	var blank BotMakerRosterManifestV1
	var z VerifiedBotMakerRosterV1
	fail := ErrOwnerModeInvalidV3
	h := p.Current
	if now < 1 || now >= h.ExpiresUnix || !p.Scope.Valid() || !ownerModeRecoveryPinValidV3(h) || !ownerModeIDsV3(p.RosterSignerRef) ||
		p.RosterSignerRef == h.CheckpointSignerRef || p.RosterSignerRef == h.RecoverySignerRef || bytes.Equal(p.RosterKey, p.CheckpointKey) || bytes.Equal(p.RosterKey, h.RecoverySigner) ||
		bytes.Equal(p.RosterKey, make([]byte, 32)) || bytes.Equal(p.CheckpointKey, h.RecoverySigner) || ownerModeDigestV3(p.CheckpointKey) != h.CheckpointSignerSHA256 ||
		p.Scope.ReleaseRef != h.ReleaseRef || p.Scope.ReleaseEpoch != h.ReleaseEpoch || p.Scope.Symbol != h.Symbol || p.Scope.WriterID != h.WriterID || p.Scope.WriterGeneration != h.WriterGeneration || p.Scope.LeaseSHA256 != h.LeaseSHA256 {
		return blank, z, fail
	}
	var cp botConsumptionCheckpointV1
	if !ownerModeDecodeV3(in.Checkpoint, &cp, 8192) || !ed25519.Verify(p.CheckpointKey, append([]byte("BITDX_FUTURES_V3_CHECKPOINT_V1\n"), in.Checkpoint...), in.CheckpointSignature) ||
		cp.Version != 3 || cp.CheckpointRef != h.CurrentCheckpointRef || cp.ReleaseRef != h.ReleaseRef || cp.ReleaseEpoch != h.ReleaseEpoch || cp.Symbol != h.Symbol ||
		cp.WriterID != h.WriterID || cp.WriterGeneration != h.WriterGeneration || cp.SourceSequence != h.CurrentSourceSequence || cp.BookSequence != h.CurrentBookSequence ||
		cp.SourceSHA256 != h.CurrentSourceSHA256 || cp.BookSHA256 != h.CurrentBookSHA256 || cp.ObservedUnix < 1 || cp.ObservedUnix > now || cp.ExpiresUnix != h.ExpiresUnix || cp.ExpiresUnix <= now ||
		ownerModeDigestV3(in.CurrentBook) != cp.BookSHA256 || ownerModeDigestV3(in.CurrentSource) != cp.SourceSHA256 {
		return blank, z, fail
	}
	r, e := DecodeBotMakerRosterV1(in.Reader)
	if e != nil || r.Scope() != p.Scope || len(r.Orders) != len(p.Orders) || r.CurrentSourceSequence != cp.SourceSequence || r.CurrentBookSequence != cp.BookSequence ||
		r.CurrentSourceSHA256 != cp.SourceSHA256 || r.CurrentBookSHA256 != cp.BookSHA256 || r.ReadExpiresUnix <= now {
		return blank, z, fail
	}
	minExp := cp.ExpiresUnix
	if r.ReadExpiresUnix < minExp {
		minExp = r.ReadExpiresUnix
	}
	originals := map[string]makerRosterOriginalVerifiedV1{}
	proofDigests := [][5]string{}
	for _, x := range in.Originals {
		ph := ownerModeDigestV3(x.Plan)
		if _, ok := originals[ph]; ok {
			return blank, z, fail
		}
		var v makerRosterOriginalVerifiedV1
		v.input = x
		if json.Unmarshal(x.Reply.Reader, &v.reader) != nil {
			return blank, z, fail
		}
		var ok bool
		if x.Kind == "OPEN" {
			y, e := VerifyOwnerModeRecoveryV3(h, x.Plan, x.Reply.Reader, x.Reply.Manifest, x.Reply.Signature, now)
			if e != nil {
				return blank, z, fail
			}
			v.actual, ok = y.OriginalOutcome()
			if !ok {
				return blank, z, fail
			}
			v.exp, ok = y.ObservationExpiresUnix()
		} else {
			y, e := VerifyAtomicV3ExitRecovery(h, x.Plan, x.Reply.Reader, x.Reply.Manifest, x.Reply.Signature, now)
			if e != nil {
				return blank, z, fail
			}
			v.actual, ok = y.OriginalReceipt()
			if !ok {
				return blank, z, fail
			}
			v.exp, ok = y.ObservationExpiresUnix()
		}
		if !ok || v.exp <= now || v.reader.PlanSHA256 != ph || v.reader.OutcomeSHA256 != ownerModeDigestV3(v.actual) ||
			v.reader.CurrentSourceSequence != cp.SourceSequence || v.reader.CurrentBookSequence != cp.BookSequence || v.reader.CurrentSourceSHA256 != cp.SourceSHA256 || v.reader.CurrentBookSHA256 != cp.BookSHA256 {
			return blank, z, fail
		}
		if v.exp < minExp {
			minExp = v.exp
		}
		originals[ph] = v
		proofDigests = append(proofDigests, [5]string{x.Kind, ph, ownerModeDigestV3(x.Reply.Reader), ownerModeDigestV3(x.Reply.Manifest), ownerModeDigestV3(x.Reply.Signature)})
	}
	// Reuse strict stock current-image decoder over actual independent signed
	// CURRENT bytes, not a fabricated historical plan-post image. First
	// original membership is additionally checked by the helper and all
	// further native effect/outcome memberships below.
	first, e := decodeBotMakerOrderV1(r.Orders[0])
	if e != nil {
		return blank, z, fail
	}
	var firstScope BotMakerRosterEntryV1
	if json.Unmarshal(first.Scope, &firstScope) != nil {
		return blank, z, fail
	}
	im, ok := readOwnerModeRecoveryImagesV3(h.ReleaseRef, h.Symbol, h.WriterID, h.ReleaseEpoch, h.WriterGeneration,
		ownerModeRecoveryReadV3{PostSourceSequence: cp.SourceSequence, PostBookSequence: cp.BookSequence, PostBookSHA256: cp.BookSHA256, PlanSHA256: firstScope.PlanSHA256, OutcomeSHA256: first.OriginalOutcomeSHA256}, in.CurrentBook, in.CurrentSource)
	if !ok {
		return blank, z, fail
	}
	var si ownerModeRecoverySourceImageV3
	if json.Unmarshal(in.CurrentSource, &si) != nil {
		return blank, z, fail
	}
	outcomes := map[string]string{}
	for _, raw := range si.Outcomes {
		var q ownerModeRecoveryOutcomeV3
		if !ownerModeReadObjectV3(raw, &q, "planSha256", "outcomeSha256") {
			return blank, z, fail
		}
		outcomes[q.PlanSHA256] = q.OutcomeSHA256
	}
	used := map[string]bool{}
	get := func(plan, outcome, kind string, seq, book int64, sh, bh string) (makerRosterOriginalVerifiedV1, bool) {
		x, ok := originals[plan]
		if !ok || x.input.Kind != kind || ownerModeDigestV3(x.actual) != outcome || outcomes[plan] != outcome ||
			x.reader.PostSourceSequence != seq || x.reader.PostBookSequence != book || x.reader.PostSourceSHA256 != sh || x.reader.PostBookSHA256 != bh {
			return x, false
		}
		used[plan] = true
		return x, true
	}
	for k, raw := range r.Orders {
		o, e := decodeBotMakerOrderV1(raw)
		if e != nil {
			return blank, z, fail
		}
		var s BotMakerRosterEntryV1
		if json.Unmarshal(o.Scope, &s) != nil || s != p.Orders[k].Entry {
			return blank, z, fail
		}
		x, ok := get(s.PlanSHA256, o.OriginalOutcomeSHA256, "OPEN", o.OriginalPostSourceSequence, o.OriginalPostBookSequence, o.OriginalPostSourceSHA256, o.OriginalPostBookSHA256)
		if !ok {
			return blank, z, fail
		}
		plan, e := DecodeOwnerModePlanV3(x.input.Plan)
		if e != nil || plan.Intent.OrderID != s.OrderID || plan.Intent.ClientID != s.ClientID || plan.Intent.OwnerID != p.Scope.OwnerID ||
			plan.Intent.OrderType != o.OrderType || plan.Intent.Side != o.Side || plan.Intent.QtyRaw != o.QtyRaw || plan.Intent.Leverage != o.Leverage || plan.Intent.LimitPriceRaw != o.PriceRaw ||
			plan.Intent.MaxPriceRaw != o.MaxPriceRaw || plan.Intent.MarginMode != "ISOLATED" || plan.Intent.ReduceOnly {
			return blank, z, fail
		}
		out, e := DecodeOwnerModeOutcomeV3(x.actual, plan)
		if e != nil || out.Outcome != "COMMITTED" {
			return blank, z, fail
		}
		if o.OrderType == "LIMIT" {
			if !plan.Intent.PostOnly || plan.Intent.TimeInForce != "GTC" || out.RestingRaw != o.QtyRaw || out.FilledRaw != 0 || out.CanceledRaw != 0 {
				return blank, z, fail
			}
		} else if plan.Intent.PostOnly || plan.Intent.TimeInForce != "IOC" || out.RestingRaw != 0 || out.FilledRaw != o.FilledRaw || out.CanceledRaw != o.CanceledRaw {
			return blank, z, fail
		}
		for _, fr := range o.MakerFills {
			f, e := decodeBotMakerFillV1(fr)
			if e != nil {
				return blank, z, fail
			}
			y, ok := get(f.PlanSHA256, f.OutcomeSHA256, "OPEN", f.PostSourceSequence, f.PostBookSequence, f.PostSourceSHA256, f.PostBookSHA256)
			if !ok {
				return blank, z, fail
			}
			mp, e := DecodeOwnerModePlanV3(y.input.Plan)
			if e != nil {
				return blank, z, fail
			}
			mo, e := DecodeOwnerModeOutcomeV3(y.actual, mp)
			if e != nil || mo.Outcome != "COMMITTED" {
				return blank, z, fail
			}
			n := 0
			for idx, q := range mp.Fills {
				if q.MakerOrderID != s.OrderID {
					continue
				}
				n++
				if idx >= len(mo.Fills) || q.MakerOwnerID != p.Scope.OwnerID || q.MakerSide != o.Side || q.MakerOrderVersion != f.VersionBefore || q.MakerAvailableQtyRaw != f.AvailableQtyRaw ||
					q.QtyRaw != f.QtyRaw || q.PriceRaw != f.PriceRaw || q.TradeID != f.TradeID || q.Effect.EffectID != f.EffectID || mo.Fills[idx].ReceiptSHA256 != f.ReceiptSHA256 || mo.Fills[idx].Effect.EffectID != f.EffectID {
					return blank, z, fail
				}
			}
			ef, ok := im.effects[f.EffectID]
			if n != 1 || !ok || ef.PlanSHA256 != f.PlanSHA256 || ef.ReceiptSHA256 != f.ReceiptSHA256 {
				return blank, z, fail
			}
		}
		if o.OrderType == "LIMIT" && o.State == "CANCELED" {
			var c BotMakerCancelV1
			if json.Unmarshal(o.Terminal, &c) != nil || !ownerModeDigestsV3(p.Orders[k].CancelPlanSHA256, p.Orders[k].CancelGrantSHA256) ||
				c.PlanSHA256 != p.Orders[k].CancelPlanSHA256 || c.GrantEvidenceSHA256 != p.Orders[k].CancelGrantSHA256 {
				return blank, z, fail
			}
			y, ok := get(c.PlanSHA256, c.ReceiptSHA256, "CANCEL", c.PostSourceSequence, c.PostBookSequence, c.PostSourceSHA256, c.PostBookSHA256)
			if !ok {
				return blank, z, fail
			}
			xp, e := DecodeAtomicV3CancelPlan(y.input.Plan)
			if e != nil || xp.Kind != "CANCEL" || xp.EffectID != c.EffectID || xp.First.OrderID != s.OrderID || xp.First.OwnerID != p.Scope.OwnerID || xp.First.Version != c.VersionBefore || xp.First.QtyRaw != c.QtyRaw {
				return blank, z, fail
			}
			ef, ok := im.effects[c.EffectID]
			if !ok || ef.PlanSHA256 != c.PlanSHA256 || ef.ReceiptSHA256 != c.ReceiptSHA256 {
				return blank, z, fail
			}
		} else if p.Orders[k].CancelPlanSHA256 != "" || p.Orders[k].CancelGrantSHA256 != "" {
			return blank, z, fail
		}
		row, exists := im.orders[s.OrderID]
		if o.State == "OPEN" {
			if !exists || row.Account != p.Scope.OwnerID || row.ClientID != s.ClientID || row.Side != o.Side || row.PriceRaw != o.PriceRaw || row.MaxPriceRaw != o.MaxPriceRaw ||
				row.QtyRaw != o.QtyRaw || row.FilledRaw != o.FilledRaw || row.RemainingRaw != o.RemainingRaw || row.Version != o.OrderVersion || row.Leverage != o.Leverage {
				return blank, z, fail
			}
		} else if exists {
			return blank, z, fail
		}
	}
	if len(used) != len(originals) || minExp <= now {
		return blank, z, fail
	}
	// Preserve exact supplied proof ordering; signed manifest binds it.
	phb, e := json.Marshal(proofDigests)
	if e != nil {
		return blank, z, fail
	}
	if now > math.MaxInt64-5 {
		return blank, z, fail
	}
	if minExp > now+5 {
		minExp = now + 5
	}
	m := BotMakerRosterManifestV1{1, p.RosterSignerRef, ownerModeDigestV3(in.Reader), ownerModeDigestV3(in.Checkpoint), ownerModeDigestV3(in.CheckpointSignature), ownerModeDigestV3(phb), now, minExp}
	return m, VerifiedBotMakerRosterV1{bytes.Clone(in.Reader), minExp}, nil
}

// Clone the bounded caller-supplied signed proof data before any DB wait.
// The independent concrete signer must supply its own actual reader bytes.
func SnapshotBotMakerRosterSigningInputsV1(p BotMakerRosterPinV1, in BotMakerRosterInputsV1) (BotMakerRosterPinV1, BotMakerRosterInputsV1, bool) {
	if len(in.Reader) != 0 {
		return p, BotMakerRosterInputsV1{}, false
	}
	return snapshotMakerRosterV1(p, in)
}
func PrepareBotMakerRosterManifestV1(p BotMakerRosterPinV1, in BotMakerRosterInputsV1, now int64) ([]byte, error) {
	p, in, ok := snapshotMakerRosterV1(p, in)
	if !ok {
		return nil, ErrOwnerModeInvalidV3
	}
	m, _, e := prepareMakerRosterObservationV1(p, in, now)
	if e != nil {
		return nil, e
	}
	return json.Marshal(m)
}
func VerifyBotMakerRosterV1(p BotMakerRosterPinV1, in BotMakerRosterInputsV1, manifest, sig []byte, now int64) (VerifiedBotMakerRosterV1, error) {
	var z VerifiedBotMakerRosterV1
	p, in, ok := snapshotMakerRosterV1(p, in)
	if !ok || len(manifest) == 0 || len(manifest) > 8192 || len(sig) != 64 {
		return z, ErrOwnerModeInvalidV3
	}
	manifest = bytes.Clone(manifest)
	sig = bytes.Clone(sig)
	var m BotMakerRosterManifestV1
	if !ownerModeDecodeV3(manifest, &m, 8192) || m.ObservedUnix < 1 || m.ObservedUnix > now || m.ExpiresUnix <= now || !ed25519.Verify(p.RosterKey, append([]byte(BotMakerRosterDomainV1), manifest...), sig) {
		return z, ErrOwnerModeInvalidV3
	}
	expected, v, e := prepareMakerRosterObservationV1(p, in, m.ObservedUnix)
	if e != nil || expected != m || v.exp <= now {
		return z, ErrOwnerModeInvalidV3
	}
	return v, nil
}

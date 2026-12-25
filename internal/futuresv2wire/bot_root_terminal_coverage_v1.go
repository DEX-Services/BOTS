package futuresv2wire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"math"
)

const BotRootTerminalCoverageDomainV1 = "BITDX_FUTURES_V3_BOT_ROOT_TERMINAL_COVERAGE_V1\n"

type BotRootTerminalScopeV1 struct {
	ReaderApprovalRef string `json:"readerApprovalRef"`
	BotID             string `json:"botId"`
	OwnerID           string `json:"ownerId"`
	BotSpecSHA256     string `json:"botSpecSha256"`
	RootSHA256        string `json:"rootSha256"`
	RootRosterSHA256  string `json:"rootRosterSha256"`
	ReleaseRef        string `json:"releaseRef"`
	ReleaseEpoch      int64  `json:"releaseEpoch"`
	Symbol            string `json:"symbol"`
	WriterID          string `json:"writerId"`
	WriterGeneration  int64  `json:"writerGeneration"`
	LeaseSHA256       string `json:"leaseSha256"`
}

type BotRootTerminalEntryV1 struct {
	BotMakerRosterEntryV1
	OriginalOutcomeSHA256     string `json:"originalOutcomeSha256"`
	CancelPlanSHA256          string `json:"cancelPlanSha256"`
	CancelGrantEvidenceSHA256 string `json:"cancelGrantEvidenceSha256"`
	CancelReceiptSHA256       string `json:"cancelReceiptSha256"`
}

type BotRootTerminalOrderReadV1 struct {
	Scope            json.RawMessage `json:"scope"`
	State            string          `json:"state"`
	OrderType        string          `json:"orderType"`
	Side             string          `json:"side"`
	PriceRaw         int64           `json:"priceRaw"`
	MaxPriceRaw      int64           `json:"maxPriceRaw"`
	Leverage         int64           `json:"leverage"`
	QtyRaw           int64           `json:"qtyRaw"`
	FilledRaw        int64           `json:"filledRaw"`
	RemainingRaw     int64           `json:"remainingRaw"`
	CanceledRaw      int64           `json:"canceledRaw"`
	OrderVersion     int64           `json:"orderVersion"`
	OriginalTxSHA256 string          `json:"originalTxSha256"`
	CancelTxSHA256   string          `json:"cancelTxSha256"`
}

type BotRootTerminalManifestV1 struct {
	Version           int    `json:"version"`
	SignerRef         string `json:"signerRef"`
	ReaderSHA256      string `json:"readerSha256"`
	BatchProofsSHA256 string `json:"batchProofsSha256"`
	ObservedUnix      int64  `json:"observedUnix"`
	ExpiresUnix       int64  `json:"expiresUnix"`
}

type BotRootTerminalReadV1 struct {
	Version int `json:"version"`
	BotRootTerminalScopeV1
	CurrentSourceSequence int64             `json:"currentSourceSequence"`
	CurrentBookSequence   int64             `json:"currentBookSequence"`
	CurrentSourceSHA256   string            `json:"currentSourceSha256"`
	CurrentBookSHA256     string            `json:"currentBookSha256"`
	ReadExpiresUnix       int64             `json:"readExpiresUnix"`
	OpeningCount          int               `json:"openingCount"`
	CancelCount           int               `json:"cancelCount"`
	Orders                []json.RawMessage `json:"orders"`
}

func (s BotRootTerminalScopeV1) Valid() bool {
	return ownerModeIDsV3(s.ReaderApprovalRef, s.BotID, s.OwnerID, s.ReleaseRef, s.WriterID) && ownerModeDigestsV3(s.BotSpecSHA256, s.RootSHA256, s.RootRosterSHA256, s.LeaseSHA256) &&
		ownerModeStockV3(s.Symbol) && s.ReleaseEpoch > 0 && s.WriterGeneration > 0
}
func (r BotRootTerminalReadV1) Scope() BotRootTerminalScopeV1 { return r.BotRootTerminalScopeV1 }
func decodeBotRootTerminalOrderV1(raw []byte) (BotRootTerminalOrderReadV1, BotRootTerminalEntryV1, error) {
	var o BotRootTerminalOrderReadV1
	var s BotRootTerminalEntryV1
	if !ownerModeReadObjectV3(raw, &o, "scope", "state", "orderType", "side", "priceRaw", "maxPriceRaw", "leverage", "qtyRaw", "filledRaw", "remainingRaw", "canceledRaw", "orderVersion", "originalTxSha256", "cancelTxSha256") ||
		!ownerModeReadObjectV3(o.Scope, &s, "orderId", "clientId", "childPlanId", "cycleBindingSha256", "planSha256", "grantEvidenceSha256", "originalOutcomeSha256", "cancelPlanSha256", "cancelGrantEvidenceSha256", "cancelReceiptSha256") || !ownerModeIDsV3(s.OrderID, s.ClientID) ||
		!ownerModeDigestsV3(s.ChildPlanID, s.CycleBindingSHA256, s.PlanSHA256, s.GrantEvidenceSHA256, s.OriginalOutcomeSHA256, o.OriginalTxSHA256) ||
		(o.State != "FILLED" && o.State != "CANCELED") || (o.Side != "LONG" && o.Side != "SHORT") || o.QtyRaw <= 0 || o.FilledRaw < 0 || o.FilledRaw > o.QtyRaw ||
		o.RemainingRaw != 0 || o.CanceledRaw != o.QtyRaw-o.FilledRaw || o.OrderVersion < 1 || o.Leverage < 1 || o.Leverage > 100 || o.PriceRaw < 0 || o.MaxPriceRaw <= 0 ||
		(o.State == "FILLED" && o.FilledRaw != o.QtyRaw) || (o.State == "CANCELED" && o.CanceledRaw <= 0) {
		return o, s, ErrOwnerModeInvalidV3
	}
	if o.OrderType == "LIMIT" && o.State == "CANCELED" {
		if !ownerModeDigestsV3(s.CancelPlanSHA256, s.CancelGrantEvidenceSHA256, s.CancelReceiptSHA256, o.CancelTxSHA256) {
			return o, s, ErrOwnerModeInvalidV3
		}
	} else if (o.OrderType != "LIMIT" && o.OrderType != "MARKET") || s.CancelPlanSHA256 != "" || s.CancelGrantEvidenceSHA256 != "" || s.CancelReceiptSHA256 != "" || o.CancelTxSHA256 != "" {
		return o, s, ErrOwnerModeInvalidV3
	}
	return o, s, nil
}
func DecodeBotRootTerminalReadV1(raw []byte) (BotRootTerminalReadV1, error) {
	var r BotRootTerminalReadV1
	if len(raw) == 0 || len(raw) > 2<<20 || !ownerModeReadObjectV3(raw, &r, "version", "readerApprovalRef", "botId", "ownerId", "botSpecSha256", "rootSha256", "rootRosterSha256", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "leaseSha256", "currentSourceSequence", "currentBookSequence", "currentSourceSha256", "currentBookSha256", "readExpiresUnix", "openingCount", "cancelCount", "orders") ||
		r.Version != 1 || !r.Scope().Valid() || r.CurrentSourceSequence < 1 || r.CurrentBookSequence < 1 || r.ReadExpiresUnix < 1 ||
		!ownerModeDigestsV3(r.CurrentSourceSHA256, r.CurrentBookSHA256) || r.OpeningCount < 1 || r.OpeningCount > 1024 || r.OpeningCount != len(r.Orders) || r.CancelCount < 0 || r.CancelCount > r.OpeningCount {
		return BotRootTerminalReadV1{}, ErrOwnerModeInvalidV3
	}
	ids, plans := map[string]bool{}, map[string]bool{}
	c := 0
	for _, b := range r.Orders {
		_, s, e := decodeBotRootTerminalOrderV1(b)
		if e != nil || ids[s.OrderID] || plans[s.PlanSHA256] || s.OrderID != OwnerModeOrderIDV3(r.Symbol, r.ReleaseRef, r.OwnerID, s.ClientID) {
			return BotRootTerminalReadV1{}, ErrOwnerModeInvalidV3
		}
		ids[s.OrderID] = true
		plans[s.PlanSHA256] = true
		if s.CancelPlanSHA256 != "" {
			c++
		}
	}
	if c != r.CancelCount {
		return BotRootTerminalReadV1{}, ErrOwnerModeInvalidV3
	}
	return r, nil
}

// Separate independently configured root inventory coverage signer,
// approved complete root and all exact independently scoped batch pins.
// No proof of legacy/older-release worker fence comes from these bytes.
type BotRootTerminalCoveragePinV1 struct {
	Scope              BotRootTerminalScopeV1
	Current            OwnerModeRecoveryPinV3
	CoverageSignerRef  string
	CoverageKey        ed25519.PublicKey
	OtherAuthorityRefs []string
	OtherAuthorityKeys []ed25519.PublicKey
	Expected           []BotRootTerminalEntryV1
	BatchPins          []BotMakerRosterPinV1
}
type BotRootTerminalBatchInputV1 struct {
	Inputs              BotMakerRosterInputsV1
	Manifest, Signature []byte
}
type BotRootTerminalCoverageInputsV1 struct {
	Reader  []byte
	Batches []BotRootTerminalBatchInputV1
}
type VerifiedBotRootTerminalCoverageV1 struct {
	reader []byte
	exp    int64
}

func (v VerifiedBotRootTerminalCoverageV1) Reader() ([]byte, int64, bool) {
	if len(v.reader) == 0 {
		return nil, 0, false
	}
	return bytes.Clone(v.reader), v.exp, true
}

// Own the bounded independently provisioned configuration before a signer
// stores it, independently of any caller-supplied proof or DB wait.
func OwnBotRootTerminalCoveragePinV1(p BotRootTerminalCoveragePinV1) (BotRootTerminalCoveragePinV1, bool) {
	var z BotRootTerminalCoveragePinV1
	if len(p.CoverageKey) != 32 || len(p.Current.RecoverySigner) != 32 || len(p.Expected) < 1 || len(p.Expected) > 1024 ||
		len(p.OtherAuthorityRefs) < 1 || len(p.OtherAuthorityRefs) > 64 || len(p.OtherAuthorityRefs) != len(p.OtherAuthorityKeys) || len(p.BatchPins) < 1 || len(p.BatchPins) > 1024 {
		return z, false
	}
	p.CoverageKey = bytes.Clone(p.CoverageKey)
	p.Current.RecoverySigner = bytes.Clone(p.Current.RecoverySigner)
	p.Expected = append([]BotRootTerminalEntryV1(nil), p.Expected...)
	p.OtherAuthorityRefs = append([]string(nil), p.OtherAuthorityRefs...)
	p.OtherAuthorityKeys = append([]ed25519.PublicKey(nil), p.OtherAuthorityKeys...)
	for k, x := range p.OtherAuthorityKeys {
		if len(x) != 32 {
			return z, false
		}
		x = bytes.Clone(x)
		if bytes.Equal(x, make([]byte, 32)) || bytes.Equal(x, p.CoverageKey) || p.OtherAuthorityRefs[k] == p.CoverageSignerRef || !ownerModeIDsV3(p.OtherAuthorityRefs[k]) {
			return z, false
		}
		p.OtherAuthorityKeys[k] = x
	}
	p.BatchPins = append([]BotMakerRosterPinV1(nil), p.BatchPins...)
	n := 0
	for k, b := range p.BatchPins {
		if len(b.CheckpointKey) != 32 || len(b.RosterKey) != 32 || len(b.Current.RecoverySigner) != 32 || len(b.Orders) < 1 || len(b.Orders) > 64 ||
			len(b.OtherAuthorityRefs) < 1 || len(b.OtherAuthorityRefs) > 64 || len(b.OtherAuthorityRefs) != len(b.OtherAuthorityKeys) {
			return z, false
		}
		n += len(b.Orders)
		if n > 1024 {
			return z, false
		}
		b.CheckpointKey = bytes.Clone(b.CheckpointKey)
		b.RosterKey = bytes.Clone(b.RosterKey)
		b.Current.RecoverySigner = bytes.Clone(b.Current.RecoverySigner)
		b.Orders = append([]BotMakerRosterExpectedV1(nil), b.Orders...)
		b.OtherAuthorityRefs = append([]string(nil), b.OtherAuthorityRefs...)
		b.OtherAuthorityKeys = append([]ed25519.PublicKey(nil), b.OtherAuthorityKeys...)
		for i, x := range b.OtherAuthorityKeys {
			if len(x) != 32 {
				return z, false
			}
			b.OtherAuthorityKeys[i] = bytes.Clone(x)
		}
		p.BatchPins[k] = b
	}
	if n != len(p.Expected) {
		return z, false
	}
	return p, true
}

func snapshotRootTerminalV1(p BotRootTerminalCoveragePinV1, in BotRootTerminalCoverageInputsV1) (BotRootTerminalCoveragePinV1, BotRootTerminalCoverageInputsV1, bool) {
	p, owned := OwnBotRootTerminalCoveragePinV1(p)
	if !owned {
		return p, BotRootTerminalCoverageInputsV1{}, false
	}
	if len(p.CoverageKey) != 32 || len(p.Current.RecoverySigner) != 32 || len(p.Expected) < 1 || len(p.Expected) > 1024 ||
		len(p.OtherAuthorityRefs) < 1 || len(p.OtherAuthorityRefs) > 64 || len(p.OtherAuthorityRefs) != len(p.OtherAuthorityKeys) ||
		len(p.BatchPins) < 1 || len(p.BatchPins) > 1024 || len(p.BatchPins) != len(in.Batches) || len(in.Reader) > 2<<20 {
		return p, BotRootTerminalCoverageInputsV1{}, false
	}
	// Bound aggregate total before cloning any large proof inputs. Overflow
	// is an implementation safety refusal, never evidence of fewer orders.
	total := len(in.Reader)
	add := func(n int) bool {
		if n < 0 || n > (64<<20)-total {
			return false
		}
		total += n
		return true
	}
	for _, b := range in.Batches {
		x := b.Inputs
		if len(b.Manifest) == 0 || len(b.Manifest) > 8192 || len(b.Signature) != 64 || len(x.Originals) < 1 || len(x.Originals) > 1088 ||
			!add(len(b.Manifest)) || !add(len(b.Signature)) || !add(len(x.Reader)) || !add(len(x.Checkpoint)) || !add(len(x.CheckpointSignature)) ||
			!add(len(x.CurrentBook)) || !add(len(x.CurrentSource)) {
			return p, BotRootTerminalCoverageInputsV1{}, false
		}
		for _, o := range x.Originals {
			if !add(len(o.Plan)) || !add(len(o.Reply.Reader)) || !add(len(o.Reply.Manifest)) || !add(len(o.Reply.Signature)) {
				return p, BotRootTerminalCoverageInputsV1{}, false
			}
		}
	}
	p.CoverageKey = bytes.Clone(p.CoverageKey)
	p.Current.RecoverySigner = bytes.Clone(p.Current.RecoverySigner)
	p.OtherAuthorityRefs = append([]string(nil), p.OtherAuthorityRefs...)
	p.OtherAuthorityKeys = append([]ed25519.PublicKey(nil), p.OtherAuthorityKeys...)
	for k, x := range p.OtherAuthorityKeys {
		if len(x) != 32 {
			return p, BotRootTerminalCoverageInputsV1{}, false
		}
		x = bytes.Clone(x)
		if bytes.Equal(x, make([]byte, 32)) || bytes.Equal(x, p.CoverageKey) || p.OtherAuthorityRefs[k] == p.CoverageSignerRef || !ownerModeIDsV3(p.OtherAuthorityRefs[k]) {
			return p, BotRootTerminalCoverageInputsV1{}, false
		}
		p.OtherAuthorityKeys[k] = x
	}
	p.Expected = append([]BotRootTerminalEntryV1(nil), p.Expected...)
	p.BatchPins = append([]BotMakerRosterPinV1(nil), p.BatchPins...)
	in.Reader = bytes.Clone(in.Reader)
	in.Batches = append([]BotRootTerminalBatchInputV1(nil), in.Batches...)
	for k, b := range in.Batches {
		pin, x, ok := snapshotMakerRosterV1(p.BatchPins[k], b.Inputs)
		if !ok {
			return p, BotRootTerminalCoverageInputsV1{}, false
		}
		p.BatchPins[k] = pin
		b.Inputs = x
		b.Manifest = bytes.Clone(b.Manifest)
		b.Signature = bytes.Clone(b.Signature)
		in.Batches[k] = b
	}
	return p, in, true
}
func sameRootTerminalCurrentV1(a, b OwnerModeRecoveryPinV3) bool {
	return a.ReleaseRef == b.ReleaseRef && a.ReleaseEpoch == b.ReleaseEpoch && a.Symbol == b.Symbol && a.WriterID == b.WriterID && a.WriterGeneration == b.WriterGeneration &&
		a.LeaseSHA256 == b.LeaseSHA256 && a.CurrentCheckpointRef == b.CurrentCheckpointRef && a.CurrentSourceSequence == b.CurrentSourceSequence && a.CurrentBookSequence == b.CurrentBookSequence &&
		a.CurrentSourceSHA256 == b.CurrentSourceSHA256 && a.CurrentBookSHA256 == b.CurrentBookSHA256 && a.CheckpointSignerRef == b.CheckpointSignerRef && a.CheckpointSignerSHA256 == b.CheckpointSignerSHA256 &&
		a.RecoverySignerRef == b.RecoverySignerRef && bytes.Equal(a.RecoverySigner, b.RecoverySigner) && a.ExpiresUnix == b.ExpiresUnix
}
func prepareRootTerminalV1(p BotRootTerminalCoveragePinV1, in BotRootTerminalCoverageInputsV1, now int64) (BotRootTerminalManifestV1, VerifiedBotRootTerminalCoverageV1, error) {
	var blank BotRootTerminalManifestV1
	var z VerifiedBotRootTerminalCoverageV1
	fail := ErrOwnerModeInvalidV3
	h := p.Current
	if now < 1 || now >= h.ExpiresUnix || !p.Scope.Valid() || !ownerModeRecoveryPinValidV3(h) || !ownerModeIDsV3(p.CoverageSignerRef) ||
		p.CoverageSignerRef == h.CheckpointSignerRef || p.CoverageSignerRef == h.RecoverySignerRef || bytes.Equal(p.CoverageKey, h.RecoverySigner) ||
		bytes.Equal(p.CoverageKey, make([]byte, 32)) || ownerModeDigestV3(p.CoverageKey) == h.CheckpointSignerSHA256 ||
		p.Scope.ReleaseRef != h.ReleaseRef || p.Scope.ReleaseEpoch != h.ReleaseEpoch || p.Scope.Symbol != h.Symbol || p.Scope.WriterID != h.WriterID || p.Scope.WriterGeneration != h.WriterGeneration || p.Scope.LeaseSHA256 != h.LeaseSHA256 {
		return blank, z, fail
	}
	r, e := DecodeBotRootTerminalReadV1(in.Reader)
	if e != nil || r.Scope() != p.Scope || r.CurrentSourceSequence != h.CurrentSourceSequence || r.CurrentBookSequence != h.CurrentBookSequence ||
		r.CurrentSourceSHA256 != h.CurrentSourceSHA256 || r.CurrentBookSHA256 != h.CurrentBookSHA256 || r.ReadExpiresUnix <= now || len(r.Orders) != len(p.Expected) {
		return blank, z, fail
	}
	minExp := min(r.ReadExpiresUnix, h.ExpiresUnix)
	offset := 0
	proofs := [][3]string{}
	for k, b := range in.Batches {
		pin := p.BatchPins[k]
		s := pin.Scope
		if !sameRootTerminalCurrentV1(pin.Current, h) || s.BotID != p.Scope.BotID || s.OwnerID != p.Scope.OwnerID || s.BotSpecSHA256 != p.Scope.BotSpecSHA256 ||
			s.RootSHA256 != p.Scope.RootSHA256 || s.ReleaseRef != p.Scope.ReleaseRef || s.ReleaseEpoch != p.Scope.ReleaseEpoch || s.Symbol != p.Scope.Symbol || s.WriterID != p.Scope.WriterID ||
			s.WriterGeneration != p.Scope.WriterGeneration || s.LeaseSHA256 != p.Scope.LeaseSHA256 || p.CoverageSignerRef == pin.RosterSignerRef || bytes.Equal(p.CoverageKey, pin.RosterKey) {
			return blank, z, fail
		}
		// Root signer must not alias any independently admitted batch role.
		for n, key := range pin.OtherAuthorityKeys {
			if bytes.Equal(key, p.CoverageKey) || pin.OtherAuthorityRefs[n] == p.CoverageSignerRef {
				return blank, z, fail
			}
		}
		v, e := VerifyBotMakerRosterV1(pin, b.Inputs, b.Manifest, b.Signature, now)
		if e != nil {
			return blank, z, fail
		}
		raw, exp, ok := v.Reader()
		if !ok || exp <= now {
			return blank, z, fail
		}
		if exp < minExp {
			minExp = exp
		}
		batch, e := DecodeBotMakerRosterV1(raw)
		if e != nil || len(batch.Orders) != len(pin.Orders) {
			return blank, z, fail
		}
		for n, rb := range batch.Orders {
			if offset >= len(r.Orders) {
				return blank, z, fail
			}
			rootRow, expected, e := decodeBotRootTerminalOrderV1(r.Orders[offset])
			if e != nil || expected != p.Expected[offset] || pin.Orders[n].Entry != expected.BotMakerRosterEntryV1 ||
				pin.Orders[n].CancelPlanSHA256 != expected.CancelPlanSHA256 || pin.Orders[n].CancelGrantSHA256 != expected.CancelGrantEvidenceSHA256 {
				return blank, z, fail
			}
			o, e := decodeBotMakerOrderV1(rb)
			if e != nil || o.State != rootRow.State || o.OrderType != rootRow.OrderType || o.Side != rootRow.Side ||
				o.PriceRaw != rootRow.PriceRaw || o.MaxPriceRaw != rootRow.MaxPriceRaw || o.Leverage != rootRow.Leverage || o.QtyRaw != rootRow.QtyRaw || o.FilledRaw != rootRow.FilledRaw ||
				o.RemainingRaw != rootRow.RemainingRaw || o.CanceledRaw != rootRow.CanceledRaw || o.OrderVersion != rootRow.OrderVersion || o.OriginalOutcomeSHA256 != expected.OriginalOutcomeSHA256 ||
				o.OriginalTxSHA256 != rootRow.OriginalTxSHA256 {
				return blank, z, fail
			}
			if expected.CancelPlanSHA256 != "" {
				var c BotMakerCancelV1
				if json.Unmarshal(o.Terminal, &c) != nil || c.PlanSHA256 != expected.CancelPlanSHA256 || c.GrantEvidenceSHA256 != expected.CancelGrantEvidenceSHA256 ||
					c.ReceiptSHA256 != expected.CancelReceiptSHA256 || c.NativeTxSHA256 != rootRow.CancelTxSHA256 {
					return blank, z, fail
				}
			}
			offset++
		}
		proofs = append(proofs, [3]string{ownerModeDigestV3(raw), ownerModeDigestV3(b.Manifest), ownerModeDigestV3(b.Signature)})
	}
	if offset != len(r.Orders) || minExp <= now || now > math.MaxInt64-5 {
		return blank, z, fail
	}
	if minExp > now+5 {
		minExp = now + 5
	}
	pb, e := json.Marshal(proofs)
	if e != nil {
		return blank, z, fail
	}
	return BotRootTerminalManifestV1{1, p.CoverageSignerRef, ownerModeDigestV3(in.Reader), ownerModeDigestV3(pb), now, minExp}, VerifiedBotRootTerminalCoverageV1{bytes.Clone(in.Reader), minExp}, nil
}
func SnapshotBotRootTerminalSigningInputsV1(p BotRootTerminalCoveragePinV1, in BotRootTerminalCoverageInputsV1) (BotRootTerminalCoveragePinV1, BotRootTerminalCoverageInputsV1, bool) {
	if len(in.Reader) != 0 {
		return p, BotRootTerminalCoverageInputsV1{}, false
	}
	return snapshotRootTerminalV1(p, in)
}
func PrepareBotRootTerminalManifestV1(p BotRootTerminalCoveragePinV1, in BotRootTerminalCoverageInputsV1, now int64) ([]byte, error) {
	p, in, ok := snapshotRootTerminalV1(p, in)
	if !ok {
		return nil, ErrOwnerModeInvalidV3
	}
	m, _, e := prepareRootTerminalV1(p, in, now)
	if e != nil {
		return nil, e
	}
	return json.Marshal(m)
}
func VerifyBotRootTerminalCoverageV1(p BotRootTerminalCoveragePinV1, in BotRootTerminalCoverageInputsV1, manifest, sig []byte, now int64) (VerifiedBotRootTerminalCoverageV1, error) {
	var z VerifiedBotRootTerminalCoverageV1
	p, in, ok := snapshotRootTerminalV1(p, in)
	if !ok || len(manifest) == 0 || len(manifest) > 8192 || len(sig) != 64 {
		return z, ErrOwnerModeInvalidV3
	}
	manifest, sig = bytes.Clone(manifest), bytes.Clone(sig)
	var m BotRootTerminalManifestV1
	if !ownerModeDecodeV3(manifest, &m, 8192) || m.ObservedUnix < 1 || m.ObservedUnix > now || m.ExpiresUnix <= now ||
		!ed25519.Verify(p.CoverageKey, append([]byte(BotRootTerminalCoverageDomainV1), manifest...), sig) {
		return z, ErrOwnerModeInvalidV3
	}
	expected, v, e := prepareRootTerminalV1(p, in, m.ObservedUnix)
	if e != nil || expected != m || v.exp <= now {
		return z, ErrOwnerModeInvalidV3
	}
	return v, nil
}

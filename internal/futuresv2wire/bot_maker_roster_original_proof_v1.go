package futuresv2wire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
)

const BotMakerRosterOriginalReadLimitV1 = 64 << 20
const BotMakerRosterOriginalProofPathV1 = "/internal/v3/futures/bot/maker-roster-original-proofs"
const BotMakerRosterOriginalProofRequestLimitV1 = 16 << 10
const BotMakerRosterOriginalProofReplyLimitV1 = 48 << 20

// Fixed independent scope. Roster contains exact complete ordered native
// membership and checkpoint/recovery/roster signer pins, plus independently
// approved distinct authority pins. The new approval ties this same roster,
// plan read, lease and exact approved head to separate recovery custody.
type BotMakerRosterOriginalProofPinV1 struct {
	Roster                                           BotMakerRosterPinV1
	PlanReaderApprovalRef, RecoveryReaderApprovalRef string
}
type BotMakerRosterOriginalProofRequestV1 struct {
	Scope                     BotMakerRosterScopeV1 `json:"scope"`
	PlanReaderApprovalRef     string                `json:"planReaderApprovalRef"`
	RecoveryReaderApprovalRef string                `json:"recoveryReaderApprovalRef"`
	RosterReaderSHA256        string                `json:"rosterReaderSha256"`
	PlanReaderSHA256          string                `json:"planReaderSha256"`
	Checkpoint                []byte                `json:"checkpoint"`
	CheckpointSignature       []byte                `json:"checkpointSignature"`
}
type BotMakerRosterOriginalProofReplyV1 struct {
	RosterReaderSHA256  string                           `json:"rosterReaderSha256"`
	PlanReaderSHA256    string                           `json:"planReaderSha256"`
	ReadExpiresUnix     int64                            `json:"readExpiresUnix"`
	Checkpoint          []byte                           `json:"checkpoint"`
	CheckpointSignature []byte                           `json:"checkpointSignature"`
	CurrentBook         []byte                           `json:"currentBook"`
	CurrentSource       []byte                           `json:"currentSource"`
	Originals           []AtomicV3SignedObservationReply `json:"originals"`
}
type botMakerRosterOriginalReadRawV1 struct {
	Version                   int               `json:"version"`
	RecoveryReaderApprovalRef string            `json:"recoveryReaderApprovalRef"`
	PlanReaderApprovalRef     string            `json:"planReaderApprovalRef"`
	RosterReaderApprovalRef   string            `json:"rosterReaderApprovalRef"`
	RosterSHA256              string            `json:"rosterSha256"`
	RosterReaderSHA256        string            `json:"rosterReaderSha256"`
	PlanReaderSHA256          string            `json:"planReaderSha256"`
	CurrentCheckpointRef      string            `json:"currentCheckpointRef"`
	CheckpointSignerRef       string            `json:"checkpointSignerRef"`
	CheckpointSignerSHA256    string            `json:"checkpointSignerSha256"`
	RecoverySignerRef         string            `json:"recoverySignerRef"`
	RecoverySignerSHA256      string            `json:"recoverySignerSha256"`
	ReadExpiresUnix           int64             `json:"readExpiresUnix"`
	RosterBytes               string            `json:"rosterBytes"`
	PlanBytes                 string            `json:"planBytes"`
	CurrentBookBytes          string            `json:"currentBookBytes"`
	CurrentSourceBytes        string            `json:"currentSourceBytes"`
	Originals                 []json.RawMessage `json:"originals"`
}
type botMakerRosterOriginalItemRawV1 struct {
	Kind        string `json:"kind"`
	PlanSHA256  string `json:"planSha256"`
	ReaderBytes string `json:"readerBytes"`
}
type BotMakerRosterOriginalReadItemV1 struct {
	Kind, PlanSHA256 string
	Plan, Reader     []byte
}
type BotMakerRosterOriginalReadV1 struct {
	RosterReaderSHA256, PlanReaderSHA256          string
	ReadExpiresUnix                               int64
	Roster, PlanBytes, CurrentBook, CurrentSource []byte
	Originals                                     []BotMakerRosterOriginalReadItemV1
}

// Independent external role/key roster must include the applicable owner,
// maker, policy, worker and other admitted roles. This enforces key/ref
// separation; it cannot prove actual separate custody. No key is minted.
func OwnBotMakerRosterOriginalProofPinV1(p BotMakerRosterOriginalProofPinV1) (BotMakerRosterOriginalProofPinV1, bool) {
	var z BotMakerRosterOriginalProofPinV1
	b := p.Roster
	if len(b.Current.RecoverySigner) != 32 || len(b.CheckpointKey) != 32 || len(b.RosterKey) != 32 || len(b.Orders) < 1 || len(b.Orders) > 64 || len(b.OtherAuthorityRefs) < 1 || len(b.OtherAuthorityRefs) > 64 || len(b.OtherAuthorityKeys) != len(b.OtherAuthorityRefs) {
		return z, false
	}
	b.Current.RecoverySigner = bytes.Clone(b.Current.RecoverySigner)
	b.CheckpointKey = bytes.Clone(b.CheckpointKey)
	b.RosterKey = bytes.Clone(b.RosterKey)
	b.Orders = append([]BotMakerRosterExpectedV1(nil), b.Orders...)
	b.OtherAuthorityRefs = append([]string(nil), b.OtherAuthorityRefs...)
	b.OtherAuthorityKeys = append([]ed25519.PublicKey(nil), b.OtherAuthorityKeys...)
	h := b.Current
	if !b.Scope.Valid() || !ownerModeRecoveryPinValidV3(h) || !ownerModeIDsV3(p.PlanReaderApprovalRef, p.RecoveryReaderApprovalRef, b.RosterSignerRef) || p.PlanReaderApprovalRef == p.RecoveryReaderApprovalRef || p.PlanReaderApprovalRef == b.Scope.ReaderApprovalRef || p.RecoveryReaderApprovalRef == b.Scope.ReaderApprovalRef ||
		b.Scope.ReleaseRef != h.ReleaseRef || b.Scope.ReleaseEpoch != h.ReleaseEpoch || b.Scope.Symbol != h.Symbol || b.Scope.WriterID != h.WriterID || b.Scope.WriterGeneration != h.WriterGeneration || b.Scope.LeaseSHA256 != h.LeaseSHA256 ||
		ownerModeDigestV3(b.CheckpointKey) != h.CheckpointSignerSHA256 || bytes.Equal(h.RecoverySigner, b.CheckpointKey) || bytes.Equal(h.RecoverySigner, b.RosterKey) || bytes.Equal(b.RosterKey, b.CheckpointKey) || bytes.Equal(b.RosterKey, make([]byte, 32)) || bytes.Equal(b.CheckpointKey, make([]byte, 32)) || b.RosterSignerRef == h.RecoverySignerRef || b.RosterSignerRef == h.CheckpointSignerRef {
		return z, false
	}
	for k, x := range b.OtherAuthorityKeys {
		if len(x) != 32 {
			return z, false
		}
		x = bytes.Clone(x)
		if bytes.Equal(x, make([]byte, 32)) || bytes.Equal(x, h.RecoverySigner) || bytes.Equal(x, b.RosterKey) || bytes.Equal(x, b.CheckpointKey) || b.OtherAuthorityRefs[k] == h.RecoverySignerRef || b.OtherAuthorityRefs[k] == b.RosterSignerRef || b.OtherAuthorityRefs[k] == h.CheckpointSignerRef || !ownerModeIDsV3(b.OtherAuthorityRefs[k]) {
			return z, false
		}
		b.OtherAuthorityKeys[k] = x
	}
	p.Roster = b
	return p, true
}
func VerifyBotMakerRosterOriginalCheckpointV1(p BotMakerRosterOriginalProofPinV1, raw, sig []byte, now int64) bool {
	p, ok := OwnBotMakerRosterOriginalProofPinV1(p)
	if !ok || len(raw) == 0 || len(raw) > 8192 || len(sig) != 64 {
		return false
	}
	raw, sig = bytes.Clone(raw), bytes.Clone(sig)
	h := p.Roster.Current
	var cp botConsumptionCheckpointV1
	return ownerModeDecodeV3(raw, &cp, 8192) && ed25519.Verify(p.Roster.CheckpointKey, append([]byte("BITDX_FUTURES_V3_CHECKPOINT_V1\n"), raw...), sig) && cp.Version == 3 && cp.CheckpointRef == h.CurrentCheckpointRef && cp.ReleaseRef == h.ReleaseRef && cp.ReleaseEpoch == h.ReleaseEpoch && cp.Symbol == h.Symbol && cp.WriterID == h.WriterID && cp.WriterGeneration == h.WriterGeneration && cp.SourceSequence == h.CurrentSourceSequence && cp.BookSequence == h.CurrentBookSequence && cp.SourceSHA256 == h.CurrentSourceSHA256 && cp.BookSHA256 == h.CurrentBookSHA256 && cp.ObservedUnix > 0 && cp.ObservedUnix <= now && cp.ExpiresUnix == h.ExpiresUnix && cp.ExpiresUnix > now
}
func decodeMakerRosterOriginalReaderV1(raw []byte) (ownerModeRecoveryReadV3, bool) {
	var r ownerModeRecoveryReadV3
	ok := ownerModeReadObjectV3(raw, &r, "version", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "planSha256", "outcomeSha256", "outcomeBytes", "preSourceSequence", "preBookSequence", "preSourceSha256", "preBookSha256", "postSourceSequence", "postBookSequence", "postSourceSha256", "postBookSha256", "postSourceBytes", "postBookBytes", "currentSourceSequence", "currentBookSequence", "currentSourceSha256", "currentBookSha256")
	return r, ok
}
func DecodeBotMakerRosterOriginalReadV1(raw []byte, p BotMakerRosterOriginalProofPinV1, now int64) (BotMakerRosterOriginalReadV1, error) {
	var z BotMakerRosterOriginalReadV1
	fail := ErrOwnerModeInvalidV3
	p, ok := OwnBotMakerRosterOriginalProofPinV1(p)
	if !ok || now < 1 || len(raw) == 0 || len(raw) > BotMakerRosterOriginalReadLimitV1 || p.Roster.Current.ExpiresUnix <= now {
		return z, fail
	}
	raw = bytes.Clone(raw)
	s, h := p.Roster.Scope, p.Roster.Current
	var q botMakerRosterOriginalReadRawV1
	if !ownerModeReadObjectV3(raw, &q, "version", "recoveryReaderApprovalRef", "planReaderApprovalRef", "rosterReaderApprovalRef", "rosterSha256", "rosterReaderSha256", "planReaderSha256", "currentCheckpointRef", "checkpointSignerRef", "checkpointSignerSha256", "recoverySignerRef", "recoverySignerSha256", "readExpiresUnix", "rosterBytes", "planBytes", "currentBookBytes", "currentSourceBytes", "originals") ||
		q.Version != 1 || q.RecoveryReaderApprovalRef != p.RecoveryReaderApprovalRef || q.PlanReaderApprovalRef != p.PlanReaderApprovalRef || q.RosterReaderApprovalRef != s.ReaderApprovalRef || q.RosterSHA256 != s.RosterSHA256 || q.CurrentCheckpointRef != h.CurrentCheckpointRef || q.CheckpointSignerRef != h.CheckpointSignerRef || q.CheckpointSignerSHA256 != h.CheckpointSignerSHA256 || q.RecoverySignerRef != h.RecoverySignerRef || q.RecoverySignerSHA256 != ownerModeDigestV3(h.RecoverySigner) || q.ReadExpiresUnix <= now || len(q.Originals) < 1 || len(q.Originals) > 1088 {
		return z, fail
	}
	roster, ok := ownerModeRecoveryB64V3(q.RosterBytes, 1<<20)
	if !ok || ownerModeDigestV3(roster) != q.RosterReaderSHA256 {
		return z, fail
	}
	planRaw, ok := ownerModeRecoveryB64V3(q.PlanBytes, 24<<20)
	if !ok || ownerModeDigestV3(planRaw) != q.PlanReaderSHA256 {
		return z, fail
	}
	book, ok := ownerModeRecoveryB64V3(q.CurrentBookBytes, 512<<10)
	if !ok || ownerModeDigestV3(book) != h.CurrentBookSHA256 {
		return z, fail
	}
	source, ok := ownerModeRecoveryB64V3(q.CurrentSourceBytes, 1<<20)
	if !ok || ownerModeDigestV3(source) != h.CurrentSourceSHA256 {
		return z, fail
	}
	r, e := DecodeBotMakerRosterV1(roster)
	if e != nil || r.Scope() != s || len(r.Orders) != len(p.Roster.Orders) || r.CurrentSourceSequence != h.CurrentSourceSequence || r.CurrentBookSequence != h.CurrentBookSequence || r.CurrentSourceSHA256 != h.CurrentSourceSHA256 || r.CurrentBookSHA256 != h.CurrentBookSHA256 || q.ReadExpiresUnix > r.ReadExpiresUnix {
		return z, fail
	}
	for k, x := range r.Orders {
		o, e := decodeBotMakerOrderV1(x)
		if e != nil {
			return z, fail
		}
		var entry BotMakerRosterEntryV1
		if json.Unmarshal(o.Scope, &entry) != nil || entry != p.Roster.Orders[k].Entry {
			return z, fail
		}
		expect := p.Roster.Orders[k]
		if o.State == "CANCELED" && o.OrderType == "LIMIT" {
			var c BotMakerCancelV1
			if json.Unmarshal(o.Terminal, &c) != nil || c.PlanSHA256 != expect.CancelPlanSHA256 || c.GrantEvidenceSHA256 != expect.CancelGrantSHA256 {
				return z, fail
			}
		} else if expect.CancelPlanSHA256 != "" || expect.CancelGrantSHA256 != "" {
			return z, fail
		}
	}
	plans, e := DecodeBotMakerRosterPlanBytesV1(planRaw, roster, s, p.PlanReaderApprovalRef, now)
	if e != nil || plans.PlanReadExpiresUnix < q.ReadExpiresUnix || len(plans.Plans) != len(q.Originals) {
		return z, fail
	}
	items := make([]BotMakerRosterOriginalReadItemV1, 0, len(q.Originals))
	total := 0
	for k, b := range q.Originals {
		var x botMakerRosterOriginalItemRawV1
		plan := plans.Plans[k]
		if !ownerModeReadObjectV3(b, &x, "kind", "planSha256", "readerBytes") || x.Kind != plan.Kind || x.PlanSHA256 != plan.PlanSHA256 {
			return z, fail
		}
		reader, ok := ownerModeRecoveryB64V3(x.ReaderBytes, ownerModeMaxRecoveryReadV3)
		if !ok {
			return z, fail
		}
		total += len(reader) + len(plan.Plan)
		if total > 30<<20 {
			return z, fail
		}
		rd, ok := decodeMakerRosterOriginalReaderV1(reader)
		if !ok || rd.Version != 3 || rd.ReleaseRef != h.ReleaseRef || rd.ReleaseEpoch != h.ReleaseEpoch || rd.Symbol != h.Symbol || rd.WriterID != h.WriterID || rd.WriterGeneration != h.WriterGeneration || rd.PlanSHA256 != plan.PlanSHA256 || rd.CurrentSourceSequence != h.CurrentSourceSequence || rd.CurrentBookSequence != h.CurrentBookSequence || rd.CurrentSourceSHA256 != h.CurrentSourceSHA256 || rd.CurrentBookSHA256 != h.CurrentBookSHA256 {
			return z, fail
		}
		items = append(items, BotMakerRosterOriginalReadItemV1{x.Kind, x.PlanSHA256, plan.Plan, reader})
	}
	return BotMakerRosterOriginalReadV1{q.RosterReaderSHA256, q.PlanReaderSHA256, q.ReadExpiresUnix, roster, planRaw, book, source, items}, nil
}

// No key or generic signing API. Manifest bytes are built only for a
// decoded exact original read member by the concrete fixed-scope signer,
// which signs with its independently provisioned key then fully verifies
// the existing canonical original and complete roster proof before any
// signature can leave that service.
func PrepareBotMakerRosterOriginalManifestV1(p BotMakerRosterOriginalProofPinV1, x BotMakerRosterOriginalReadItemV1, now, expiry int64) ([]byte, string, error) {
	p, ok := OwnBotMakerRosterOriginalProofPinV1(p)
	h := p.Roster.Current
	if !ok || len(x.Plan) == 0 || len(x.Plan) > 128<<10 || len(x.Reader) == 0 || len(x.Reader) > ownerModeMaxRecoveryReadV3 || now < 1 || expiry <= now || expiry > h.ExpiresUnix {
		return nil, "", ErrOwnerModeInvalidV3
	}
	x.Plan, x.Reader = bytes.Clone(x.Plan), bytes.Clone(x.Reader)
	if ownerModeDigestV3(x.Plan) != x.PlanSHA256 {
		return nil, "", ErrOwnerModeInvalidV3
	}
	r, ok := decodeMakerRosterOriginalReaderV1(x.Reader)
	if !ok || r.PlanSHA256 != x.PlanSHA256 || r.Version != 3 || r.ReleaseRef != h.ReleaseRef || r.ReleaseEpoch != h.ReleaseEpoch || r.Symbol != h.Symbol || r.WriterID != h.WriterID || r.WriterGeneration != h.WriterGeneration || r.CurrentSourceSequence != h.CurrentSourceSequence || r.CurrentBookSequence != h.CurrentBookSequence || r.CurrentSourceSHA256 != h.CurrentSourceSHA256 || r.CurrentBookSHA256 != h.CurrentBookSHA256 {
		return nil, "", ErrOwnerModeInvalidV3
	}
	if x.Kind == "OPEN" {
		plan, e := DecodeOwnerModePlanV3(x.Plan)
		if e != nil || plan.Intent.ReduceOnly || plan.Intent.ReleaseRef != h.ReleaseRef || plan.Intent.ReleaseEpoch != h.ReleaseEpoch || plan.Intent.Symbol != h.Symbol {
			return nil, "", ErrOwnerModeInvalidV3
		}
		m := OwnerModeRecoveryManifestV3{Version: 3, SignerRef: h.RecoverySignerRef, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, CurrentCheckpointRef: h.CurrentCheckpointRef, OrderID: plan.Intent.OrderID, PlanSHA256: r.PlanSHA256, OutcomeSHA256: r.OutcomeSHA256, ReaderSHA256: ownerModeDigestV3(x.Reader), PreSourceSequence: r.PreSourceSequence, PreBookSequence: r.PreBookSequence, PreSourceSHA256: r.PreSourceSHA256, PreBookSHA256: r.PreBookSHA256, PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostSourceSHA256: r.PostSourceSHA256, PostBookSHA256: r.PostBookSHA256, CurrentSourceSequence: r.CurrentSourceSequence, CurrentBookSequence: r.CurrentBookSequence, CurrentSourceSHA256: r.CurrentSourceSHA256, CurrentBookSHA256: r.CurrentBookSHA256, ObservedUnix: now, ExpiresUnix: expiry}
		raw, e := json.Marshal(m)
		return raw, OwnerModeRecoveryDomainV3, e
	}
	if x.Kind == "CANCEL" {
		plan, e := DecodeAtomicV3CancelPlan(x.Plan)
		if e != nil || plan.Kind != "CANCEL" || plan.ReleaseRef != h.ReleaseRef || plan.ReleaseEpoch != h.ReleaseEpoch || plan.Symbol != h.Symbol {
			return nil, "", ErrOwnerModeInvalidV3
		}
		m := AtomicV3ExitRecoveryManifest{Version: 3, SignerRef: h.RecoverySignerRef, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, CurrentCheckpointRef: h.CurrentCheckpointRef, ActionRef: plan.ActionRef, EffectID: plan.EffectID, Kind: plan.Kind, PlanSHA256: r.PlanSHA256, OutcomeSHA256: r.OutcomeSHA256, ReaderSHA256: ownerModeDigestV3(x.Reader), PreSourceSequence: r.PreSourceSequence, PreBookSequence: r.PreBookSequence, PreSourceSHA256: r.PreSourceSHA256, PreBookSHA256: r.PreBookSHA256, PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostSourceSHA256: r.PostSourceSHA256, PostBookSHA256: r.PostBookSHA256, CurrentSourceSequence: r.CurrentSourceSequence, CurrentBookSequence: r.CurrentBookSequence, CurrentSourceSHA256: r.CurrentSourceSHA256, CurrentBookSHA256: r.CurrentBookSHA256, ObservedUnix: now, ExpiresUnix: expiry}
		raw, e := json.Marshal(m)
		return raw, AtomicV3ExitRecoveryDomain, e
	}
	return nil, "", ErrOwnerModeInvalidV3
}

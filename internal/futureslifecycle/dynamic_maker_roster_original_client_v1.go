package futureslifecycle

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
)

// Dedicated fixed native original-proof service. The independently
// configured immutable current/roster pin is not chosen by a reply.
// No raw lease token or caller-supplied original-plan lookup is sent.
type NativeStockMakerRosterOriginalClientConfigV1 struct {
	Role NativeStockMakerRosterRoleConfigV1
	Pin  w.BotMakerRosterOriginalProofPinV1
}

func (NativeStockMakerRosterOriginalClientConfigV1) String() string {
	return "private roster-bound original proof configuration"
}
func (c NativeStockMakerRosterOriginalClientConfigV1) GoString() string { return c.String() }
func (NativeStockMakerRosterOriginalClientConfigV1) MarshalJSON() ([]byte, error) {
	return nil, ErrConflict
}

type NativeStockMakerRosterOriginalClientV1 struct {
	role *nativeMakerRosterRoleV1
	pin  w.BotMakerRosterOriginalProofPinV1
}

func NewNativeStockMakerRosterOriginalClientV1(c NativeStockMakerRosterOriginalClientConfigV1) (*NativeStockMakerRosterOriginalClientV1, error) {
	p, ok := w.OwnBotMakerRosterOriginalProofPinV1(c.Pin)
	if !ok || p.Roster.Scope != c.Role.Scope || p.PlanReaderApprovalRef != c.Role.PlanReaderApprovalRef {
		return nil, ErrConflict
	}
	role, e := newNativeMakerRosterRoleV1(c.Role, false)
	if e != nil {
		return nil, e
	}
	// The actual backend route is distinct and immutable, not a generic
	// lookup or signer route. Reuse only the reviewed private TLS transport.
	role.target = c.Role.Origin + w.BotMakerRosterOriginalProofPathV1
	return &NativeStockMakerRosterOriginalClientV1{role, p}, nil
}
func (c *NativeStockMakerRosterOriginalClientV1) Close() {
	if c != nil && c.role != nil {
		c.role.http.CloseIdleConnections()
	}
}

func makerOriginalBindingMatchesV1(x DynamicMakerRosterTransportBindingV1, n NativeBotV3Config, pre *NativeStockDynamicPrestateClientV1, pins DynamicStockPreparationPinsV1, v WorkerPermitVerifierV1, m StrategyMarketVerifierV1, roster DynamicStockSignerPinV1) bool {
	c := x.Original
	if c == nil || c.role == nil || x.Discovery == nil || x.Signer == nil || !uniqueMakerRoleV1(c.role, x.Discovery.role) || !uniqueMakerRoleV1(c.role, x.Signer.role) || !makerRoleIndependentV1(c.role, n, pre, roster) {
		return false
	}
	p := c.pin
	if p.Roster.Scope != x.Scope || c.role.scope != x.Scope || p.PlanReaderApprovalRef != x.Discovery.role.approval || !sameCurrentWorkerPin(p.Roster.Current, x.Current) || !sameExpectedMakerRosterV1(p.Roster.Orders, x.Expected) || !bytes.Equal(p.Roster.CheckpointKey, n.CheckpointSigner) || p.Roster.RosterSignerRef != roster.Ref || !bytes.Equal(p.Roster.RosterKey, roster.Key) {
		return false
	}
	// Actual independently configured authority roster, not key generation
	// or inferences from the returned manifest. All known roles included.
	has := func(x DynamicStockSignerPinV1) bool {
		for i, ref := range p.Roster.OtherAuthorityRefs {
			if ref == x.Ref && bytes.Equal(p.Roster.OtherAuthorityKeys[i], x.Key) {
				return true
			}
		}
		return false
	}
	for _, r := range []DynamicStockSignerPinV1{pins.Preparation, pins.Policy, {v.signerRef, v.key}, {m.ref, m.key}, {n.OpeningVerifier.issuerRef, n.OpeningVerifier.publicKey}, {n.CancelVerifier.issuerRef, n.CancelVerifier.publicKey}} {
		if !has(r) {
			return false
		}
	}
	for _, r := range pins.Owners {
		if !has(r) {
			return false
		}
	}
	for _, r := range n.HistoricalGrantPins {
		if !has(DynamicStockSignerPinV1{r.IssuerRef, r.PublicKey}) {
			return false
		}
	}
	return true
}

func (c *NativeStockMakerRosterOriginalClientV1) observe(ctx context.Context, q DynamicMakerRosterOriginalProofRequestV1) (DynamicMakerRosterOriginalProofReplyV1, error) {
	var z DynamicMakerRosterOriginalProofReplyV1
	if c == nil || c.role == nil || ctx == nil || ctx.Err() != nil || len(q.Roster) == 0 || len(q.Roster) > 1<<20 || len(q.PlanReader) == 0 || len(q.PlanReader) > 24<<20 || len(q.Checkpoint) == 0 || len(q.Checkpoint) > 8192 || len(q.CheckpointSignature) != 64 || len(q.Plans) < 1 || len(q.Plans) > 1088 || len(q.Request.Entries) < 1 || len(q.Request.Entries) > 64 {
		return z, ErrConflict
	}
	q.Roster, q.PlanReader = bytes.Clone(q.Roster), bytes.Clone(q.PlanReader)
	q.Checkpoint, q.CheckpointSignature = bytes.Clone(q.Checkpoint), bytes.Clone(q.CheckpointSignature)
	q.Request.Entries = append([]w.BotMakerRosterExpectedV1(nil), q.Request.Entries...)
	p := c.pin
	s, h := p.Roster.Scope, p.Roster.Current
	if q.Scope != s || q.PlanReaderApprovalRef != p.PlanReaderApprovalRef || !makerRosterRequestHeadMatchesV1(q.Request, h) || !sameExpectedMakerRosterV1(q.Request.Entries, p.Roster.Orders) ||
		q.Request.Scope.BotID != s.BotID || q.Request.Scope.Owner != s.OwnerID || q.Request.Scope.RootID != s.RootSHA256 || q.Request.SpecSHA != s.BotSpecSHA256 || q.ExpiresUnix > q.Request.ExpiresUnix ||
		q.RosterSHA256 != shaBytes(q.Roster) || q.PlanReaderSHA256 != shaBytes(q.PlanReader) {
		return z, ErrConflict
	}
	now := time.Now().Unix()
	if q.ExpiresUnix <= now || !w.VerifyBotMakerRosterOriginalCheckpointV1(p, q.Checkpoint, q.CheckpointSignature, now) {
		return z, ErrConflict
	}
	rd, e := w.DecodeBotMakerRosterV1(q.Roster)
	if e != nil || rd.Scope() != s || len(rd.Orders) != len(p.Roster.Orders) || rd.CurrentSourceSequence != h.CurrentSourceSequence || rd.CurrentBookSequence != h.CurrentBookSequence || rd.CurrentSourceSHA256 != h.CurrentSourceSHA256 || rd.CurrentBookSHA256 != h.CurrentBookSHA256 {
		return z, ErrConflict
	}
	for i, raw := range rd.Orders {
		var row w.BotMakerOrderReadV1
		var entry w.BotMakerRosterEntryV1
		if json.Unmarshal(raw, &row) != nil || json.Unmarshal(row.Scope, &entry) != nil || entry != p.Roster.Orders[i].Entry {
			return z, ErrConflict
		}
	}
	decoded, e := w.DecodeBotMakerRosterPlanBytesV1(q.PlanReader, q.Roster, s, p.PlanReaderApprovalRef, now)
	if e != nil || len(decoded.Plans) != len(q.Plans) {
		return z, ErrConflict
	}
	// Verify the exact local already decoded plan order before any request.
	// The HTTP body contains only immutable approval/digest/current-CP
	// evidence; the server itself reads original plans and receipts.
	for i, x := range q.Plans {
		y := decoded.Plans[i]
		if len(x.Plan) == 0 || len(x.Plan) > 128<<10 || x.Kind != y.Kind || x.PlanSHA256 != y.PlanSHA256 || !bytes.Equal(x.Plan, y.Plan) {
			return z, ErrConflict
		}
	}
	expiry := min(q.ExpiresUnix, h.ExpiresUnix, rd.ReadExpiresUnix, decoded.PlanReadExpiresUnix)
	if expiry <= now {
		return z, ErrUnknown
	}
	body, e := json.Marshal(w.BotMakerRosterOriginalProofRequestV1{Scope: s, PlanReaderApprovalRef: p.PlanReaderApprovalRef, RecoveryReaderApprovalRef: p.RecoveryReaderApprovalRef, RosterReaderSHA256: q.RosterSHA256, PlanReaderSHA256: q.PlanReaderSHA256, Checkpoint: q.Checkpoint, CheckpointSignature: q.CheckpointSignature})
	if e != nil {
		return z, ErrConflict
	}
	bc, cancel := context.WithDeadline(ctx, time.Unix(expiry, 0))
	defer cancel()
	raw, e := c.role.post(bc, body, w.BotMakerRosterOriginalProofRequestLimitV1, w.BotMakerRosterOriginalProofReplyLimitV1, expiry)
	var reply w.BotMakerRosterOriginalProofReplyV1
	if e != nil || !canonicalNativeRequest(raw, w.BotMakerRosterOriginalProofReplyLimitV1, &reply) ||
		reply.RosterReaderSHA256 != q.RosterSHA256 || reply.PlanReaderSHA256 != q.PlanReaderSHA256 || !bytes.Equal(reply.Checkpoint, q.Checkpoint) || !bytes.Equal(reply.CheckpointSignature, q.CheckpointSignature) ||
		len(reply.CurrentBook) == 0 || len(reply.CurrentBook) > 512<<10 || len(reply.CurrentSource) == 0 || len(reply.CurrentSource) > 1<<20 || shaBytes(reply.CurrentBook) != h.CurrentBookSHA256 || shaBytes(reply.CurrentSource) != h.CurrentSourceSHA256 || len(reply.Originals) != len(decoded.Plans) {
		return z, ErrUnknown
	}
	expiry = min(expiry, reply.ReadExpiresUnix)
	now = time.Now().Unix()
	if expiry <= now || bc.Err() != nil {
		return z, ErrUnknown
	}
	in := w.BotMakerRosterInputsV1{Reader: q.Roster, Checkpoint: reply.Checkpoint, CheckpointSignature: reply.CheckpointSignature, CurrentBook: reply.CurrentBook, CurrentSource: reply.CurrentSource}
	total := 0
	for i, x := range decoded.Plans {
		o := reply.Originals[i]
		if len(o.Reader) == 0 || len(o.Reader) > 3<<20 || len(o.Manifest) == 0 || len(o.Manifest) > 8192 || len(o.Signature) != 64 {
			return z, ErrUnknown
		}
		total += len(x.Plan) + len(o.Reader) + len(o.Manifest) + len(o.Signature)
		if total > 32<<20 {
			return z, ErrUnknown
		}
		in.Originals = append(in.Originals, w.BotMakerRosterOriginalV1{Kind: x.Kind, Plan: x.Plan, Reply: o})
	}
	// Existing strict verifier checks full native roster, exact ordered
	// original recovery signatures, complete actual version/fill/cancel
	// lineage and current source/Book. No local unsigned positive claim.
	unsigned, e := w.PrepareBotMakerRosterManifestV1(p.Roster, in, now)
	var m w.BotMakerRosterManifestV1
	if e != nil || !canonicalNativeRequest(unsigned, 8192, &m) || bc.Err() != nil || min(expiry, m.ExpiresUnix) <= time.Now().Unix() {
		return z, ErrUnknown
	}
	return DynamicMakerRosterOriginalProofReplyV1{Checkpoint: reply.Checkpoint, CheckpointSignature: reply.CheckpointSignature, CurrentBook: reply.CurrentBook, CurrentSource: reply.CurrentSource, Originals: reply.Originals, ExpiresUnix: min(expiry, m.ExpiresUnix)}, nil
}

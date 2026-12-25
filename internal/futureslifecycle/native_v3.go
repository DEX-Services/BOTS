package futureslifecycle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
	"github.com/dex/bots/internal/models"
)

// NativeDispatchV3 is an immutable bounded canonical request and independently
// supplied expected current fence. It contains private proofs in memory only.
// The only network caller is the dedicated coordinator below, after a durable
// owner/revision CAS. It is not a user or strategy API.
type NativeDispatchV3 struct {
	body, plan                                                          []byte
	checkpoint, checkpointSig                                           []byte
	open                                                                OpeningGrantSnapshotV1
	cancel                                                              CancelGrantSnapshotV1
	of                                                                  OpeningCurrentFenceV1
	cf                                                                  CancelCurrentFenceV1
	path, sha, leaseSHA, writer, symbol, release, botID, owner, specSHA string
	generation, epoch, expires                                          int64
}

func canonicalNativeRequest(raw []byte, limit int, target any) bool {
	if len(raw) == 0 || len(raw) > limit {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(target) != nil || dec.Decode(new(any)) != io.EOF {
		return false
	}
	b, e := json.Marshal(target)
	return e == nil && bytes.Equal(raw, b)
}

func PrepareNativeOpeningV3(raw []byte, fence OpeningCurrentFenceV1) (NativeDispatchV3, error) {
	var z NativeDispatchV3
	if len(raw) == 0 || len(raw) > 280<<10 {
		return z, ErrConflict
	}
	raw = bytes.Clone(raw)
	var req w.AtomicV3BotOpenRequest
	if !canonicalNativeRequest(raw, 280<<10, &req) {
		return z, ErrConflict
	}
	p, e := w.DecodeOwnerModePlanV3(req.Plan)
	if e != nil || p.Intent.ReduceOnly || p.Intent.Symbol != req.Symbol ||
		len(req.OwnerSignature) != 64 || len(req.PolicySignature) != 64 || len(req.CheckpointSignature) != 64 ||
		len(req.CheckpointManifest) == 0 || len(req.CheckpointManifest) > 8192 ||
		req.Makers == nil || len(req.Makers) != len(p.Fills) {
		return z, ErrConflict
	}
	for i, m := range req.Makers {
		if m.EffectID != p.Fills[i].Effect.EffectID || len(m.Signature) != 64 {
			return z, ErrConflict
		}
	}
	g, e := DecodeOpeningGrantV1(req.Grant)
	if e != nil {
		return z, ErrConflict
	}
	snapshot, e := SnapshotOpeningGrantV1(req.Grant, req.GrantSignature, req.Plan)
	if e != nil {
		return z, e
	}
	return NativeDispatchV3{body: raw, plan: snapshot.plan, checkpoint: req.CheckpointManifest, checkpointSig: req.CheckpointSignature, open: snapshot, of: fence, path: w.AtomicV3BotOpenPath,
		sha: shaBytes(raw), leaseSHA: g.WriterLeaseSHA256, writer: g.WriterID, symbol: g.Symbol, release: g.ReleaseRef,
		botID: g.BotID, owner: g.OwnerID, specSHA: g.BotSpecSHA256, generation: g.WriterGeneration, epoch: g.ReleaseEpoch, expires: g.ExpiresUnix}, nil
}

func PrepareNativeCancelV3(raw, openingPlan, openingOutcome []byte, fence CancelCurrentFenceV1) (NativeDispatchV3, error) {
	var z NativeDispatchV3
	if len(raw) == 0 || len(raw) > 64<<10 {
		return z, ErrConflict
	}
	raw = bytes.Clone(raw)
	var req w.AtomicV3BotCancelRequest
	if !canonicalNativeRequest(raw, 64<<10, &req) {
		return z, ErrConflict
	}
	p, e := w.DecodeAtomicV3CancelPlan(req.Plan)
	if e != nil || p.Symbol != req.Symbol || len(req.FirstSignature) != 64 || len(req.PolicySignature) != 64 ||
		len(req.CheckpointSignature) != 64 || len(req.CheckpointManifest) == 0 || len(req.CheckpointManifest) > 8192 ||
		req.SecondSignature != nil || req.ClearingSignature != nil || req.MatchSignature != nil {
		return z, ErrConflict
	}
	g, e := DecodeCancelGrantV1(req.Grant)
	if e != nil {
		return z, ErrConflict
	}
	s, e := SnapshotCancelGrantV1(req.Grant, req.GrantSignature, openingPlan, openingOutcome, req.Plan)
	if e != nil {
		return z, e
	}
	return NativeDispatchV3{body: raw, plan: s.exitPlan, checkpoint: req.CheckpointManifest, checkpointSig: req.CheckpointSignature, cancel: s, cf: fence, path: w.AtomicV3BotCancelPath,
		sha: shaBytes(raw), leaseSHA: g.WriterLeaseSHA256, writer: g.WriterID, symbol: g.Symbol, release: g.ReleaseRef,
		botID: g.BotID, owner: g.OwnerID, specSHA: g.BotSpecSHA256, generation: g.WriterGeneration, epoch: g.ReleaseEpoch, expires: g.ExpiresUnix}, nil
}

// ClaimNativeDispatchV3 must be committed under the actual owner row lock
// BEFORE sending. A preexisting claim cannot be replayed, even with an
// identical request. Unknown delivery/commit needs native consumption
// reconciliation; no read of unsigned historical outcome may clear it.
func ClaimNativeDispatchV3(b *models.Bot, j ModeJournalV3, index int, d NativeDispatchV3,
	ov OpeningGrantVerifierV1, cv CancelGrantVerifierV1, now time.Time) (ModeJournalV3, error) {
	if j.Validate(b) != nil || index < 0 || index >= len(j.Entries) || !validDigest(d.sha) ||
		d.sha != shaBytes(d.body) || d.expires <= now.Unix() {
		return ModeJournalV3{}, ErrConflict
	}
	e := j.Entries[index]
	var n ModeJournalV3
	var err error
	switch d.path {
	case w.AtomicV3BotOpenPath:
		if workerStopIntentV1(j) {
			return ModeJournalV3{}, ErrConflict
		}
		if e.OpeningDispatchSHA != "" || e.NativeOutcomeSHA != "" {
			return ModeJournalV3{}, ErrUnknown
		}
		for k, x := range j.Entries {
			// Sequential initial effects only. A refusal or uncertain prior effect
			// remains held and cannot launch further initial orders.
			if x.CancelGrantSHA != "" || (k < index && x.OpeningRecoverySHA == "") || (k > index && x.OpeningDispatchSHA != "") {
				return ModeJournalV3{}, ErrUnknown
			}
		}
		n, err = BindModeOpeningGrantV1(b, j, index, d.open, ov, d.of, now)
		if err != nil {
			return ModeJournalV3{}, err
		}
		n.Entries = append([]ModeEntryV3(nil), n.Entries...)
		n.Entries[index].OpeningDispatchSHA = d.sha
	case w.AtomicV3BotCancelPath:
		if e.CancelDispatchSHA != "" || e.NativeExitReceiptSHA != "" || e.OpeningRecoverySHA == "" {
			return ModeJournalV3{}, ErrUnknown
		}
		n, err = BindModeCancelGrantV1(b, j, index, d.cancel, cv, d.cf, now)
		if err != nil {
			return ModeJournalV3{}, err
		}
		n.Entries = append([]ModeEntryV3(nil), n.Entries...)
		n.Entries[index].CancelDispatchSHA = d.sha
	default:
		return ModeJournalV3{}, ErrConflict
	}
	n.Revision++
	if n.Validate(b) != nil {
		return ModeJournalV3{}, ErrConflict
	}
	return n, nil
}

// NativeDirectV3 is only constructed by the mTLS client after a definite
// HTTP 200 from the dedicated bot endpoint and exact original wire decoding.
// It cannot be constructed from raw caller-provided recovery or a normal
// user-authority response. Its zero value is rejected.
type NativeDirectV3 struct {
	dispatch NativeDispatchV3
	original []byte
}

func RecordNativeDirectV3(b *models.Bot, j ModeJournalV3, index int, r NativeDirectV3) (ModeJournalV3, error) {
	if j.Validate(b) != nil || index < 0 || index >= len(j.Entries) || len(r.original) == 0 {
		return ModeJournalV3{}, ErrConflict
	}
	d := r.dispatch
	e := j.Entries[index]
	h := shaBytes(r.original)
	var n ModeJournalV3
	var err error
	switch d.path {
	case w.AtomicV3BotOpenPath:
		if e.OpeningDispatchSHA != d.sha || e.OpeningGrantSHA != grantEvidenceSHA256V1(d.open.grant, d.open.signature) {
			return ModeJournalV3{}, ErrConflict
		}
		if e.OpeningDirectSHA != "" {
			if e.OpeningDirectSHA == h {
				return j, nil
			}
			return ModeJournalV3{}, ErrConflict
		}
		n, err = ObserveModeV3Snapshot(b, j, index, ModeEvidenceV3{plan: d.plan, outcome: r.original})
		if err != nil {
			return ModeJournalV3{}, err
		}
		n.Entries = append([]ModeEntryV3(nil), n.Entries...)
		n.Entries[index].OpeningDirectSHA = h
	case w.AtomicV3BotCancelPath:
		if e.CancelDispatchSHA != d.sha || e.CancelGrantSHA != cancelGrantEvidenceSHA256V1(d.cancel.grant, d.cancel.signature) {
			return ModeJournalV3{}, ErrConflict
		}
		if e.CancelDirectSHA != "" {
			if e.CancelDirectSHA == h {
				return j, nil
			}
			return ModeJournalV3{}, ErrConflict
		}
		n, err = ObserveModeCancelReceiptV1(b, j, index, CancelReceiptEvidenceV1{plan: d.plan, receipt: r.original})
		if err != nil {
			return ModeJournalV3{}, err
		}
		n.Entries = append([]ModeEntryV3(nil), n.Entries...)
		n.Entries[index].CancelDirectSHA = h
	default:
		return ModeJournalV3{}, ErrConflict
	}
	n.Revision++
	if n.Validate(b) != nil {
		return ModeJournalV3{}, ErrConflict
	}
	return n, nil
}

// Config is supplied by the separately admitted protected service, not
// public bot metadata. Explicit role provisioning/independence is external;
// the source enforces configured cryptographic pins, no ambient TLS trust,
// no redirects/proxy, no user bearer token/gateway or generic endpoint.
type NativeBotV3Config struct {
	Enabled                                                               bool
	BaseURL, ServerName, ServerCertSHA256, BotClientURI, ClientCertSHA256 string
	Roots                                                                 *x509.CertPool
	ClientCertificate                                                     tls.Certificate
	BotID, OwnerID, SpecSHA256, Symbol, ReleaseRef                        string
	ReleaseEpoch                                                          int64
	OpeningVerifier                                                       OpeningGrantVerifierV1
	CancelVerifier                                                        CancelGrantVerifierV1
	RecoverySignerRef, RecoverySignerSHA256                               string
	CheckpointSignerRef                                                   string
	CheckpointSigner                                                      ed25519.PublicKey
	ConsumptionSignerRef, ConsumptionSignerSHA256                         string
	ConsumptionReaderApprovalRef                                          string
	HistoricalGrantPins                                                   []HistoricalBotGrantPinV1
}

type NativeModeStoreV3 interface {
	ClaimFuturesNativeV3(context.Context, string, string, string, int64, int, NativeDispatchV3, OpeningGrantVerifierV1, CancelGrantVerifierV1) (ModeJournalV3, error)
	RecordFuturesNativeV3(context.Context, string, string, string, int64, int, NativeDirectV3) (ModeJournalV3, error)
}

type NativeBotCoordinatorV3 struct {
	cfg   NativeBotV3Config
	store NativeModeStoreV3
	http  *http.Client
	base  string
}

func parseNativeBotBaseV3(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u == nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawPath != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.String() != raw {
		return nil, ErrConflict
	}
	a, ae := netip.ParseAddrPort(u.Host)
	if ae != nil || !a.Addr().Is4() || (!a.Addr().IsPrivate() && !a.Addr().IsLoopback()) || a.Port() == 0 || a.String() != u.Host {
		return nil, ErrConflict
	}
	return u, nil
}
func NewNativeBotCoordinatorV3(c NativeBotV3Config, store NativeModeStoreV3) (*NativeBotCoordinatorV3, error) {
	if len(c.CheckpointSigner) != ed25519.PublicKeySize {
		return nil, ErrConflict
	}
	// Capture the key before testing its identity and retaining it.
	c.CheckpointSigner = bytes.Clone(c.CheckpointSigner)
	var pinsOK bool
	c, pinsOK = prepareConsumptionPinsV1(c)
	if !pinsOK {
		return nil, ErrConflict
	}
	u, e := parseNativeBotBaseV3(c.BaseURL)
	if !c.Enabled || store == nil || e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" ||
		c.ServerName == "" || c.Roots == nil || !validDigest(c.ServerCertSHA256) || !validDigest(c.ClientCertSHA256) ||
		!identifier(c.BotID) || !identifier(c.OwnerID) || !validDigest(c.SpecSHA256) || !ordinaryStockSymbol(c.Symbol) ||
		!identifier(c.ReleaseRef) || c.ReleaseEpoch < 1 || !identifier(c.RecoverySignerRef) || !validDigest(c.RecoverySignerSHA256) ||
		len(c.OpeningVerifier.publicKey) != ed25519.PublicKeySize || len(c.CancelVerifier.publicKey) != ed25519.PublicKeySize ||
		bytes.Equal(c.OpeningVerifier.publicKey, c.CancelVerifier.publicKey) ||
		c.RecoverySignerSHA256 == shaBytes(c.OpeningVerifier.publicKey) || c.RecoverySignerSHA256 == shaBytes(c.CancelVerifier.publicKey) ||
		!identifier(c.CheckpointSignerRef) || c.CheckpointSignerRef == c.RecoverySignerRef ||
		len(c.CheckpointSigner) != ed25519.PublicKeySize || bytes.Equal(c.CheckpointSigner, make([]byte, ed25519.PublicKeySize)) ||
		bytes.Equal(c.CheckpointSigner, c.OpeningVerifier.publicKey) || bytes.Equal(c.CheckpointSigner, c.CancelVerifier.publicKey) ||
		shaBytes(c.CheckpointSigner) == c.RecoverySignerSHA256 ||
		len(c.ClientCertificate.Certificate) == 0 || len(c.ClientCertificate.Certificate) > 8 || c.ClientCertificate.PrivateKey == nil {
		return nil, ErrConflict
	}
	cert := c.ClientCertificate
	cert.Certificate = make([][]byte, len(c.ClientCertificate.Certificate))
	for i, b := range c.ClientCertificate.Certificate {
		if len(b) == 0 || len(b) > 64<<10 {
			return nil, ErrConflict
		}
		cert.Certificate[i] = bytes.Clone(b)
	}
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil || len(leaf.URIs) != 1 || c.BotClientURI == "" || leaf.URIs[0].String() != c.BotClientURI ||
		shaBytes(cert.Certificate[0]) != c.ClientCertSHA256 {
		return nil, ErrConflict
	}
	cert.Leaf = leaf
	// Avoid inheriting arbitrary caller TLS callbacks, session caches or
	// ambient transports. Normal TLS chain+name verification remains enabled.
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ServerName: c.ServerName,
		RootCAs: c.Roots.Clone(), Certificates: []tls.Certificate{cert}, VerifyConnection: func(s tls.ConnectionState) error {
			if s.Version != tls.VersionTLS13 || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 || shaBytes(s.PeerCertificates[0].Raw) != c.ServerCertSHA256 {
				return ErrConflict
			}
			return nil
		}}
	tr := &http.Transport{TLSClientConfig: tlsCfg, DisableCompression: true, DisableKeepAlives: true, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second}
	hc := &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// No private configuration (certificates or lease) is ever serialized or logged.
	return &NativeBotCoordinatorV3{cfg: c, store: store, http: hc, base: u.String()}, nil
}

// Exact committed backend AtomicV3CheckpointManifest ordered schema,
// BITDX_FUTURES_V3_CHECKPOINT_V1 domain, separate checkpoint signer pin.
type nativeCheckpointV3 struct {
	Version          int    `json:"version"`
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

func decodeNativeCheckpointV3(raw, sig []byte, key ed25519.PublicKey, now int64) (nativeCheckpointV3, bool) {
	var c nativeCheckpointV3
	if len(raw) == 0 || len(raw) > 8192 || len(sig) != ed25519.SignatureSize || len(key) != ed25519.PublicKeySize ||
		!canonicalNativeRequest(raw, 8192, &c) || !ed25519.Verify(key, append([]byte("BITDX_FUTURES_V3_CHECKPOINT_V1\n"), raw...), sig) ||
		c.Version != 3 || !identifier(c.CheckpointRef) || !identifier(c.ReleaseRef) || !identifier(c.WriterID) || !ordinaryStockSymbol(c.Symbol) ||
		c.ReleaseEpoch < 1 || c.WriterGeneration < 1 || c.SourceSequence < 1 || c.BookSequence < 1 || !validDigest(c.SourceSHA256) || !validDigest(c.BookSHA256) ||
		c.ObservedUnix < 1 || c.ObservedUnix > now || c.ExpiresUnix <= now || c.ExpiresUnix <= c.ObservedUnix {
		return nativeCheckpointV3{}, false
	}
	return c, true
}
func (c *NativeBotCoordinatorV3) checkPre(d NativeDispatchV3, now int64) bool {
	m, ok := decodeNativeCheckpointV3(d.checkpoint, d.checkpointSig, c.cfg.CheckpointSigner, now)
	if !ok || m.ReleaseRef != d.release || m.ReleaseEpoch != d.epoch || m.Symbol != d.symbol || m.WriterID != d.writer ||
		m.WriterGeneration != d.generation || m.ExpiresUnix < d.expires {
		return false
	}
	if d.path == w.AtomicV3BotOpenPath {
		f := d.of
		return m.CheckpointRef == f.CheckpointRef && m.SourceSequence == f.CheckpointSequence && m.BookSequence == f.BookSequence && m.SourceSHA256 == f.SourceHeadSHA256 && m.BookSHA256 == f.BookHeadSHA256 && f.ExpiresUnix > now
	}
	if d.path == w.AtomicV3BotCancelPath {
		f := d.cf
		return m.CheckpointRef == f.CheckpointRef && m.SourceSequence == f.SourceSequence && m.BookSequence == f.BookSequence && m.SourceSHA256 == f.SourceSHA256 && m.BookSHA256 == f.BookSHA256 && f.ExpiresUnix > now
	}
	return false
}

// Execute claims exactly one native request and sends once. On unknown
// command, timeout or DB acknowledgement, it returns ErrUnknown and leaves
// the committed dispatch marker intact. No automatic or restart retry.
func (c *NativeBotCoordinatorV3) Execute(ctx context.Context, j ModeJournalV3, index int, d NativeDispatchV3, lease string) (ModeJournalV3, error) {
	var zero ModeJournalV3
	if ctx == nil || ctx.Err() != nil || c == nil || c.http == nil || c.store == nil || !c.cfg.Enabled ||
		j.Plan.BotID != c.cfg.BotID || j.Plan.Owner != c.cfg.OwnerID || j.Plan.SpecSHA != c.cfg.SpecSHA256 ||
		j.Plan.Symbol != c.cfg.Symbol || j.Plan.ReleaseRef != c.cfg.ReleaseRef || j.Plan.ReleaseEpoch != c.cfg.ReleaseEpoch ||
		d.botID != c.cfg.BotID || d.owner != c.cfg.OwnerID || d.specSHA != c.cfg.SpecSHA256 || d.symbol != c.cfg.Symbol ||
		d.release != c.cfg.ReleaseRef || d.epoch != c.cfg.ReleaseEpoch || !identifier(d.writer) || d.generation < 1 ||
		len(lease) < 1 || len(lease) > 4096 || strings.IndexFunc(lease, func(r rune) bool { return r < 33 || r > 126 }) >= 0 ||
		shaBytes([]byte(lease)) != d.leaseSHA || d.expires <= time.Now().Unix() {
		return zero, ErrConflict
	}
	if d.path != w.AtomicV3BotOpenPath && d.path != w.AtomicV3BotCancelPath {
		return zero, ErrConflict
	}
	if ctx.Err() != nil || !c.checkPre(d, time.Now().Unix()) {
		return zero, ErrConflict
	}
	claimed, e := c.store.ClaimFuturesNativeV3(ctx, j.Plan.BotID, j.Plan.Owner, j.PlanID, j.Revision, index, d, c.cfg.OpeningVerifier, c.cfg.CancelVerifier)
	if e != nil {
		return zero, e
	}
	if ctx.Err() != nil || claimed.PlanID != j.PlanID || index < 0 || index >= len(claimed.Entries) ||
		(d.path == w.AtomicV3BotOpenPath && claimed.Entries[index].OpeningDispatchSHA != d.sha) ||
		(d.path == w.AtomicV3BotCancelPath && claimed.Entries[index].CancelDispatchSHA != d.sha) ||
		d.expires <= time.Now().Unix() || !c.checkPre(d, time.Now().Unix()) {
		return zero, ErrUnknown
	}
	r, e := http.NewRequestWithContext(ctx, http.MethodPost, c.base+d.path, bytes.NewReader(d.body))
	if e != nil {
		return zero, ErrUnknown
	}
	// No reusable request body or idempotency header: never authorize a
	// transport retry. All non-definitive HTTP outcomes are reconciliation.
	r.GetBody = nil
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-BitDx-Writer", d.writer)
	r.Header.Set("X-BitDx-Writer-Epoch", strconv.FormatInt(d.generation, 10))
	r.Header.Set("X-BitDx-Lease-Token", lease)
	res, e := c.http.Do(r)
	if e != nil {
		return zero, ErrUnknown
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || len(res.Header.Values("Content-Type")) != 1 ||
		res.Header.Get("Content-Type") != "application/json" || len(res.Header.Values("Content-Encoding")) != 0 {
		return zero, ErrUnknown
	}
	max := 512 << 10
	if d.path == w.AtomicV3BotCancelPath {
		max = 8192
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, int64(max)+1))
	if e != nil || len(raw) == 0 || len(raw) > max {
		return zero, ErrUnknown
	}
	if d.path == w.AtomicV3BotOpenPath {
		p, e := w.DecodeOwnerModePlanV3(d.plan)
		if e != nil {
			return zero, ErrUnknown
		}
		if _, e = w.DecodeOwnerModeOutcomeV3(raw, p); e != nil {
			return zero, ErrUnknown
		}
	} else {
		p, e := w.DecodeAtomicV3CancelPlan(d.plan)
		if e != nil {
			return zero, ErrUnknown
		}
		if _, e = w.DecodeAtomicV3CancelReceipt(raw, d.plan, p); e != nil {
			return zero, ErrUnknown
		}
	}
	next, e := c.store.RecordFuturesNativeV3(ctx, j.Plan.BotID, j.Plan.Owner, j.PlanID, claimed.Revision, index, NativeDirectV3{dispatch: d, original: raw})
	if e != nil {
		return zero, ErrUnknown
	}
	return next, nil
}

// NativeRecoveryEvidenceV3 owns only bounded exact signed native recovery
// materials and an independent current authority pin. No generic verifier
// callback or signer from the response is accepted.
type NativeRecoveryEvidenceV3 struct {
	path                              string
	plan, reader, manifest, signature []byte
	pin                               w.OwnerModeRecoveryPinV3
}

func (c *NativeBotCoordinatorV3) SnapshotRecovery(d NativeDispatchV3, pin w.OwnerModeRecoveryPinV3, currentCheckpoint, currentSignature []byte, reply w.AtomicV3SignedObservationReply) (NativeRecoveryEvidenceV3, error) {
	var z NativeRecoveryEvidenceV3
	if len(pin.RecoverySigner) != ed25519.PublicKeySize {
		return z, ErrConflict
	}
	pin.RecoverySigner = bytes.Clone(pin.RecoverySigner)
	if c == nil || !c.cfg.Enabled || pin.ReleaseRef != c.cfg.ReleaseRef || pin.ReleaseEpoch != c.cfg.ReleaseEpoch || pin.Symbol != c.cfg.Symbol ||
		d.release != pin.ReleaseRef || d.epoch != pin.ReleaseEpoch || d.symbol != pin.Symbol || d.botID != c.cfg.BotID || d.owner != c.cfg.OwnerID ||
		pin.RecoverySignerRef != c.cfg.RecoverySignerRef || len(pin.RecoverySigner) != ed25519.PublicKeySize || shaBytes(pin.RecoverySigner) != c.cfg.RecoverySignerSHA256 ||
		pin.CheckpointSignerRef != c.cfg.CheckpointSignerRef || pin.CheckpointSignerSHA256 != shaBytes(c.cfg.CheckpointSigner) ||
		pin.LeaseSHA256 != d.leaseSHA || pin.WriterID != d.writer || pin.WriterGeneration != d.generation ||
		len(d.plan) == 0 || len(d.plan) > 128<<10 || len(reply.Reader) == 0 || len(reply.Reader) > 3<<20 ||
		len(reply.Manifest) == 0 || len(reply.Manifest) > 8192 || len(reply.Signature) != ed25519.SignatureSize {
		return z, ErrConflict
	}
	if d.path != w.AtomicV3BotOpenPath && d.path != w.AtomicV3BotCancelPath {
		return z, ErrConflict
	}
	if len(currentCheckpoint) == 0 || len(currentCheckpoint) > 8192 || len(currentSignature) != ed25519.SignatureSize {
		return z, ErrConflict
	}
	m, ok := decodeNativeCheckpointV3(bytes.Clone(currentCheckpoint), bytes.Clone(currentSignature), c.cfg.CheckpointSigner, time.Now().Unix())
	if !ok || m.CheckpointRef != pin.CurrentCheckpointRef || m.ReleaseRef != pin.ReleaseRef || m.ReleaseEpoch != pin.ReleaseEpoch ||
		m.Symbol != pin.Symbol || m.WriterID != pin.WriterID || m.WriterGeneration != pin.WriterGeneration || m.SourceSequence != pin.CurrentSourceSequence ||
		m.BookSequence != pin.CurrentBookSequence || m.SourceSHA256 != pin.CurrentSourceSHA256 || m.BookSHA256 != pin.CurrentBookSHA256 || m.ExpiresUnix != pin.ExpiresUnix {
		return z, ErrConflict
	}
	return NativeRecoveryEvidenceV3{path: d.path, plan: bytes.Clone(d.plan), reader: bytes.Clone(reply.Reader), manifest: bytes.Clone(reply.Manifest), signature: bytes.Clone(reply.Signature), pin: pin}, nil
}

// RecordNativeRecoveryV3 never promotes an unsigned original or an unknown
// bot grant consumption. Direct native success is mandatory before
// independent signed CURRENT original-effect verification. A historical
// replay, refusal or changed current source cannot create a readiness mark.
// The mark is historical evidence of verification, not an ongoing lease,
// permission for further mutation or proof that a strategy worker runs.
func RecordNativeRecoveryV3(b *models.Bot, j ModeJournalV3, index int, s NativeRecoveryEvidenceV3, now time.Time) (ModeJournalV3, error) {
	if j.Validate(b) != nil || index < 0 || index >= len(j.Entries) {
		return ModeJournalV3{}, ErrConflict
	}
	e := j.Entries[index]
	h := digest([]any{"bitdx-futures-bot-current-native-recovery-v3", shaBytes(s.manifest), shaBytes(s.signature), shaBytes(s.reader)})
	n := j
	n.Entries = append([]ModeEntryV3(nil), j.Entries...)
	switch s.path {
	case w.AtomicV3BotOpenPath:
		if observedNativeOriginal(e.OpeningDirectSHA, e.OpeningConsumptionSHA) == "" || e.NativePlanSHA != shaBytes(s.plan) || e.NativeOutcomeSHA == "" {
			return ModeJournalV3{}, ErrUnknown
		}
		v, err := w.VerifyOwnerModeRecoveryV3(s.pin, s.plan, s.reader, s.manifest, s.signature, now.Unix())
		if err != nil {
			return ModeJournalV3{}, ErrConflict
		}
		raw, ok := v.OriginalOutcome()
		if !ok || shaBytes(raw) != e.NativeOutcomeSHA {
			return ModeJournalV3{}, ErrConflict
		}
		if _, _, ok = v.CurrentBook(); !ok {
			return ModeJournalV3{}, ErrUnknown
		}
		p, err := w.DecodeOwnerModePlanV3(s.plan)
		if err != nil {
			return ModeJournalV3{}, ErrConflict
		}
		o, err := w.DecodeOwnerModeOutcomeV3(raw, p)
		if err != nil || o.Outcome != "COMMITTED" {
			return ModeJournalV3{}, ErrUnknown
		}
		if e.OpeningRecoverySHA != "" {
			if e.OpeningRecoverySHA == h {
				return j, nil
			}
			return ModeJournalV3{}, ErrConflict
		}
		n.Entries[index].OpeningRecoverySHA = h
	case w.AtomicV3BotCancelPath:
		if observedNativeOriginal(e.CancelDirectSHA, e.CancelConsumptionSHA) == "" || e.NativeExitPlanSHA != shaBytes(s.plan) || e.NativeExitReceiptSHA == "" {
			return ModeJournalV3{}, ErrUnknown
		}
		v, err := w.VerifyAtomicV3ExitRecovery(s.pin, s.plan, s.reader, s.manifest, s.signature, now.Unix())
		if err != nil {
			return ModeJournalV3{}, ErrConflict
		}
		raw, ok := v.OriginalReceipt()
		if !ok || shaBytes(raw) != e.NativeExitReceiptSHA {
			return ModeJournalV3{}, ErrConflict
		}
		_, book, ok := v.CurrentBook()
		if !ok {
			return ModeJournalV3{}, ErrUnknown
		}
		for _, r := range book {
			if r.ID == e.OrderID {
				return ModeJournalV3{}, ErrConflict
			}
		}
		if e.CancelRecoverySHA != "" {
			if e.CancelRecoverySHA == h {
				return j, nil
			}
			return ModeJournalV3{}, ErrConflict
		}
		n.Entries[index].CancelRecoverySHA = h
	default:
		return ModeJournalV3{}, ErrConflict
	}
	n.Revision++
	if n.Validate(b) != nil {
		return ModeJournalV3{}, ErrConflict
	}
	return n, nil
}

type NativeRecoveryStoreV3 interface {
	RecordFuturesNativeRecoveryV3(context.Context, string, string, string, int64, int, NativeRecoveryEvidenceV3) (ModeJournalV3, error)
}

// ObserveCurrent consumes an independently provided current signed native
// recovery, not a mutation endpoint. Native recovery uses the separately
// admitted read/sign role; never present the bot cert as the user gateway.
func (c *NativeBotCoordinatorV3) ObserveCurrent(ctx context.Context, j ModeJournalV3, index int, d NativeDispatchV3, pin w.OwnerModeRecoveryPinV3, currentCheckpoint, currentSignature []byte, reply w.AtomicV3SignedObservationReply) (ModeJournalV3, error) {
	if ctx == nil || ctx.Err() != nil || c == nil || j.Plan.BotID != c.cfg.BotID || j.Plan.Owner != c.cfg.OwnerID || j.Plan.SpecSHA != c.cfg.SpecSHA256 {
		return ModeJournalV3{}, ErrConflict
	}
	s, e := c.SnapshotRecovery(d, pin, currentCheckpoint, currentSignature, reply)
	if e != nil {
		return ModeJournalV3{}, e
	}
	rs, ok := c.store.(NativeRecoveryStoreV3)
	if !ok || ctx.Err() != nil {
		return ModeJournalV3{}, ErrConflict
	}
	return rs.RecordFuturesNativeRecoveryV3(ctx, j.Plan.BotID, j.Plan.Owner, j.PlanID, j.Revision, index, s)
}

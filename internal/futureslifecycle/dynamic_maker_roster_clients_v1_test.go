package futureslifecycle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
	"github.com/dex/bots/internal/models"
)

type makerRosterTestStoreV1 struct {
	DynamicStrategyStoreV1
	j     DynamicStrategyJournalV1
	scope DynamicStoreScopeV1
}

func (s makerRosterTestStoreV1) ReadDynamicV1(context.Context) (DynamicStrategyJournalV1, error) {
	return s.j, nil
}
func (s makerRosterTestStoreV1) DynamicScopeV1() DynamicStoreScopeV1 { return s.scope }

type makerRosterTestPhaseV1 struct {
	DynamicProtectedReadCancelSourceV1
	phase func() WorkerPermitInputV1
}

func (s makerRosterTestPhaseV1) WorkerPhase(context.Context, DynamicStoreScopeV1, string, string) (WorkerPermitInputV1, error) {
	return s.phase(), nil
}

type makerRosterTestOriginalsV1 func(DynamicMakerRosterOriginalProofRequestV1) (DynamicMakerRosterOriginalProofReplyV1, error)

func (f makerRosterTestOriginalsV1) ObserveMakerRosterOriginalProofs(_ context.Context, q DynamicMakerRosterOriginalProofRequestV1) (DynamicMakerRosterOriginalProofReplyV1, error) {
	return f(q)
}

func TestMakerRosterBindingOwnsKeyBeforePinVerificationV1(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{76}, 32)).Public().(ed25519.PublicKey)
	expectedHash := shaBytes(key)
	x := DynamicMakerRosterTransportBindingV1{Current: w.OwnerModeRecoveryPinV3{RecoverySigner: key}, Expected: []w.BotMakerRosterExpectedV1{{Entry: w.BotMakerRosterEntryV1{OrderID: "fixture-original"}}}}
	owned, ok := ownMakerRosterBindingV1(x)
	if !ok || shaBytes(owned.Current.RecoverySigner) != expectedHash || owned.Expected[0] != x.Expected[0] {
		t.Fatal("exact owned key and entry")
	}
	x.Current.RecoverySigner[0] ^= 1
	x.Expected[0].Entry.OrderID = "changed"
	if shaBytes(owned.Current.RecoverySigner) != expectedHash || owned.Expected[0].Entry.OrderID != "fixture-original" {
		t.Fatal("caller changed retained identity")
	}
	other, ok := ownMakerRosterBindingV1(x)
	if !ok || shaBytes(other.Current.RecoverySigner) == expectedHash {
		t.Fatal("mutated key unexpectedly matches original pin")
	}
	x.Current.RecoverySigner = x.Current.RecoverySigner[:31]
	if _, ok := ownMakerRosterBindingV1(x); ok {
		t.Fatal("invalid public key length")
	}
}

// Synthetic closed transport and missing-proof test only. Neither fake
// HTTP response alone certifies a native order or independent authority.
func TestNativeMakerRosterTransportAndProofGateV1(t *testing.T) {
	fixture := func(seed byte, uri string, ca bool) ([]byte, []byte, []byte, string) {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
		u, _ := url.Parse(uri)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(seed)), NotBefore: time.Unix(1, 0), NotAfter: time.Unix(4102444800, 0), IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{u}}
		der, e := x509.CreateCertificate(bytes.NewReader(bytes.Repeat([]byte{1}, 128)), tmpl, tmpl, key.Public(), key)
		if e != nil {
			t.Fatal(e)
		}
		raw, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		leaf, e := x509.ParseCertificate(der)
		if e != nil {
			t.Fatal(e)
		}
		return der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), shaBytes(leaf.RawSubjectPublicKeyInfo)
	}
	b, j, r, m := dynamicFixtureV1(t, "futures_grid", map[string]string{"marginMode": "ISOLATED", "lowerPrice": "90", "upperPrice": "110", "grids": "2", "leverage": "5"})
	candidate, e := planDynamicCandidateV1(j, r, m, VerifiedGridTerminalV1{})
	if e != nil {
		t.Fatal(e)
	}
	j, e = ApplyDynamicCandidateV1(b, j, candidate, time.UnixMilli(105100))
	if e != nil {
		t.Fatal(e)
	}
	j = completeDynamicFixtureV1(t, b, j, 106000)
	b.Status = models.StatusError
	now := time.Now().Unix()
	expiry := now + 30
	j.WorkerRuns[0].ClaimExpiresUnix = expiry
	r = j.WorkerRuns[0]
	cy := j.Cycles[0]
	_, praw, _ := openingGrantFixture(t, b, cy.Child, 0)
	p, e := w.DecodeOwnerModePlanV3(praw)
	if e != nil {
		t.Fatal(e)
	}
	spec := cy.Specs[0]
	p.Intent.Side = spec.Side
	p.Intent.QtyRaw = spec.QtyRaw
	p.Intent.Leverage = spec.Leverage
	p.Intent.LimitPriceRaw = spec.LimitPriceRaw
	p.Intent.MaxPriceRaw = spec.MaxPriceRaw
	p.BestOpposingPriceRaw = spec.LimitPriceRaw + strategyScaleV1
	p.IntentSHA256, e = w.OwnerModeIntentDigestV3(p.Intent)
	if e != nil {
		t.Fatal(e)
	}
	praw, e = w.EncodeOwnerModePlanV3(p)
	if e != nil {
		t.Fatal(e)
	}
	j.Cycles[0].Child.Entries[0].NativePlanSHA = shaBytes(praw)
	en := j.Cycles[0].Child.Entries[0]
	h := modeHash("a")
	scope := DynamicStoreScopeV1{BotID: j.BotID, Owner: j.Owner, RootID: j.ID, WorkerID: r.WorkerID, WorkerLeaseSHA256: r.WorkerLeaseSHA256, WorkerGeneration: r.Generation}
	bs := w.BotMakerRosterScopeV1{ReaderApprovalRef: "fixture-roster", BotID: j.BotID, OwnerID: j.Owner, BotSpecSHA256: j.SpecSHA, RootSHA256: j.ID, RosterSHA256: h, ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, Symbol: j.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, LeaseSHA256: r.WriterLeaseSHA256}
	local, e := dynamicMakerRosterLocalEntriesV1(j, []string{en.OrderID})
	if e != nil {
		t.Fatal(e)
	}
	raw := func(x any) json.RawMessage {
		r, e := json.Marshal(x)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	order := w.BotMakerOrderReadV1{Scope: raw(local[0].expected.Entry), State: "OPEN", OrderType: "LIMIT", Side: spec.Side, PriceRaw: spec.LimitPriceRaw, MaxPriceRaw: spec.MaxPriceRaw, Leverage: spec.Leverage, QtyRaw: spec.QtyRaw, RemainingRaw: spec.QtyRaw, OrderVersion: 1, OriginalOutcomeSHA256: en.NativeOutcomeSHA, OriginalTxSHA256: h, OriginalPostSourceSequence: 2, OriginalPostBookSequence: 2, OriginalPostSourceSHA256: h, OriginalPostBookSHA256: h, MakerFills: []json.RawMessage{}, Terminal: json.RawMessage(`{"kind":"NONE"}`)}
	roster := raw(w.BotMakerRosterReadV1{Version: 1, BotMakerRosterScopeV1: bs, CurrentSourceSequence: 3, CurrentBookSequence: 3, CurrentSourceSHA256: h, CurrentBookSHA256: h, ReadExpiresUnix: expiry, Orders: []json.RawMessage{raw(order)}})
	data := raw(map[string]any{"version": 1, "planReaderApprovalRef": "fixture-plans", "rosterReaderApprovalRef": bs.ReaderApprovalRef, "rosterSha256": bs.RosterSHA256, "rosterReaderSha256": shaBytes(roster), "planReadExpiresUnix": expiry, "plans": []any{map[string]any{"kind": "OPEN", "planSha256": shaBytes(praw), "planBytes": base64.StdEncoding.EncodeToString(praw)}}})
	makeRole := func(seed byte, readURI, serverURI, port, approval string) NativeStockMakerRosterRoleConfigV1 {
		der, crt, key, spki := fixture(seed, readURI, false)
		_, ca, _, _ := fixture(seed+1, serverURI, true)
		return NativeStockMakerRosterRoleConfigV1{Enabled: true, Scope: bs, PlanReaderApprovalRef: approval, Origin: "https://127.0.0.1:" + port, ServerName: "127.0.0.1", ServerURI: serverURI, ClientURI: readURI, ServerCertSHA256: shaBytes([]byte(serverURI)), ServerSPKISHA256: shaBytes([]byte(serverURI + "spki")), ClientCertSHA256: shaBytes(der), ClientSPKISHA256: spki, ServerCAPEM: ca, ClientCertificatePEM: crt, ClientKeyPEM: key}
	}
	dc := makeRole(51, "spiffe://fixture/discovery", "spiffe://fixture/discovery-server", "8441", "fixture-plans")
	sc := makeRole(53, "spiffe://fixture/signer", "spiffe://fixture/signer-server", "8442", "")
	disc, e := NewNativeStockMakerRosterDiscoveryClientV1(dc)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := NewNativeStockMakerRosterSignerClientV1(sc)
	if e != nil {
		t.Fatal(e)
	}
	defer disc.Close()
	defer signer.Close()
	if !uniqueMakerRoleV1(disc.role, signer.role) {
		t.Fatal("roles not distinct")
	}
	if _, e := NewNativeStockMakerRosterSignerClientV1(dc); e == nil {
		t.Fatal("discovery approval entered signer config")
	}
	bad := dc
	bad.Origin = "https://example.test:8441"
	bad.ServerName = "example.test"
	if _, e := NewNativeStockMakerRosterDiscoveryClientV1(bad); e == nil {
		t.Fatal("DNS endpoint accepted")
	}
	dCalls, sCalls := 0, 0
	reply := string(raw(w.BotMakerRosterDiscoveryReplyV1{Roster: roster, PlanBytes: data}))
	disc.role.http = &http.Client{Transport: stockPrestateRoundTripV1(func(req *http.Request) (*http.Response, error) {
		dCalls++
		body, _ := io.ReadAll(req.Body)
		if req.URL.String() != dc.Origin+w.BotMakerRosterDiscoveryPathV1 || req.GetBody != nil || len(req.Header) != 1 || string(body) != string(raw(w.BotMakerRosterDiscoveryRequestV1{Scope: bs, PlanReaderApprovalRef: "fixture-plans"})) {
			t.Fatal("wrong discovery path/body or raw authority")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(reply)), ContentLength: int64(len(reply)), Request: req}, nil
	})}
	sigManifest := raw(w.BotMakerRosterManifestV1{Version: 1, SignerRef: "fixture-roster", ReaderSHA256: shaBytes(roster), ExpiresUnix: expiry})
	sr := string(raw(w.BotMakerRosterSigningReplyV1{Reader: roster, Manifest: sigManifest, Signature: make([]byte, 64)}))
	signer.role.http = &http.Client{Transport: stockPrestateRoundTripV1(func(req *http.Request) (*http.Response, error) {
		sCalls++
		body, _ := io.ReadAll(req.Body)
		if req.URL.String() != sc.Origin+w.BotMakerRosterSignerPathV1 || req.GetBody != nil || len(req.Header) != 1 || bytes.Contains(body, []byte(`"Reader"`)) || bytes.Contains(body, []byte(`"reader"`)) {
			t.Fatal("wrong signer path or caller Reader/token")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(sr)), ContentLength: int64(len(sr)), Request: req}, nil
	})}
	if _, e = disc.discover(context.Background(), bs, expiry); e != nil || dCalls != 1 {
		t.Fatal("closed discovery fixture", e)
	}
	if _, e = signer.sign(context.Background(), bs, w.BotMakerRosterInputsV1{}, expiry); e != nil || sCalls != 1 {
		t.Fatal("closed signer response transport only", e)
	}
	if _, e = signer.sign(context.Background(), bs, w.BotMakerRosterInputsV1{Reader: roster}, expiry); e == nil || sCalls != 1 {
		t.Fatal("caller raw Reader reached signer")
	}
	badScope := bs
	badScope.ReaderApprovalRef = "wrong"
	if _, e = disc.discover(context.Background(), badScope, expiry); e == nil || dCalls != 1 {
		t.Fatal("wrong scope reached discovery")
	}
	// Exact signed worker READBACK + positive scoped plan bytes alone still
	// cannot obtain a signature unless the complete independent original
	// and checkpoint proof source returns valid evidence.
	workerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{61}, 32))
	cpKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{62}, 32))
	recKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{63}, 32))
	rosterKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{64}, 32))
	verifier, e := NewWorkerPermitVerifierV1("worker-issuer", WorkerPermitRoleV1, workerKey.Public().(ed25519.PublicKey))
	if e != nil {
		t.Fatal(e)
	}
	cp := nativeCheckpointV3{Version: 3, CheckpointRef: "fixture-cp", ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, Symbol: j.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, SourceSequence: 3, BookSequence: 3, SourceSHA256: h, BookSHA256: h, ObservedUnix: now, ExpiresUnix: expiry}
	request := DynamicStockMakerRosterRequestV1{Scope: scope, SpecSHA: j.SpecSHA, ReleaseRef: j.ReleaseRef, Symbol: j.Symbol, WriterID: r.WriterID, WriterLeaseSHA256: r.WriterLeaseSHA256, ReleaseEpoch: j.ReleaseEpoch, WriterGeneration: r.WriterGeneration, Revision: j.Revision, CheckpointRef: cp.CheckpointRef, SourceSHA256: h, BookSHA256: h, SourceSequence: 3, BookSequence: 3, ExpiresUnix: expiry, Entries: []w.BotMakerRosterExpectedV1{local[0].expected}}
	permit := WorkerPermitV1{Version: 1, Phase: "READBACK", IssuerRole: WorkerPermitRoleV1, SignerRef: verifier.signerRef, PermitRef: "fixture-read", BotID: j.BotID, OwnerID: j.Owner, SpecSHA256: j.SpecSHA, BotPlanID: j.ID, Symbol: j.Symbol, ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, WorkerID: r.WorkerID, WorkerGeneration: r.Generation, FencedThrough: r.Generation - 1, WorkerLeaseSHA256: r.WorkerLeaseSHA256, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, WriterLeaseSHA256: r.WriterLeaseSHA256, CurrentCheckpointRef: cp.CheckpointRef, CurrentSourceSequence: 3, CurrentBookSequence: 3, CurrentSourceSHA256: h, CurrentBookSHA256: h, EvidenceSHA256: DynamicStockMakerRosterAdmissionDigestV1(request, bs), IssuedUnix: now, ExpiresUnix: expiry}
	pr, cpr := raw(permit), raw(cp)
	ad := WorkerPermitInputV1{pr, ed25519.Sign(workerKey, append([]byte(WorkerPermitDomainV1), pr...)), cpr, ed25519.Sign(cpKey, append([]byte("BITDX_FUTURES_V3_CHECKPOINT_V1\n"), cpr...))}
	head := w.OwnerModeRecoveryPinV3{ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, Symbol: j.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, LeaseSHA256: r.WriterLeaseSHA256, CurrentCheckpointRef: cp.CheckpointRef, CurrentSourceSequence: 3, CurrentBookSequence: 3, CurrentSourceSHA256: h, CurrentBookSHA256: h, CheckpointSignerRef: "checkpoint", CheckpointSignerSHA256: shaBytes(cpKey.Public().(ed25519.PublicKey)), RecoverySignerRef: "recover", RecoverySigner: recKey.Public().(ed25519.PublicKey), ExpiresUnix: expiry}
	calls := 0
	source := &protectedNativeMakerRosterSourceV1{native: &NativeBotCoordinatorV3{cfg: NativeBotV3Config{CheckpointSigner: cpKey.Public().(ed25519.PublicKey)}}, store: makerRosterTestStoreV1{j: j, scope: scope}, phase: makerRosterTestPhaseV1{phase: func() WorkerPermitInputV1 { return ad }}, originals: makerRosterTestOriginalsV1(func(q DynamicMakerRosterOriginalProofRequestV1) (DynamicMakerRosterOriginalProofReplyV1, error) {
		calls++
		if q.RosterSHA256 != shaBytes(roster) || q.PlanReaderSHA256 != shaBytes(data) || !bytes.Equal(q.PlanReader, data) || !bytes.Equal(q.Checkpoint, cpr) || !bytes.Equal(q.CheckpointSignature, ad.CheckpointSignature) || len(q.Plans) != 1 || !bytes.Equal(q.Plans[0].Plan, praw) {
			t.Fatal("unbound original proof request")
		}
		return DynamicMakerRosterOriginalProofReplyV1{}, nil // actual missing independent originals
	}), bindings: []DynamicMakerRosterTransportBindingV1{{Scope: bs, Current: head, Expected: request.Entries, Discovery: disc, Signer: signer}}, roster: DynamicStockSignerPinV1{"roster", rosterKey.Public().(ed25519.PublicKey)}, worker: verifier}
	if _, e := source.ObserveStockMakerRoster(context.Background(), request); e == nil || calls != 1 || sCalls != 1 {
		t.Fatal("missing original source reached signer or promoted", e, calls, sCalls)
	}
	// The concrete third role uses the exact committed backend request.
	// No raw roster, arbitrary plan ID/bytes, or token on the wire. A
	// malformed/unsigned native response never reaches the roster signer.
	oc := makeRole(55, "spiffe://fixture/original", "spiffe://fixture/original-server", "8443", "fixture-plans")
	pin := w.BotMakerRosterOriginalProofPinV1{Roster: w.BotMakerRosterPinV1{Scope: bs, Current: head, CheckpointKey: cpKey.Public().(ed25519.PublicKey), RosterKey: rosterKey.Public().(ed25519.PublicKey), RosterSignerRef: "roster", Orders: request.Entries, OtherAuthorityRefs: []string{"worker-issuer"}, OtherAuthorityKeys: []ed25519.PublicKey{workerKey.Public().(ed25519.PublicKey)}}, PlanReaderApprovalRef: "fixture-plans", RecoveryReaderApprovalRef: "fixture-original-read"}
	orig, e := NewNativeStockMakerRosterOriginalClientV1(NativeStockMakerRosterOriginalClientConfigV1{oc, pin})
	if e != nil || !uniqueMakerRoleV1(orig.role, disc.role) || !uniqueMakerRoleV1(orig.role, signer.role) {
		t.Fatal("distinct fixed original role", e)
	}
	defer orig.Close()
	wrong := pin
	wrong.Roster.OtherAuthorityKeys = []ed25519.PublicKey{cpKey.Public().(ed25519.PublicKey)}
	if _, e := NewNativeStockMakerRosterOriginalClientV1(NativeStockMakerRosterOriginalClientConfigV1{oc, wrong}); e == nil {
		t.Fatal("checkpoint key alias")
	}
	oCalls := 0
	expectedBody := raw(w.BotMakerRosterOriginalProofRequestV1{Scope: bs, PlanReaderApprovalRef: "fixture-plans", RecoveryReaderApprovalRef: "fixture-original-read", RosterReaderSHA256: shaBytes(roster), PlanReaderSHA256: shaBytes(data), Checkpoint: cpr, CheckpointSignature: ad.CheckpointSignature})
	oReply := raw(w.BotMakerRosterOriginalProofReplyV1{RosterReaderSHA256: shaBytes(roster), PlanReaderSHA256: shaBytes(data), ReadExpiresUnix: expiry, Checkpoint: cpr, CheckpointSignature: ad.CheckpointSignature})
	orig.role.http = &http.Client{Transport: stockPrestateRoundTripV1(func(req *http.Request) (*http.Response, error) {
		oCalls++
		body, _ := io.ReadAll(req.Body)
		if req.URL.String() != oc.Origin+w.BotMakerRosterOriginalProofPathV1 || req.GetBody != nil || len(req.Header) != 1 || !bytes.Equal(body, expectedBody) {
			t.Fatal("unrelated original operation or raw credential")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(oReply)), ContentLength: int64(len(oReply)), Request: req}, nil
	})}
	source.originals = nil
	source.bindings[0].Original = orig
	if _, e := source.ObserveStockMakerRoster(context.Background(), request); e == nil || oCalls != 1 || sCalls != 1 {
		t.Fatal("incomplete exact original proof reached roster signer", e, oCalls, sCalls)
	}
	parsed, e := w.DecodeBotMakerRosterPlanBytesV1(data, roster, bs, "fixture-plans", now)
	if e != nil {
		t.Fatal(e)
	}
	badOriginal := DynamicMakerRosterOriginalProofRequestV1{Request: request, Scope: bs, PlanReaderApprovalRef: "fixture-plans", RosterSHA256: shaBytes(roster), PlanReaderSHA256: shaBytes(data), Roster: roster, PlanReader: data, Checkpoint: cpr, CheckpointSignature: bytes.Clone(ad.CheckpointSignature), Plans: parsed.Plans, ExpiresUnix: expiry}
	badOriginal.CheckpointSignature[0] ^= 1
	if _, e := orig.observe(context.Background(), badOriginal); e == nil || oCalls != 1 {
		t.Fatal("unverified current checkpoint reached original service")
	}
}

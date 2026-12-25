package futureslifecycle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"testing"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
)

// This one offline synthetic test uses the actual four typed HTTP clients,
// canonical wire verifiers, real worker permit verification, and root
// composition. All keys and order/effect bytes are fixture-only. The
// RoundTrippers do not execute SQL, authenticate an actual service, or
// assert any real native result, prior inventory, physical fence or CAS.
type pipelineFixtureAuthorityV1 struct {
	DynamicProtectedReadCancelSourceV1
	DynamicStockPlanApprovalSourceV1
	DynamicStockWriterLeaseSourceV1
	permit func(string, string) WorkerPermitInputV1
}

func (f pipelineFixtureAuthorityV1) WorkerPhase(_ context.Context, _ DynamicStoreScopeV1, phase, evidence string) (WorkerPermitInputV1, error) {
	return f.permit(phase, evidence), nil
}

func TestNativeDynamicRootProofTransportCompositionV1(t *testing.T) {
	raw := func(x any) json.RawMessage {
		t.Helper()
		b, e := json.Marshal(x)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	key := func(seed byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32)) }
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	sign := func(k ed25519.PrivateKey, domain string, b []byte) []byte {
		return ed25519.Sign(k, append([]byte(domain), b...))
	}
	b, j, r, m := dynamicFixtureV1(t, "futures_dca", map[string]string{"marginMode": "ISOLATED", "amount": "100", "intervalSec": "60", "side": "BUY", "leverage": "2"})
	candidate, e := planDynamicCandidateV1(j, r, m, VerifiedGridTerminalV1{})
	if e != nil {
		t.Fatal(e)
	}
	j, e = ApplyDynamicCandidateV1(b, j, candidate, time.UnixMilli(105100))
	if e != nil {
		t.Fatal(e)
	}
	// Stop an initiated but unfinished cycle. A zero-fill IOC cannot
	// pretend that this DCA cycle completed its requested quantity.
	now := time.Now().Unix()
	expiry := now + 45
	r.ClaimExpiresUnix = expiry
	r.DrainSHA256 = modeHash("f")
	j.WorkerRuns[0] = r
	j.Revision++
	cy := j.Cycles[0]
	spec := cy.Specs[0]
	_, pr, _ := openingGrantFixture(t, b, cy.Child, 0)
	plan, e := w.DecodeOwnerModePlanV3(pr)
	if e != nil {
		t.Fatal(e)
	}
	plan.WriterID, plan.WriterGeneration = r.WriterID, r.WriterGeneration
	plan.Intent.OrderType, plan.Intent.TimeInForce, plan.Intent.PostOnly = spec.OrderType, spec.TimeInForce, spec.PostOnly
	plan.Intent.Side, plan.Intent.QtyRaw, plan.Intent.Leverage = spec.Side, spec.QtyRaw, spec.Leverage
	plan.Intent.LimitPriceRaw, plan.Intent.MarketWorstPriceRaw, plan.Intent.MaxPriceRaw = spec.LimitPriceRaw, spec.MarketWorstPriceRaw, spec.MaxPriceRaw
	plan.BestOpposingPriceRaw = 0
	plan.Remainder = &w.OwnerModeEffectV3{EffectID: "fixture-zero-fill-cancel", CommandSHA256: modeHash("e")}
	// Zero-fill committed IOC leaves no position and no resting order.
	bseq := plan.BookSequence
	book := raw(map[string]any{"version": 3, "releaseRef": j.ReleaseRef, "releaseEpoch": j.ReleaseEpoch, "symbol": j.Symbol, "bookSequence": bseq, "orders": []any{}})
	plan.BookHeadSHA256 = shaBytes(book)
	plan.IntentSHA256, e = w.OwnerModeIntentDigestV3(plan.Intent)
	if e != nil {
		t.Fatal(e)
	}
	pr, e = w.EncodeOwnerModePlanV3(plan)
	if e != nil {
		t.Fatal("fixture canonical market plan", e)
	}
	ph := shaBytes(pr)
	receipt := func(x *w.OwnerModeEffectV3, kind string, version int64) *w.OwnerModeReceiptV3 {
		rb, e := w.EncodeOwnerModeStoredReceiptV3(w.OwnerModeStoredReceiptV3{Version: 3, EffectID: x.EffectID, Kind: kind, Symbol: j.Symbol, PlanSHA256: ph, CommandSHA256: x.CommandSHA256, WriterGeneration: r.WriterGeneration, QtyRaw: spec.QtyRaw, ReceiptVersion: version, Status: "applied"})
		if e != nil {
			t.Fatal(e)
		}
		return &w.OwnerModeReceiptV3{Effect: *x, ReceiptBytes: rb, ReceiptSHA256: shaBytes(rb), WriterGeneration: r.WriterGeneration, QtyRaw: spec.QtyRaw}
	}
	reserve, rem := receipt(plan.Reserve, "reserve", 1), receipt(plan.Remainder, "cancel", 2)
	out := w.OwnerModeOutcomeV3{Version: 3, PlanSHA256: ph, Outcome: "COMMITTED", DecisionUnix: plan.ObservedUnix, WriterGeneration: r.WriterGeneration, CanceledRaw: spec.QtyRaw, Reserve: reserve, Fills: []w.OwnerModeReceiptV3{}, Remainder: rem, AtomicCommitRef: "atomic-" + ph, DecisionEvidenceSHA256: modeHash("a")}
	outRaw, e := w.EncodeOwnerModeOutcomeV3(out, plan)
	if e != nil {
		t.Fatal("fixture canonical original", e)
	}
	oh := shaBytes(outRaw)
	en := &j.Cycles[0].Child.Entries[0]
	en.NativePlanSHA, en.NativeOutcomeSHA, en.OpeningDirectSHA = ph, oh, oh
	// Prior durable grant/dispatch markers are synthetic prevalidated
	// local state. Original and recovery bytes below are real canonical
	// fixture encodings and independently verified by the actual client.
	en.IntentSHA = plan.IntentSHA256
	en.OpeningGrantSHA = modeHash("4")
	en.OpeningGrantNonceSHA = digest([]any{"fixture-nonce", cy.Child.PlanID})
	en.OpeningGrantRefSHA = digest([]any{"fixture-grant", cy.Child.PlanID})
	en.OpeningDispatchSHA = modeHash("7")
	en.OpeningRecoverySHA = modeHash("8")
	j.Cycles[0].Child.Revision += 6
	j.Revision += 6
	sseq := plan.CheckpointSequence + 1
	source := raw(map[string]any{"version": 3, "releaseRef": j.ReleaseRef, "releaseEpoch": j.ReleaseEpoch, "symbol": j.Symbol, "writerId": r.WriterID, "writerGeneration": r.WriterGeneration, "sourceSequence": sseq, "bookSequence": bseq, "bookSha256": shaBytes(book),
		"custody": []any{map[string]any{"ownerId": j.Owner, "custodyRef": plan.Intent.CustodyRef, "version": plan.Intent.CustodyVersion + 2, "custodySha256": modeHash("e")}}, "positions": []any{},
		"effects":  []any{map[string]any{"effectId": reserve.Effect.EffectID, "planSha256": ph, "receiptSha256": reserve.ReceiptSHA256}, map[string]any{"effectId": rem.Effect.EffectID, "planSha256": ph, "receiptSha256": rem.ReceiptSHA256}},
		"outcomes": []any{map[string]any{"planSha256": ph, "outcomeSha256": oh}}, "outbox": []any{map[string]any{"planSha256": ph, "eventSha256": modeHash("c")}}})
	sh, bh := shaBytes(source), shaBytes(book)
	cpKey, recKey, rosterKey, rootKey, workerKey, marketKey := key(61), key(62), key(63), key(64), key(65), key(66)
	prepKey, policyKey, ownerKey, openKey, cancelKey := key(67), key(68), key(69), key(70), key(71)
	cp := nativeCheckpointV3{Version: 3, CheckpointRef: "post-fixture-current", ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, Symbol: j.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, SourceSequence: sseq, BookSequence: bseq, SourceSHA256: sh, BookSHA256: bh, ObservedUnix: now, ExpiresUnix: expiry}
	cpr := raw(cp)
	cps := sign(cpKey, "BITDX_FUTURES_V3_CHECKPOINT_V1\n", cpr)
	head := w.OwnerModeRecoveryPinV3{ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, Symbol: j.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, LeaseSHA256: r.WriterLeaseSHA256, CurrentCheckpointRef: cp.CheckpointRef, CurrentSourceSequence: sseq, CurrentBookSequence: bseq, CurrentSourceSHA256: sh, CurrentBookSHA256: bh, CheckpointSignerRef: "fixture-checkpoint-role", CheckpointSignerSHA256: shaBytes(pub(cpKey)), RecoverySignerRef: "fixture-recovery-role", RecoverySigner: pub(recKey), ExpiresUnix: expiry}
	scope := DynamicStoreScopeV1{BotID: j.BotID, Owner: j.Owner, RootID: j.ID, WorkerID: r.WorkerID, WorkerLeaseSHA256: r.WorkerLeaseSHA256, WorkerGeneration: r.Generation}
	m.m.BotID, m.m.OwnerID, m.m.SpecSHA256, m.m.DynamicID = j.BotID, j.Owner, j.SpecSHA, j.ID
	m.m.WorkerID, m.m.WorkerGeneration, m.m.WorkerLeaseSHA256 = r.WorkerID, r.Generation, r.WorkerLeaseSHA256
	m.m.ReleaseRef, m.m.ReleaseEpoch, m.m.Symbol = j.ReleaseRef, j.ReleaseEpoch, j.Symbol
	m.m.WriterID, m.m.WriterGeneration, m.m.WriterLeaseSHA256 = r.WriterID, r.WriterGeneration, r.WriterLeaseSHA256
	m.m.CheckpointRef, m.m.SourceSHA256, m.m.BookSHA256 = cp.CheckpointRef, sh, bh
	m.m.SourceSequence, m.m.BookSequence = sseq, bseq
	m.m.ObservedMillis, m.m.ExpiresMillis = now*1000, expiry*1000
	q, _, e := dynamicStockRootTerminalRequestV1(j, scope, r, m, time.Now())
	if e != nil || len(q.Expected) != 1 {
		t.Fatal("fixture durable root expected", e)
	}
	bs := w.BotMakerRosterScopeV1{ReaderApprovalRef: "fixture-roster-read", BotID: j.BotID, OwnerID: j.Owner, BotSpecSHA256: j.SpecSHA, RootSHA256: j.ID, RosterSHA256: modeHash("d"), ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, Symbol: j.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, LeaseSHA256: r.WriterLeaseSHA256}
	rs := w.BotRootTerminalScopeV1{ReaderApprovalRef: "fixture-root-read", BotID: j.BotID, OwnerID: j.Owner, BotSpecSHA256: j.SpecSHA, RootSHA256: j.ID, RootRosterSHA256: modeHash("e"), ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, Symbol: j.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, LeaseSHA256: r.WriterLeaseSHA256}
	row := w.BotMakerOrderReadV1{Scope: raw(q.Batches[0].Entries[0].Entry), State: "CANCELED", OrderType: "MARKET", Side: spec.Side, PriceRaw: spec.LimitPriceRaw, MaxPriceRaw: spec.MaxPriceRaw, Leverage: spec.Leverage, QtyRaw: spec.QtyRaw, CanceledRaw: spec.QtyRaw, OrderVersion: 2, OriginalOutcomeSHA256: oh, OriginalTxSHA256: modeHash("a"), OriginalPostSourceSequence: sseq, OriginalPostBookSequence: bseq, OriginalPostSourceSHA256: sh, OriginalPostBookSHA256: bh, MakerFills: []json.RawMessage{}, Terminal: raw(map[string]any{"kind": "ORIGINAL_IOC", "planSha256": ph, "outcomeSha256": oh})}
	roster := raw(w.BotMakerRosterReadV1{Version: 1, BotMakerRosterScopeV1: bs, CurrentSourceSequence: sseq, CurrentBookSequence: bseq, CurrentSourceSHA256: sh, CurrentBookSHA256: bh, ReadExpiresUnix: expiry, Orders: []json.RawMessage{raw(row)}})
	plans := raw(map[string]any{"version": 1, "planReaderApprovalRef": "fixture-plan-read", "rosterReaderApprovalRef": bs.ReaderApprovalRef, "rosterSha256": bs.RosterSHA256, "rosterReaderSha256": shaBytes(roster), "planReadExpiresUnix": expiry, "plans": []any{map[string]any{"kind": "OPEN", "planSha256": ph, "planBytes": base64.StdEncoding.EncodeToString(pr)}}})
	original := raw(map[string]any{"version": 3, "releaseRef": j.ReleaseRef, "releaseEpoch": j.ReleaseEpoch, "symbol": j.Symbol, "writerId": r.WriterID, "writerGeneration": r.WriterGeneration, "planSha256": ph, "outcomeSha256": oh, "outcomeBytes": base64.StdEncoding.EncodeToString(outRaw), "preSourceSequence": plan.CheckpointSequence, "preBookSequence": bseq, "preSourceSha256": plan.SourceHeadSHA256, "preBookSha256": bh, "postSourceSequence": sseq, "postBookSequence": bseq, "postSourceSha256": sh, "postBookSha256": bh, "postSourceBytes": base64.StdEncoding.EncodeToString(source), "postBookBytes": base64.StdEncoding.EncodeToString(book), "currentSourceSequence": sseq, "currentBookSequence": bseq, "currentSourceSha256": sh, "currentBookSha256": bh})
	worker, e := NewWorkerPermitVerifierV1("fixture-worker-role", WorkerPermitRoleV1, pub(workerKey))
	if e != nil {
		t.Fatal(e)
	}
	mv := StrategyMarketVerifierV1{ref: "fixture-market-role", key: pub(marketKey)}
	pins := DynamicStockPreparationPinsV1{Preparation: DynamicStockSignerPinV1{"fixture-prep-role", pub(prepKey)}, Policy: DynamicStockSignerPinV1{"fixture-policy-role", pub(policyKey)}, Owners: map[string]DynamicStockSignerPinV1{j.Owner: {"fixture-owner-role", pub(ownerKey)}}}
	ov, e := NewOpeningGrantVerifierV1("fixture-open-role", "fixture-open-key", OpeningGrantIssuerRoleV1, pub(openKey))
	if e != nil {
		t.Fatal(e)
	}
	cv, e := NewCancelGrantVerifierV1("fixture-cancel-role", "fixture-cancel-key", CancelGrantIssuerRoleV1, pub(cancelKey))
	if e != nil {
		t.Fatal(e)
	}
	rp := w.BotMakerRosterPinV1{Scope: bs, Current: head, CheckpointKey: pub(cpKey), RosterKey: pub(rosterKey), RosterSignerRef: "fixture-roster-role", Orders: q.Batches[0].Entries}
	for _, x := range []DynamicStockSignerPinV1{pins.Preparation, pins.Policy, {worker.signerRef, worker.key}, {mv.ref, mv.key}, {ov.issuerRef, ov.publicKey}, {cv.issuerRef, cv.publicKey}, pins.Owners[j.Owner]} {
		rp.OtherAuthorityRefs = append(rp.OtherAuthorityRefs, x.Ref)
		rp.OtherAuthorityKeys = append(rp.OtherAuthorityKeys, x.Key)
	}
	op := w.BotMakerRosterOriginalProofPinV1{Roster: rp, PlanReaderApprovalRef: "fixture-plan-read", RecoveryReaderApprovalRef: "fixture-original-read"}
	mf, domain, e := w.PrepareBotMakerRosterOriginalManifestV1(op, w.BotMakerRosterOriginalReadItemV1{Kind: "OPEN", PlanSHA256: ph, Plan: pr, Reader: original}, now, expiry)
	if e != nil {
		t.Fatal("fixture original manifest", e)
	}
	sig := sign(recKey, domain, mf)
	if _, e = w.VerifyOwnerModeRecoveryV3(head, pr, original, mf, sig, now); e != nil {
		t.Fatal("fixture original recovery", e)
	}
	j.Cycles[0].Child.Entries[0].OpeningRecoverySHA = digest([]any{shaBytes(original), shaBytes(mf), shaBytes(sig)})
	if j.Validate(b) != nil || j.Cycles[0].FinalSHA != "" || j.Cycles[0].ActualFilledRaw != 0 {
		t.Fatal("fixture durable unfinished zero-fill journal")
	}
	proof := w.AtomicV3SignedObservationReply{Reader: original, Manifest: mf, Signature: sig}
	// Synthetic private TLS configs; no dial occurs in any fixture.
	cert := func(seed byte, uri string, ca bool) ([]byte, []byte, []byte, string) {
		k := key(seed)
		u, _ := url.Parse(uri)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(int64(seed)), NotBefore: time.Unix(1, 0), NotAfter: time.Unix(4102444800, 0), IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{u}}
		der, e := x509.CreateCertificate(bytes.NewReader(bytes.Repeat([]byte{1}, 128)), tpl, tpl, k.Public(), k)
		if e != nil {
			t.Fatal(e)
		}
		kr, e := x509.MarshalPKCS8PrivateKey(k)
		if e != nil {
			t.Fatal(e)
		}
		leaf, e := x509.ParseCertificate(der)
		if e != nil {
			t.Fatal(e)
		}
		return der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kr}), shaBytes(leaf.RawSubjectPublicKeyInfo)
	}
	role := func(seed byte, name, port, approval string) NativeStockMakerRosterRoleConfigV1 {
		uri, srv := "spiffe://fixture/"+name, "spiffe://fixture/"+name+"-server"
		der, crt, k, spki := cert(seed, uri, false)
		_, ca, _, _ := cert(seed+1, srv, true)
		return NativeStockMakerRosterRoleConfigV1{Enabled: true, Scope: bs, PlanReaderApprovalRef: approval, Origin: "https://127.0.0.1:" + port, ServerName: "127.0.0.1", ServerURI: srv, ClientURI: uri, ServerCertSHA256: shaBytes([]byte(srv)), ServerSPKISHA256: shaBytes([]byte(srv + "spki")), ClientCertSHA256: shaBytes(der), ClientSPKISHA256: spki, ServerCAPEM: ca, ClientCertificatePEM: crt, ClientKeyPEM: k}
	}
	dc, oc, sc, rc, pc, wc := role(10, "discovery", "8441", op.PlanReaderApprovalRef), role(12, "original", "8442", op.PlanReaderApprovalRef), role(14, "roster", "8443", ""), role(16, "root", "8444", ""), role(18, "prestate", "8445", ""), role(20, "writer", "8446", "")
	disc, e := NewNativeStockMakerRosterDiscoveryClientV1(dc)
	if e != nil {
		t.Fatal(e)
	}
	defer disc.Close()
	orig, e := NewNativeStockMakerRosterOriginalClientV1(NativeStockMakerRosterOriginalClientConfigV1{oc, op})
	if e != nil {
		t.Fatal(e)
	}
	defer orig.Close()
	signer, e := NewNativeStockMakerRosterSignerClientV1(sc)
	if e != nil {
		t.Fatal(e)
	}
	defer signer.Close()
	rootClient, e := NewNativeStockRootCoverageClientV1(DynamicStockRootCoverageClientConfigV1{Enabled: true, Scope: rs, Origin: rc.Origin, ServerName: rc.ServerName, ServerURI: rc.ServerURI, ReaderURI: rc.ClientURI, ServerCertSHA256: rc.ServerCertSHA256, ServerSPKISHA256: rc.ServerSPKISHA256, ReaderCertSHA256: rc.ClientCertSHA256, ReaderSPKISHA256: rc.ClientSPKISHA256, ServerCAPEM: rc.ServerCAPEM, ReaderCertificatePEM: rc.ClientCertificatePEM, ReaderKeyPEM: rc.ClientKeyPEM})
	if e != nil {
		t.Fatal(e)
	}
	defer rootClient.Close()
	pre, e := NewNativeStockDynamicPrestateClientV1(DynamicStockNativePrestateConfigV1{Enabled: true, Origin: pc.Origin, ServerName: pc.ServerName, ServerURI: pc.ServerURI, ReaderURI: pc.ClientURI, ServerSPKISHA256: pc.ServerSPKISHA256, ReaderCertSHA256: pc.ClientCertSHA256, Symbol: j.Symbol, WriterID: r.WriterID, ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, ServerCAPEM: pc.ServerCAPEM, ReaderCertificatePEM: pc.ClientCertificatePEM, ReaderKeyPEM: pc.ClientKeyPEM})
	if e != nil {
		t.Fatal(e)
	}
	defer pre.Close()
	writerCert, e := tls.X509KeyPair(wc.ClientCertificatePEM, wc.ClientKeyPEM)
	if e != nil {
		t.Fatal(e)
	}
	st := makerRosterTestStoreV1{j: j, scope: scope}
	native := &NativeBotCoordinatorV3{cfg: NativeBotV3Config{Enabled: true, BaseURL: wc.Origin, ServerName: wc.ServerName, ServerCertSHA256: wc.ServerCertSHA256, BotClientURI: wc.ClientURI, ClientCertSHA256: wc.ClientCertSHA256, ClientCertificate: writerCert, BotID: j.BotID, OwnerID: j.Owner, SpecSHA256: j.SpecSHA, Symbol: j.Symbol, ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, CheckpointSignerRef: head.CheckpointSignerRef, CheckpointSigner: pub(cpKey), RecoverySignerRef: head.RecoverySignerRef, RecoverySignerSHA256: shaBytes(pub(recKey)), OpeningVerifier: ov, CancelVerifier: cv}, store: st}
	phases := []string{}
	f := pipelineFixtureAuthorityV1{permit: func(phase, evidence string) WorkerPermitInputV1 {
		phases = append(phases, phase)
		p := WorkerPermitV1{Version: 1, Phase: phase, IssuerRole: WorkerPermitRoleV1, SignerRef: worker.signerRef, PermitRef: "fixture-" + phase, BotID: j.BotID, OwnerID: j.Owner, SpecSHA256: j.SpecSHA, BotPlanID: j.ID, Symbol: j.Symbol, ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, WorkerID: r.WorkerID, WorkerGeneration: r.Generation, FencedThrough: r.Generation - 1, WorkerLeaseSHA256: r.WorkerLeaseSHA256, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, WriterLeaseSHA256: r.WriterLeaseSHA256, CurrentCheckpointRef: cp.CheckpointRef, CurrentSourceSequence: sseq, CurrentBookSequence: bseq, CurrentSourceSHA256: sh, CurrentBookSHA256: bh, EvidenceSHA256: evidence, IssuedUnix: now, ExpiresUnix: expiry}
		b := raw(p)
		return WorkerPermitInputV1{b, sign(workerKey, WorkerPermitDomainV1, b), cpr, cps}
	}}
	stock, e := NewProtectedDynamicStockProviderWithNativeRosterProofsV1(native, f, f, f, pre, []DynamicMakerRosterTransportBindingV1{{Scope: bs, Current: head, Expected: q.Batches[0].Entries, Discovery: disc, Signer: signer, Original: orig}}, DynamicStockSignerPinV1{rp.RosterSignerRef, pub(rosterKey)}, pins, worker, mv)
	if e != nil {
		t.Fatal("actual typed all-native composition constructor", e)
	}
	root, e := NewProtectedDynamicRootTerminalTransportV1(stock, rootClient, DynamicStockSignerPinV1{"fixture-root-role", pub(rootKey)})
	if e != nil {
		t.Fatal("actual root composition constructor", e)
	}
	rootRow := w.BotRootTerminalOrderReadV1{Scope: raw(q.Expected[0]), State: row.State, OrderType: row.OrderType, Side: row.Side, PriceRaw: row.PriceRaw, MaxPriceRaw: row.MaxPriceRaw, Leverage: row.Leverage, QtyRaw: row.QtyRaw, CanceledRaw: row.CanceledRaw, OrderVersion: row.OrderVersion, OriginalTxSHA256: row.OriginalTxSHA256}
	rootReader := raw(w.BotRootTerminalReadV1{Version: 1, BotRootTerminalScopeV1: rs, CurrentSourceSequence: sseq, CurrentBookSequence: bseq, CurrentSourceSHA256: sh, CurrentBookSHA256: bh, ReadExpiresUnix: expiry, OpeningCount: 1, Orders: []json.RawMessage{raw(rootRow)}})
	rootPin := w.BotRootTerminalCoveragePinV1{Scope: rs, Current: head, CoverageSignerRef: "fixture-root-role", CoverageKey: pub(rootKey), Expected: q.Expected, BatchPins: []w.BotMakerRosterPinV1{rp}, OtherAuthorityRefs: []string{rp.RosterSignerRef}, OtherAuthorityKeys: []ed25519.PublicKey{pub(rosterKey)}}
	calls := []string{}
	transport := func(name, target string, fn func([]byte) []byte) *http.Client {
		return &http.Client{Transport: stockPrestateRoundTripV1(func(req *http.Request) (*http.Response, error) {
			calls = append(calls, name)
			body, e := io.ReadAll(req.Body)
			if e != nil || req.URL.String() != target || req.Method != "POST" || req.GetBody != nil || len(req.Header) != 1 || req.Header.Get("Content-Type") != "application/json" {
				t.Fatal("unscoped request", name, e)
			}
			reply := fn(body)
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(reply)), ContentLength: int64(len(reply)), Request: req}, nil
		})}
	}
	disc.role.http = transport("discovery", dc.Origin+w.BotMakerRosterDiscoveryPathV1, func(x []byte) []byte {
		if !bytes.Equal(x, raw(w.BotMakerRosterDiscoveryRequestV1{Scope: bs, PlanReaderApprovalRef: op.PlanReaderApprovalRef})) {
			t.Fatal("wrong discovery request")
		}
		return raw(w.BotMakerRosterDiscoveryReplyV1{Roster: roster, PlanBytes: plans})
	})
	badProof := false
	orig.role.http = transport("original", oc.Origin+w.BotMakerRosterOriginalProofPathV1, func(x []byte) []byte {
		if !bytes.Equal(x, raw(w.BotMakerRosterOriginalProofRequestV1{Scope: bs, PlanReaderApprovalRef: op.PlanReaderApprovalRef, RecoveryReaderApprovalRef: op.RecoveryReaderApprovalRef, RosterReaderSHA256: shaBytes(roster), PlanReaderSHA256: shaBytes(plans), Checkpoint: cpr, CheckpointSignature: cps})) {
			t.Fatal("arbitrary original request")
		}
		v := proof
		if badProof {
			v.Signature = bytes.Clone(v.Signature)
			v.Signature[0] ^= 1
		}
		return raw(w.BotMakerRosterOriginalProofReplyV1{RosterReaderSHA256: shaBytes(roster), PlanReaderSHA256: shaBytes(plans), ReadExpiresUnix: expiry, Checkpoint: cpr, CheckpointSignature: cps, CurrentBook: book, CurrentSource: source, Originals: []w.AtomicV3SignedObservationReply{v}})
	})
	signer.role.http = transport("roster", sc.Origin+w.BotMakerRosterSignerPathV1, func(x []byte) []byte {
		var req w.BotMakerRosterSigningRequestV1
		if !canonicalNativeRequest(x, w.BotMakerRosterSignerRequestLimitV1, &req) || req.Scope != bs {
			t.Fatal("wrong signer request")
		}
		in := w.BotMakerRosterInputsV1{Reader: roster, Checkpoint: req.Inputs.Checkpoint, CheckpointSignature: req.Inputs.CheckpointSignature, CurrentBook: req.Inputs.CurrentBook, CurrentSource: req.Inputs.CurrentSource, Originals: req.Inputs.Originals}
		manifest, e := w.PrepareBotMakerRosterManifestV1(rp, in, time.Now().Unix())
		if e != nil {
			t.Fatal("fixture independent roster verification", e)
		}
		return raw(w.BotMakerRosterSigningReplyV1{Reader: roster, Manifest: manifest, Signature: sign(rosterKey, w.BotMakerRosterDomainV1, manifest)})
	})
	rootClient.http = transport("root", rc.Origin+w.BotRootTerminalCoveragePathV1, func(x []byte) []byte {
		var req w.BotRootTerminalCoverageRequestV1
		if !canonicalNativeRequest(x, w.BotRootTerminalCoverageRequestLimitV1, &req) || req.Scope != rs {
			t.Fatal("wrong root request")
		}
		manifest, e := w.PrepareBotRootTerminalManifestV1(rootPin, w.BotRootTerminalCoverageInputsV1{Reader: rootReader, Batches: req.Batches}, time.Now().Unix())
		if e != nil {
			t.Fatal("fixture independently verified root", e)
		}
		return raw(w.BotRootTerminalCoverageReplyV1{Reader: rootReader, Manifest: manifest, Signature: sign(rootKey, w.BotRootTerminalCoverageDomainV1, manifest)})
	})
	observed, e := root.observe(context.Background(), j, r, m)
	if e != nil || observed.root != j.ID || observed.revision != j.Revision || !validDigest(observed.proofSHA) {
		t.Fatal("positive signed current root through exact four typed clients", e, calls, phases)
	}
	terminal, e := root.observeWorkerTerminal(context.Background(), j, observed)
	if e != nil || terminal.rootProofSHA != observed.proofSHA || terminal.revision != j.Revision {
		t.Fatal("separate worker terminal fixture", e)
	}
	if string(raw(calls)) != string(raw([]string{"discovery", "original", "roster", "root"})) || string(raw(phases)) != string(raw([]string{"READBACK", "READBACK", "TERMINAL"})) {
		t.Fatal("incorrect transport or worker sequence", calls, phases)
	}
	if _, e := NewProtectedDynamicTerminalClosureV1(root, nil, DynamicPriorClosurePinsV1{}); e == nil || j.TerminalClosure != nil {
		t.Fatal("current root or worker permit substituted for prior inventory/physical fence")
	}
	badProof = true
	calls = nil
	phases = nil
	if _, e = root.observe(context.Background(), j, r, m); e == nil || string(raw(calls)) != string(raw([]string{"discovery", "original"})) {
		t.Fatal("tampered original reached roster/root or promoted", e, calls)
	}
}

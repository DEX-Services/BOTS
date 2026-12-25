package futureslifecycle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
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
)

// Only synthetic TLS material and fake RoundTripper. The response is a
// closed transport fixture, not an independently verified root proof.
func TestNativeStockRootCoverageTransportV1(t *testing.T) {
	fixture := func(seed byte, uri string, ca bool) ([]byte, []byte, []byte, string) {
		t.Helper()
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
		u, _ := url.Parse(uri)
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(seed)), NotBefore: time.Unix(1, 0), NotAfter: time.Unix(4102444800, 0), IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{u}}
		der, e := x509.CreateCertificate(bytes.NewReader(bytes.Repeat([]byte{1}, 128)), template, template, key.Public(), key)
		if e != nil {
			t.Fatal(e)
		}
		k, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		leaf, e := x509.ParseCertificate(der)
		if e != nil {
			t.Fatal(e)
		}
		return der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}), shaBytes(leaf.RawSubjectPublicKeyInfo)
	}
	rd, cert, key, spki := fixture(51, "spiffe://fixture/root-read", false)
	_, ca, _, _ := fixture(52, "spiffe://fixture/root-server", true)
	h := modeHash("a")
	scope := w.BotRootTerminalScopeV1{ReaderApprovalRef: "fixture-approval", BotID: "bot", OwnerID: "owner", BotSpecSHA256: h, RootSHA256: h, RootRosterSHA256: h, ReleaseRef: "release", ReleaseEpoch: 1, Symbol: "BTC-BI2XUSD", WriterID: "writer", WriterGeneration: 1, LeaseSHA256: h}
	cfg := DynamicStockRootCoverageClientConfigV1{Enabled: true, Scope: scope, Origin: "https://127.0.0.1:8443", ServerName: "127.0.0.1", ServerURI: "spiffe://fixture/root-server", ReaderURI: "spiffe://fixture/root-read", ServerCertSHA256: modeHash("b"), ServerSPKISHA256: modeHash("c"), ReaderCertSHA256: shaBytes(rd), ReaderSPKISHA256: spki, ServerCAPEM: ca, ReaderCertificatePEM: cert, ReaderKeyPEM: key}
	c, e := NewNativeStockRootCoverageClientV1(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	for name, mut := range map[string]func(*DynamicStockRootCoverageClientConfigV1){"disabled": func(x *DynamicStockRootCoverageClientConfigV1) { x.Enabled = false }, "public": func(x *DynamicStockRootCoverageClientConfigV1) {
		x.Origin = "https://8.8.8.8:8433"
		x.ServerName = "8.8.8.8"
	}, "dns": func(x *DynamicStockRootCoverageClientConfigV1) {
		x.Origin = "https://fixture.test:8443"
		x.ServerName = "fixture.test"
	}, "same-reader-server": func(x *DynamicStockRootCoverageClientConfigV1) { x.ServerURI = x.ReaderURI }, "wrong-spki": func(x *DynamicStockRootCoverageClientConfigV1) { x.ReaderSPKISHA256 = modeHash("d") }, "wrong-scope": func(x *DynamicStockRootCoverageClientConfigV1) { x.Scope.ReaderApprovalRef = "" }} {
		t.Run(name, func(t *testing.T) {
			q := cfg
			mut(&q)
			if x, e := NewNativeStockRootCoverageClientV1(q); e == nil {
				x.Close()
				t.Fatal("unsafe root transport config")
			}
		})
	}
	expiry := time.Now().Unix() + 30
	b := w.BotRootTerminalBatchInputV1{Manifest: []byte("{}"), Signature: make([]byte, 64), Inputs: w.BotMakerRosterInputsV1{Originals: []w.BotMakerRosterOriginalV1{{Kind: "OPEN"}}}}
	rowScope := w.BotRootTerminalEntryV1{BotMakerRosterEntryV1: w.BotMakerRosterEntryV1{OrderID: w.OwnerModeOrderIDV3(scope.Symbol, scope.ReleaseRef, scope.OwnerID, "client"), ClientID: "client", ChildPlanID: h, CycleBindingSHA256: h, PlanSHA256: h, GrantEvidenceSHA256: h}, OriginalOutcomeSHA256: h}
	raw := func(x any) json.RawMessage {
		r, e := json.Marshal(x)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	row := w.BotRootTerminalOrderReadV1{Scope: raw(rowScope), State: "FILLED", OrderType: "LIMIT", Side: "LONG", PriceRaw: 100, MaxPriceRaw: 100, Leverage: 5, QtyRaw: 10, FilledRaw: 10, OrderVersion: 2, OriginalTxSHA256: h}
	reader := raw(w.BotRootTerminalReadV1{Version: 1, BotRootTerminalScopeV1: scope, CurrentSourceSequence: 3, CurrentBookSequence: 3, CurrentSourceSHA256: h, CurrentBookSHA256: h, ReadExpiresUnix: expiry, OpeningCount: 1, Orders: []json.RawMessage{raw(row)}})
	mf := raw(w.BotRootTerminalManifestV1{Version: 1, SignerRef: "root-signer", ReaderSHA256: shaBytes(reader), BatchProofsSHA256: h, ObservedUnix: expiry - 30, ExpiresUnix: expiry})
	response := string(raw(w.BotRootTerminalCoverageReplyV1{Reader: reader, Manifest: mf, Signature: make([]byte, 64)}))
	calls := 0
	status := 200
	contentType := "application/json"
	encoding := ""
	c.http = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: stockPrestateRoundTripV1(func(q *http.Request) (*http.Response, error) {
		calls++
		body, e := io.ReadAll(q.Body)
		if e != nil || q.URL.String() != cfg.Origin+w.BotRootTerminalCoveragePathV1 || q.Method != "POST" || q.GetBody != nil || q.Header.Get("Content-Type") != "application/json" || len(q.Header) != 1 || string(body) != string(raw(w.BotRootTerminalCoverageRequestV1{Scope: scope, Batches: []w.BotRootTerminalBatchInputV1{b}})) {
			t.Fatal("wrong fixed root signer request or raw writer header")
		}
		header := http.Header{"Content-Type": []string{contentType}}
		if encoding != "" {
			header.Set("Content-Encoding", encoding)
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(response)), ContentLength: int64(len(response)), Request: q}, nil
	})}
	if got, e := c.signCoverage(context.Background(), scope, []w.BotRootTerminalBatchInputV1{b}, expiry); e != nil || !bytes.Equal(got.Reader, reader) || calls != 1 {
		t.Fatal("closed transport fixture", e)
	}
	wrong := scope
	wrong.LeaseSHA256 = modeHash("f")
	if _, e := c.signCoverage(context.Background(), wrong, []w.BotRootTerminalBatchInputV1{b}, expiry); e == nil || calls != 1 {
		t.Fatal("wrong lease scope reached root signer")
	}
	if _, e := c.signCoverage(context.Background(), scope, nil, expiry); e == nil || calls != 1 {
		t.Fatal("empty batch request")
	}
	if _, e := c.signCoverage(context.Background(), scope, []w.BotRootTerminalBatchInputV1{b}, time.Now().Unix()); e == nil || calls != 1 {
		t.Fatal("expired request")
	}
	status = 302
	if _, e := c.signCoverage(context.Background(), scope, []w.BotRootTerminalBatchInputV1{b}, expiry); e == nil {
		t.Fatal("redirect")
	}
	status = 200
	encoding = "gzip"
	if _, e := c.signCoverage(context.Background(), scope, []w.BotRootTerminalBatchInputV1{b}, expiry); e == nil {
		t.Fatal("encoded response")
	}
	encoding = ""
	response = "{}"
	if _, e := c.signCoverage(context.Background(), scope, []w.BotRootTerminalBatchInputV1{b}, expiry); e == nil {
		t.Fatal("missing proof response")
	}
}

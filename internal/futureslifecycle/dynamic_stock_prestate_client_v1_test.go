package futureslifecycle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

type stockPrestateRoundTripV1 func(*http.Request) (*http.Response, error)

func (f stockPrestateRoundTripV1) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDynamicStockNativePrestateTransportV1(t *testing.T) {
	// Synthetic certificates only. No sockets, servers, or actual roles.
	fixture := func(seed byte, uri string) ([]byte, []byte, []byte) {
		t.Helper()
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
		u, e := url.Parse(uri)
		if e != nil {
			t.Fatal(e)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(seed)), Subject: pkix.Name{CommonName: "synthetic"}, NotBefore: time.Unix(1, 0), NotAfter: time.Unix(4102444800, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, URIs: []*url.URL{u}}
		der, e := x509.CreateCertificate(bytes.NewReader(bytes.Repeat([]byte{1}, 128)), template, template, key.Public(), key)
		if e != nil {
			t.Fatal(e)
		}
		k, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		return der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})
	}
	der, cert, key := fixture(41, "spiffe://fixture/read")
	_, ca, _ := fixture(42, "spiffe://fixture/server")
	cfg := DynamicStockNativePrestateConfigV1{Enabled: true, Origin: "https://127.0.0.1:8443", ServerName: "127.0.0.1", ServerURI: "spiffe://fixture/server", ReaderURI: "spiffe://fixture/read", ServerSPKISHA256: modeHash("a"), ReaderCertSHA256: shaBytes(der),
		Symbol: "BTC-BI2XUSD", WriterID: "writer", ReleaseRef: "release", ReleaseEpoch: 1, ServerCAPEM: ca, ReaderCertificatePEM: cert, ReaderKeyPEM: key}
	c, e := NewNativeStockDynamicPrestateClientV1(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	for name, mut := range map[string]func(*DynamicStockNativePrestateConfigV1){
		"disabled": func(q *DynamicStockNativePrestateConfigV1) { q.Enabled = false },
		"dns": func(q *DynamicStockNativePrestateConfigV1) {
			q.Origin = "https://example.test:8443"
			q.ServerName = "example.test"
		},
		"public": func(q *DynamicStockNativePrestateConfigV1) {
			q.Origin = "https://8.8.8.8:8443"
			q.ServerName = "8.8.8.8"
		},
		"wrong-reader": func(q *DynamicStockNativePrestateConfigV1) { q.ReaderURI = "spiffe://fixture/other" },
		"wrong-pin":    func(q *DynamicStockNativePrestateConfigV1) { q.ReaderCertSHA256 = modeHash("f") },
	} {
		t.Run(name, func(t *testing.T) {
			q := cfg
			mut(&q)
			if x, e := NewNativeStockDynamicPrestateClientV1(q); e == nil {
				x.Close()
				t.Fatal("unsafe configuration")
			}
		})
	}
	lease := strings.Repeat("x", 32)
	req := DynamicStockPreparationRequestV1{Slot: DynamicProtectedSlotV1{Symbol: cfg.Symbol, ReleaseRef: cfg.ReleaseRef, ReleaseEpoch: cfg.ReleaseEpoch}, WriterID: cfg.WriterID, WriterGeneration: 7, WriterLeaseSHA256: shaBytes([]byte(lease)), NotAfterUnix: time.Now().Unix() + 30}
	calls := 0
	status := 200
	contentType := "application/json"
	encoding := ""
	response := `{"version":3}`
	c.http = &http.Client{Transport: stockPrestateRoundTripV1(func(q *http.Request) (*http.Response, error) {
		calls++
		b, e := io.ReadAll(q.Body)
		if e != nil || q.URL.String() != cfg.Origin+DynamicStockNativePrestatePathV1 || q.Method != http.MethodPost || q.GetBody != nil ||
			string(b) != "{\"symbol\":\"BTC-BI2XUSD\"}" || q.Header.Get("Content-Type") != "application/json" || q.Header.Get("X-BitDx-Writer") != "writer" ||
			q.Header.Get("X-BitDx-Writer-Epoch") != "7" || q.Header.Get("X-BitDx-Lease-Token") != lease {
			t.Fatal("wrong fixed private reader request")
		}
		h := http.Header{"Content-Type": []string{contentType}}
		if encoding != "" {
			h.Set("Content-Encoding", encoding)
		}
		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(response)), ContentLength: int64(len(response)), Request: q}, nil
	})}
	if raw, e := c.ReadStockNativePrestate(context.Background(), req, lease); e != nil || string(raw) != response || calls != 1 {
		t.Fatal("closed reader bytes", e)
	}
	bad := req
	bad.WriterLeaseSHA256 = modeHash("e")
	if _, e = c.ReadStockNativePrestate(context.Background(), bad, lease); e == nil || calls != 1 {
		t.Fatal("wrong lease reached read")
	}
	bad = req
	bad.WriterID = "other"
	if _, e = c.ReadStockNativePrestate(context.Background(), bad, lease); e == nil || calls != 1 {
		t.Fatal("wrong writer reached read")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = c.ReadStockNativePrestate(ctx, req, lease); e == nil || calls != 1 {
		t.Fatal("canceled read")
	}
	status = 302
	if _, e = c.ReadStockNativePrestate(context.Background(), req, lease); e == nil {
		t.Fatal("redirect")
	}
	status = 200
	contentType = "application/json; charset=utf-8"
	if _, e = c.ReadStockNativePrestate(context.Background(), req, lease); e == nil {
		t.Fatal("changed media type")
	}
	contentType = "application/json"
	encoding = "gzip"
	if _, e = c.ReadStockNativePrestate(context.Background(), req, lease); e == nil {
		t.Fatal("changed encoding")
	}
	encoding = ""
	response = "not-json"
	if _, e = c.ReadStockNativePrestate(context.Background(), req, lease); e == nil {
		t.Fatal("unparseable reader")
	}
	response = strings.Repeat(" ", (4<<20)+1)
	if _, e = c.ReadStockNativePrestate(context.Background(), req, lease); e == nil {
		t.Fatal("oversized reader")
	}
}

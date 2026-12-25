package futureslifecycle

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
)

// Exact fixed private root signer transport; no generic URL, writer
// credential, arbitrary signing request, or inferred authority.
type DynamicStockRootCoverageClientConfigV1 struct {
	Enabled                                                                bool
	Scope                                                                  w.BotRootTerminalScopeV1
	Origin, ServerName, ServerURI, ReaderURI                               string
	ServerCertSHA256, ServerSPKISHA256, ReaderCertSHA256, ReaderSPKISHA256 string
	ServerCAPEM, ReaderCertificatePEM, ReaderKeyPEM                        []byte
}

func (DynamicStockRootCoverageClientConfigV1) String() string {
	return "private native bot root coverage client"
}
func (c DynamicStockRootCoverageClientConfigV1) GoString() string           { return c.String() }
func (DynamicStockRootCoverageClientConfigV1) MarshalJSON() ([]byte, error) { return nil, ErrConflict }

type NativeStockRootCoverageClientV1 struct {
	http                                                                               *http.Client
	target, serverURI, serverCertSHA, serverSPKI, readerURI, readerCertSHA, readerSPKI string
	scope                                                                              w.BotRootTerminalScopeV1
}

func NewNativeStockRootCoverageClientV1(c DynamicStockRootCoverageClientConfigV1) (*NativeStockRootCoverageClientV1, error) {
	raw, ok := strings.CutPrefix(c.Origin, "https://")
	addr, e := netip.ParseAddrPort(raw)
	if !c.Enabled || !c.Scope.Valid() || !ok || e != nil || addr.String() != raw || !addr.Addr().Is4() || addr.Port() == 0 || (!addr.Addr().IsPrivate() && !addr.Addr().IsLoopback()) || c.ServerName != addr.Addr().String() ||
		!dynamicStockIdentityURIV1(c.ServerURI) || !dynamicStockIdentityURIV1(c.ReaderURI) || c.ServerURI == c.ReaderURI || !validDigest(c.ServerCertSHA256) || !validDigest(c.ServerSPKISHA256) || !validDigest(c.ReaderCertSHA256) || !validDigest(c.ReaderSPKISHA256) || c.ServerCertSHA256 == c.ReaderCertSHA256 || c.ServerSPKISHA256 == c.ReaderSPKISHA256 ||
		len(c.ServerCAPEM) == 0 || len(c.ServerCAPEM) > 256<<10 || len(c.ReaderCertificatePEM) == 0 || len(c.ReaderCertificatePEM) > 256<<10 || len(c.ReaderKeyPEM) == 0 || len(c.ReaderKeyPEM) > 256<<10 {
		return nil, ErrConflict
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(bytes.Clone(c.ServerCAPEM)) {
		return nil, ErrConflict
	}
	cert, e := tls.X509KeyPair(bytes.Clone(c.ReaderCertificatePEM), bytes.Clone(c.ReaderKeyPEM))
	if e != nil || cert.Leaf == nil || len(cert.Certificate) == 0 || len(cert.Certificate) > 8 || cert.Leaf.IsCA || len(cert.Leaf.URIs) != 1 || cert.Leaf.URIs[0].String() != c.ReaderURI || shaBytes(cert.Certificate[0]) != c.ReaderCertSHA256 || shaBytes(cert.Leaf.RawSubjectPublicKeyInfo) != c.ReaderSPKISHA256 {
		return nil, ErrConflict
	}
	hasClient := false
	for _, x := range cert.Leaf.ExtKeyUsage {
		if x == x509.ExtKeyUsageClientAuth {
			hasClient = true
		}
	}
	if !hasClient {
		return nil, ErrConflict
	}
	srvURI, srvHash, srvSPKI := c.ServerURI, c.ServerCertSHA256, c.ServerSPKISHA256
	d := &net.Dialer{Timeout: 2 * time.Second}
	proto := new(http.Protocols)
	proto.SetHTTP1(true)
	tr := &http.Transport{Protocols: proto, DisableCompression: true, DisableKeepAlives: true, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 8 * time.Second, MaxResponseHeaderBytes: 4096,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ServerName: c.ServerName, RootCAs: roots, Certificates: []tls.Certificate{cert}, VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 || len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 || len(cs.PeerCertificates[0].URIs) != 1 || cs.PeerCertificates[0].URIs[0].String() != srvURI || shaBytes(cs.PeerCertificates[0].Raw) != srvHash || shaBytes(cs.PeerCertificates[0].RawSubjectPublicKeyInfo) != srvSPKI {
				return ErrConflict
			}
			return nil
		}},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != raw {
				return nil, ErrConflict
			}
			return d.DialContext(ctx, network, address)
		}}
	hc := &http.Client{Transport: tr, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &NativeStockRootCoverageClientV1{hc, c.Origin + w.BotRootTerminalCoveragePathV1, c.ServerURI, c.ServerCertSHA256, c.ServerSPKISHA256, c.ReaderURI, c.ReaderCertSHA256, c.ReaderSPKISHA256, c.Scope}, nil
}
func (c *NativeStockRootCoverageClientV1) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *NativeStockRootCoverageClientV1) matchesStock(stock *ProtectedDynamicStockProviderV1, p DynamicStockSignerPinV1) bool {
	if c == nil || c.http == nil || stock == nil || stock.native == nil || stock.prestate == nil || stock.store == nil || !c.scope.Valid() {
		return false
	}
	n := stock.native.cfg
	scope := stock.store.DynamicScopeV1()
	if c.scope.BotID != scope.BotID || c.scope.OwnerID != scope.Owner || c.scope.RootSHA256 != scope.RootID || c.scope.BotSpecSHA256 != n.SpecSHA256 || c.scope.ReleaseRef != n.ReleaseRef || c.scope.ReleaseEpoch != n.ReleaseEpoch || c.scope.Symbol != n.Symbol ||
		c.readerURI == n.BotClientURI || c.readerCertSHA == n.ClientCertSHA256 || c.serverCertSHA == n.ServerCertSHA256 || c.readerURI == stock.prestate.readerURI || c.readerCertSHA == stock.prestate.readerCertSHA || c.readerSPKI == stock.prestate.readerPublicKeySHA ||
		len(n.ClientCertificate.Certificate) == 0 || len(n.ClientCertificate.Certificate[0]) > 64<<10 {
		return false
	}
	leaf, e := x509.ParseCertificate(n.ClientCertificate.Certificate[0])
	if e != nil || c.readerSPKI == shaBytes(leaf.RawSubjectPublicKeyInfo) || c.serverSPKI == shaBytes(leaf.RawSubjectPublicKeyInfo) {
		return false
	}
	// When the concrete maker transport is configured, do not alias its
	// discovery or signer TLS identity to the root observation role.
	if source, ok := stock.makerRoster.(*protectedNativeMakerRosterSourceV1); ok {
		rootRole := &nativeMakerRosterRoleV1{clientURI: c.readerURI, clientCert: c.readerCertSHA, clientSPKI: c.readerSPKI, serverURI: c.serverURI, serverCert: c.serverCertSHA, serverSPKI: c.serverSPKI}
		for _, b := range source.bindings {
			if !uniqueMakerRoleV1(rootRole, b.Discovery.role) || !uniqueMakerRoleV1(rootRole, b.Signer.role) || (b.Original != nil && !uniqueMakerRoleV1(rootRole, b.Original.role)) {
				return false
			}
		}
	}
	spki, e := x509.MarshalPKIXPublicKey(p.Key)
	return e == nil && c.readerSPKI != shaBytes(spki) && c.serverSPKI != shaBytes(spki)
}

// The same aggregate bounds as the actual native signer, checked before
// copying each source reply and before encoding an HTTP request.
func addRootBatchProofBytesV1(total int, b w.BotRootTerminalBatchInputV1) (int, bool) {
	add := func(n int) bool {
		if n < 0 || n > (64<<20)-total {
			return false
		}
		total += n
		return true
	}
	x := b.Inputs
	if len(b.Manifest) == 0 || len(b.Manifest) > 8192 || len(b.Signature) != 64 || len(x.Originals) < 1 || len(x.Originals) > 1088 || !add(len(b.Manifest)) || !add(len(b.Signature)) || !add(len(x.Reader)) || !add(len(x.Checkpoint)) || !add(len(x.CheckpointSignature)) || !add(len(x.CurrentBook)) || !add(len(x.CurrentSource)) {
		return 0, false
	}
	for _, o := range x.Originals {
		if !add(len(o.Plan)) || !add(len(o.Reply.Reader)) || !add(len(o.Reply.Manifest)) || !add(len(o.Reply.Signature)) {
			return 0, false
		}
	}
	return total, true
}
func (c *NativeStockRootCoverageClientV1) signCoverage(ctx context.Context, scope w.BotRootTerminalScopeV1, batches []w.BotRootTerminalBatchInputV1, expiry int64) (w.BotRootTerminalCoverageReplyV1, error) {
	var z w.BotRootTerminalCoverageReplyV1
	if c == nil || c.http == nil || ctx == nil || ctx.Err() != nil || scope != c.scope || expiry <= time.Now().Unix() || len(batches) < 1 || len(batches) > 16 {
		return z, ErrConflict
	}
	total := 0
	for _, b := range batches {
		n, ok := addRootBatchProofBytesV1(total, b)
		if !ok {
			return z, ErrConflict
		}
		total = n
	}
	body, e := json.Marshal(w.BotRootTerminalCoverageRequestV1{Scope: scope, Batches: batches})
	if e != nil || len(body) == 0 || len(body) > w.BotRootTerminalCoverageRequestLimitV1 {
		return z, ErrConflict
	}
	bc, cancel := context.WithDeadline(ctx, time.Unix(expiry, 0))
	defer cancel()
	q, e := http.NewRequestWithContext(bc, http.MethodPost, c.target, bytes.NewReader(body))
	if e != nil {
		return z, ErrConflict
	}
	q.GetBody = nil
	q.Header.Set("Content-Type", "application/json")
	// Deliberately no writer/lease/token, cookies, authorization, proxy,
	// redirects or caller-supplied Reader. Native signer owns its DB reads.
	ans, e := c.http.Do(q)
	if e != nil {
		return z, ErrUnknown
	}
	defer ans.Body.Close()
	mt, params, me := mime.ParseMediaType(ans.Header.Get("Content-Type"))
	if ans.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(ans.Header.Values("Content-Type")) != 1 || len(ans.Header.Values("Content-Encoding")) != 0 || ans.ContentLength > w.BotRootTerminalCoverageReplyLimitV1 {
		return z, ErrUnknown
	}
	raw, e := io.ReadAll(io.LimitReader(ans.Body, w.BotRootTerminalCoverageReplyLimitV1+1))
	if e != nil || bc.Err() != nil || !canonicalNativeRequest(raw, w.BotRootTerminalCoverageReplyLimitV1, &z) || len(z.Reader) == 0 || len(z.Reader) > 2<<20 || len(z.Manifest) == 0 || len(z.Manifest) > 8192 || len(z.Signature) != 64 {
		return w.BotRootTerminalCoverageReplyV1{}, ErrUnknown
	}
	rd, e := w.DecodeBotRootTerminalReadV1(z.Reader)
	var mf w.BotRootTerminalManifestV1
	if e != nil || rd.Scope() != scope || !canonicalNativeRequest(z.Manifest, 8192, &mf) || mf.Version != 1 || mf.ReaderSHA256 != shaBytes(z.Reader) || min(rd.ReadExpiresUnix, mf.ExpiresUnix, expiry) <= time.Now().Unix() {
		return w.BotRootTerminalCoverageReplyV1{}, ErrUnknown
	}
	// This is only the exact private response. Full independent root
	// signature, current batches and local state verify in the caller.
	return z, nil
}

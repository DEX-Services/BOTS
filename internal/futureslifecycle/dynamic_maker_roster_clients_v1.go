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

type NativeStockMakerRosterRoleConfigV1 struct {
	Enabled                                                                bool
	Scope                                                                  w.BotMakerRosterScopeV1
	PlanReaderApprovalRef                                                  string // discovery only
	Origin, ServerName, ServerURI, ClientURI                               string
	ServerCertSHA256, ServerSPKISHA256, ClientCertSHA256, ClientSPKISHA256 string
	ServerCAPEM, ClientCertificatePEM, ClientKeyPEM                        []byte
}

func (NativeStockMakerRosterRoleConfigV1) String() string {
	return "private fixed maker roster role configuration"
}
func (c NativeStockMakerRosterRoleConfigV1) GoString() string           { return c.String() }
func (NativeStockMakerRosterRoleConfigV1) MarshalJSON() ([]byte, error) { return nil, ErrConflict }

type nativeMakerRosterRoleV1 struct {
	http                                                                         *http.Client
	target, serverURI, serverCert, serverSPKI, clientURI, clientCert, clientSPKI string
	scope                                                                        w.BotMakerRosterScopeV1
	approval                                                                     string
}
type NativeStockMakerRosterDiscoveryClientV1 struct{ role *nativeMakerRosterRoleV1 }
type NativeStockMakerRosterSignerClientV1 struct{ role *nativeMakerRosterRoleV1 }

func newNativeMakerRosterRoleV1(c NativeStockMakerRosterRoleConfigV1, signer bool) (*nativeMakerRosterRoleV1, error) {
	raw, ok := strings.CutPrefix(c.Origin, "https://")
	a, e := netip.ParseAddrPort(raw)
	if !c.Enabled || !c.Scope.Valid() || !ok || e != nil || a.String() != raw || !a.Addr().Is4() || a.Port() == 0 || (!a.Addr().IsPrivate() && !a.Addr().IsLoopback()) || c.ServerName != a.Addr().String() ||
		!dynamicStockIdentityURIV1(c.ServerURI) || !dynamicStockIdentityURIV1(c.ClientURI) || c.ServerURI == c.ClientURI || !validDigest(c.ServerCertSHA256) || !validDigest(c.ServerSPKISHA256) || !validDigest(c.ClientCertSHA256) || !validDigest(c.ClientSPKISHA256) || c.ServerCertSHA256 == c.ClientCertSHA256 || c.ServerSPKISHA256 == c.ClientSPKISHA256 ||
		len(c.ServerCAPEM) == 0 || len(c.ServerCAPEM) > 256<<10 || len(c.ClientCertificatePEM) == 0 || len(c.ClientCertificatePEM) > 256<<10 || len(c.ClientKeyPEM) == 0 || len(c.ClientKeyPEM) > 256<<10 {
		return nil, ErrConflict
	}
	if signer && c.PlanReaderApprovalRef != "" || !signer && (!identifier(c.PlanReaderApprovalRef) || c.PlanReaderApprovalRef == c.Scope.ReaderApprovalRef) {
		return nil, ErrConflict
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(bytes.Clone(c.ServerCAPEM)) {
		return nil, ErrConflict
	}
	key := bytes.Clone(c.ClientKeyPEM)
	defer clear(key)
	cert, e := tls.X509KeyPair(bytes.Clone(c.ClientCertificatePEM), key)
	if e != nil || cert.Leaf == nil || len(cert.Certificate) == 0 || len(cert.Certificate) > 8 || cert.Leaf.IsCA || len(cert.Leaf.URIs) != 1 || cert.Leaf.URIs[0].String() != c.ClientURI || shaBytes(cert.Leaf.Raw) != c.ClientCertSHA256 || shaBytes(cert.Leaf.RawSubjectPublicKeyInfo) != c.ClientSPKISHA256 {
		return nil, ErrConflict
	}
	clientAuth := false
	for _, x := range cert.Leaf.ExtKeyUsage {
		if x == x509.ExtKeyUsageClientAuth {
			clientAuth = true
		}
	}
	if !clientAuth {
		return nil, ErrConflict
	}
	serverURI, serverCert, serverSPKI := c.ServerURI, c.ServerCertSHA256, c.ServerSPKISHA256
	d := &net.Dialer{Timeout: 2 * time.Second}
	proto := new(http.Protocols)
	proto.SetHTTP1(true)
	tr := &http.Transport{Protocols: proto, DisableCompression: true, DisableKeepAlives: true, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 8 * time.Second, MaxResponseHeaderBytes: 4096,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: roots, ServerName: c.ServerName, Certificates: []tls.Certificate{cert}, VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 || len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 || len(cs.PeerCertificates[0].URIs) != 1 || cs.PeerCertificates[0].URIs[0].String() != serverURI || shaBytes(cs.PeerCertificates[0].Raw) != serverCert || shaBytes(cs.PeerCertificates[0].RawSubjectPublicKeyInfo) != serverSPKI {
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
	path := w.BotMakerRosterDiscoveryPathV1
	if signer {
		path = w.BotMakerRosterSignerPathV1
	}
	return &nativeMakerRosterRoleV1{hc, c.Origin + path, c.ServerURI, c.ServerCertSHA256, c.ServerSPKISHA256, c.ClientURI, c.ClientCertSHA256, c.ClientSPKISHA256, c.Scope, c.PlanReaderApprovalRef}, nil
}
func NewNativeStockMakerRosterDiscoveryClientV1(c NativeStockMakerRosterRoleConfigV1) (*NativeStockMakerRosterDiscoveryClientV1, error) {
	p, e := newNativeMakerRosterRoleV1(c, false)
	if e != nil {
		return nil, e
	}
	return &NativeStockMakerRosterDiscoveryClientV1{p}, nil
}
func NewNativeStockMakerRosterSignerClientV1(c NativeStockMakerRosterRoleConfigV1) (*NativeStockMakerRosterSignerClientV1, error) {
	p, e := newNativeMakerRosterRoleV1(c, true)
	if e != nil {
		return nil, e
	}
	return &NativeStockMakerRosterSignerClientV1{p}, nil
}
func (c *NativeStockMakerRosterDiscoveryClientV1) Close() {
	if c != nil && c.role != nil {
		c.role.http.CloseIdleConnections()
	}
}
func (c *NativeStockMakerRosterSignerClientV1) Close() {
	if c != nil && c.role != nil {
		c.role.http.CloseIdleConnections()
	}
}
func (c *nativeMakerRosterRoleV1) post(ctx context.Context, body []byte, maxRequest, maxReply int, expiry int64) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || c == nil || c.http == nil || len(body) == 0 || len(body) > maxRequest || expiry <= time.Now().Unix() {
		return nil, ErrConflict
	}
	bc, cancel := context.WithDeadline(ctx, time.Unix(expiry, 0))
	defer cancel()
	q, e := http.NewRequestWithContext(bc, http.MethodPost, c.target, bytes.NewReader(body))
	if e != nil {
		return nil, ErrConflict
	}
	q.GetBody = nil
	q.Header.Set("Content-Type", "application/json")
	ans, e := c.http.Do(q)
	if e != nil {
		return nil, ErrUnknown
	}
	defer ans.Body.Close()
	mt, params, me := mime.ParseMediaType(ans.Header.Get("Content-Type"))
	if ans.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(ans.Header.Values("Content-Type")) != 1 || len(ans.Header.Values("Content-Encoding")) != 0 || ans.ContentLength > int64(maxReply) {
		return nil, ErrUnknown
	}
	b, e := io.ReadAll(io.LimitReader(ans.Body, int64(maxReply)+1))
	if e != nil || bc.Err() != nil || len(b) == 0 || len(b) > maxReply {
		return nil, ErrUnknown
	}
	return b, nil
}
func (c *NativeStockMakerRosterDiscoveryClientV1) discover(ctx context.Context, scope w.BotMakerRosterScopeV1, expiry int64) (w.BotMakerRosterDiscoveryReplyV1, error) {
	var z w.BotMakerRosterDiscoveryReplyV1
	if c == nil || c.role == nil || scope != c.role.scope {
		return z, ErrConflict
	}
	body, e := json.Marshal(w.BotMakerRosterDiscoveryRequestV1{Scope: scope, PlanReaderApprovalRef: c.role.approval})
	if e != nil {
		return z, ErrConflict
	}
	raw, e := c.role.post(ctx, body, w.BotMakerRosterDiscoveryRequestLimitV1, w.BotMakerRosterDiscoveryReplyLimitV1, expiry)
	if e != nil || !canonicalNativeRequest(raw, w.BotMakerRosterDiscoveryReplyLimitV1, &z) {
		return w.BotMakerRosterDiscoveryReplyV1{}, ErrUnknown
	}
	if _, e = w.DecodeBotMakerRosterPlanBytesV1(z.PlanBytes, z.Roster, scope, c.role.approval, time.Now().Unix()); e != nil {
		return w.BotMakerRosterDiscoveryReplyV1{}, ErrUnknown
	}
	return z, nil
}
func (c *NativeStockMakerRosterSignerClientV1) sign(ctx context.Context, scope w.BotMakerRosterScopeV1, in w.BotMakerRosterInputsV1, expiry int64) (w.BotMakerRosterSigningReplyV1, error) {
	var z w.BotMakerRosterSigningReplyV1
	if c == nil || c.role == nil || scope != c.role.scope || len(in.Reader) != 0 {
		return z, ErrConflict
	}
	// Caller validates and owns all complete proof inputs first. No raw
	// roster, arbitrary original lookup or writer/lease token sent here.
	body, e := json.Marshal(w.BotMakerRosterSigningRequestV1{Scope: scope, Inputs: w.BotMakerRosterSignerInputsV1{Checkpoint: in.Checkpoint, CheckpointSignature: in.CheckpointSignature, CurrentBook: in.CurrentBook, CurrentSource: in.CurrentSource, Originals: in.Originals}})
	if e != nil {
		return z, ErrConflict
	}
	raw, e := c.role.post(ctx, body, w.BotMakerRosterSignerRequestLimitV1, w.BotMakerRosterSignerReplyLimitV1, expiry)
	if e != nil || !canonicalNativeRequest(raw, w.BotMakerRosterSignerReplyLimitV1, &z) || len(z.Reader) == 0 || len(z.Reader) > 1<<20 || len(z.Manifest) == 0 || len(z.Manifest) > 8192 || len(z.Signature) != 64 {
		return w.BotMakerRosterSigningReplyV1{}, ErrUnknown
	}
	rd, e := w.DecodeBotMakerRosterV1(z.Reader)
	var m w.BotMakerRosterManifestV1
	if e != nil || rd.Scope() != scope || !canonicalNativeRequest(z.Manifest, 8192, &m) || m.ReaderSHA256 != shaBytes(z.Reader) || min(rd.ReadExpiresUnix, m.ExpiresUnix, expiry) <= time.Now().Unix() {
		return w.BotMakerRosterSigningReplyV1{}, ErrUnknown
	}
	return z, nil
}

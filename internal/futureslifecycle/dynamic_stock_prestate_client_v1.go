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
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Exact agreed stock native prestate transport; matcher15ae3cec and
// backend fixed native prestate procedure c1d9dcd. No BI2X/fee/user
// gateway, old outcome endpoint, generic URL or actual mounted role.
const DynamicStockNativePrestatePathV1 = "/internal/v3/futures/atomic/prestate"

var dynamicStockPrestateWriterV1 = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_-]{0,95}$`)
var dynamicStockPrestateLeaseV1 = regexp.MustCompile(`^[A-Za-z0-9_-]{32,256}$`)

type DynamicStockNativePrestateConfigV1 struct {
	Enabled                                                                      bool
	Origin, ServerName, ServerURI, ReaderURI, ServerSPKISHA256, ReaderCertSHA256 string
	Symbol, WriterID, ReleaseRef                                                 string
	ReleaseEpoch                                                                 int64
	ServerCAPEM, ReaderCertificatePEM, ReaderKeyPEM                              []byte
}

func (DynamicStockNativePrestateConfigV1) String() string {
	return "private stock native prestate reader configuration"
}
func (c DynamicStockNativePrestateConfigV1) GoString() string           { return c.String() }
func (DynamicStockNativePrestateConfigV1) MarshalJSON() ([]byte, error) { return nil, ErrConflict }

type NativeStockDynamicPrestateClientV1 struct {
	http                                                                          *http.Client
	target, symbol, writer, release, readerURI, readerCertSHA, readerPublicKeySHA string
	epoch                                                                         int64
}

func dynamicStockIdentityURIV1(s string) bool {
	u, e := url.Parse(s)
	return e == nil && u != nil && u.Scheme == "spiffe" && u.Hostname() != "" && u.Port() == "" && u.User == nil &&
		u.Opaque == "" && u.Path != "" && u.Path != "/" && u.RawPath == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.RawFragment == "" && u.String() == s
}
func NewNativeStockDynamicPrestateClientV1(c DynamicStockNativePrestateConfigV1) (*NativeStockDynamicPrestateClientV1, error) {
	raw, ok := strings.CutPrefix(c.Origin, "https://")
	addr, e := netip.ParseAddrPort(raw)
	if !c.Enabled || !ok || e != nil || addr.String() != raw || !addr.Addr().Is4() || addr.Port() == 0 || (!addr.Addr().IsPrivate() && !addr.Addr().IsLoopback()) ||
		c.ServerName != addr.Addr().String() || !dynamicStockIdentityURIV1(c.ServerURI) || !dynamicStockIdentityURIV1(c.ReaderURI) || c.ServerURI == c.ReaderURI ||
		!validDigest(c.ServerSPKISHA256) || !validDigest(c.ReaderCertSHA256) || !ordinaryStockSymbol(c.Symbol) || !dynamicStockPrestateWriterV1.MatchString(c.WriterID) ||
		!identifier(c.ReleaseRef) || c.ReleaseEpoch < 1 || len(c.ServerCAPEM) == 0 || len(c.ServerCAPEM) > 256<<10 ||
		len(c.ReaderCertificatePEM) == 0 || len(c.ReaderCertificatePEM) > 256<<10 || len(c.ReaderKeyPEM) == 0 || len(c.ReaderKeyPEM) > 256<<10 {
		return nil, ErrConflict
	}
	ca := bytes.Clone(c.ServerCAPEM)
	certPEM := bytes.Clone(c.ReaderCertificatePEM)
	keyPEM := bytes.Clone(c.ReaderKeyPEM)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, ErrConflict
	}
	cert, e := tls.X509KeyPair(certPEM, keyPEM)
	if e != nil || cert.Leaf == nil || len(cert.Certificate) == 0 || len(cert.Certificate) > 8 || len(cert.Leaf.URIs) != 1 ||
		cert.Leaf.URIs[0].String() != c.ReaderURI || shaBytes(cert.Certificate[0]) != c.ReaderCertSHA256 {
		return nil, ErrConflict
	}
	// No ambient roots, proxy, DNS endpoint, arbitrary TLS callbacks, or
	// automatic redirect. Dial only the independently supplied private IP.
	serverURI, serverSPKI := c.ServerURI, c.ServerSPKISHA256
	d := &net.Dialer{Timeout: 2 * time.Second}
	proto := new(http.Protocols)
	proto.SetHTTP1(true)
	tr := &http.Transport{Protocols: proto, DisableCompression: true, DisableKeepAlives: true, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 2 * time.Second, MaxResponseHeaderBytes: 4096,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ServerName: c.ServerName, RootCAs: roots, Certificates: []tls.Certificate{cert}, VerifyConnection: func(s tls.ConnectionState) error {
			if s.Version != tls.VersionTLS13 || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 ||
				len(s.PeerCertificates[0].URIs) != 1 || s.PeerCertificates[0].URIs[0].String() != serverURI ||
				shaBytes(s.PeerCertificates[0].RawSubjectPublicKeyInfo) != serverSPKI {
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
	hc := &http.Client{Transport: tr, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &NativeStockDynamicPrestateClientV1{http: hc, target: c.Origin + DynamicStockNativePrestatePathV1, symbol: c.Symbol, writer: c.WriterID, release: c.ReleaseRef, readerURI: c.ReaderURI, readerCertSHA: c.ReaderCertSHA256, readerPublicKeySHA: shaBytes(cert.Leaf.RawSubjectPublicKeyInfo), epoch: c.ReleaseEpoch}, nil
}
func (c *NativeStockDynamicPrestateClientV1) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *NativeStockDynamicPrestateClientV1) matchesNative(n *NativeBotCoordinatorV3) bool {
	if c == nil || c.http == nil || n == nil || c.symbol != n.cfg.Symbol || c.release != n.cfg.ReleaseRef || c.epoch != n.cfg.ReleaseEpoch ||
		c.readerURI == "" || c.readerURI == n.cfg.BotClientURI || c.readerCertSHA == "" || c.readerCertSHA == n.cfg.ClientCertSHA256 ||
		len(n.cfg.ClientCertificate.Certificate) == 0 || len(n.cfg.ClientCertificate.Certificate[0]) > 64<<10 {
		return false
	}
	leaf, e := x509.ParseCertificate(n.cfg.ClientCertificate.Certificate[0])
	return e == nil && validDigest(c.readerPublicKeySHA) && c.readerPublicKeySHA != shaBytes(leaf.RawSubjectPublicKeyInfo)
}
func (c *NativeStockDynamicPrestateClientV1) ReadStockNativePrestate(ctx context.Context, r DynamicStockPreparationRequestV1, lease string) ([]byte, error) {
	if c == nil || c.http == nil || ctx == nil || ctx.Err() != nil || r.NotAfterUnix <= time.Now().Unix() || r.Slot.Symbol != c.symbol || r.Slot.ReleaseRef != c.release || r.Slot.ReleaseEpoch != c.epoch ||
		r.WriterID != c.writer || r.WriterGeneration < 1 || !dynamicStockPrestateLeaseV1.MatchString(lease) || shaBytes([]byte(lease)) != r.WriterLeaseSHA256 {
		return nil, ErrConflict
	}
	body, e := json.Marshal(struct {
		Symbol string `json:"symbol"`
	}{c.symbol})
	if e != nil || len(body) > 1024 {
		return nil, ErrConflict
	}
	bound, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	q, e := http.NewRequestWithContext(bound, http.MethodPost, c.target, bytes.NewReader(body))
	if e != nil {
		return nil, ErrConflict
	}
	q.GetBody = nil
	q.Header.Set("Content-Type", "application/json")
	q.Header.Set("X-BitDx-Writer", r.WriterID)
	q.Header.Set("X-BitDx-Writer-Epoch", strconv.FormatInt(r.WriterGeneration, 10))
	q.Header.Set("X-BitDx-Lease-Token", lease)
	ans, e := c.http.Do(q)
	if e != nil {
		return nil, ErrUnknown
	}
	defer ans.Body.Close()
	mt, params, me := mime.ParseMediaType(ans.Header.Get("Content-Type"))
	if ans.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(ans.Header.Values("Content-Type")) != 1 ||
		len(ans.Header.Values("Content-Encoding")) != 0 || ans.ContentLength > 4<<20 {
		return nil, ErrUnknown
	}
	raw, e := io.ReadAll(io.LimitReader(ans.Body, (4<<20)+1))
	if e != nil || bound.Err() != nil || len(raw) == 0 || len(raw) > 4<<20 || !json.Valid(raw) {
		return nil, ErrUnknown
	}
	// Raw current bytes have no standalone authorization; exact independent
	// signed checkpoint and deterministic plan verification follow in caller.
	return raw, nil
}

package fleet

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
)

const (
	maxHandshake    = 15 * time.Second
	readTimeout     = 60 * time.Second
	writeTimeout    = 10 * time.Second
	maxUpgradeBytes = 32 << 10
)

var (
	ErrDial    = errors.New("Fleet connection failed")
	ErrTLS     = errors.New("Fleet TLS handshake failed")
	ErrPin     = errors.New("Fleet certificate pin mismatch")
	ErrUpgrade = errors.New("Fleet WebSocket upgrade failed")
	ErrRefused = errors.New("Fleet credentials refused")
	ErrMoved   = errors.New("Fleet handover is unsupported")
)

// Tunnel owns the upgraded connection. The frame reader must use reader
// because the HTTP parser may already have buffered WebSocket bytes.
type Tunnel struct {
	started atomic.Bool
	conn    *tls.Conn
	reader  *bufio.Reader
}

func (t *Tunnel) Close() error { return t.conn.Close() }

// Dial opens a single outbound tunnel. The context governs setup only.
// The caller owns the returned tunnel and must send hello before serving.
// Any required private network must already be joined.
func Dial(ctx context.Context, cfg config.Config, id config.Identity) (*Tunnel, error) {
	return dialer{connect: (&net.Dialer{}).DialContext}.dial(ctx, cfg, id)
}

// Only tests substitute an in-memory stream and isolated trust roots.
type dialer struct {
	connect func(context.Context, string, string) (net.Conn, error)
	roots   *x509.CertPool
	// Recheck local authorization after the potentially slow handshake.
	current func() bool
}

func (d dialer) dial(ctx context.Context, cfg config.Config, id config.Identity) (*Tunnel, error) {
	ctx, cancel := context.WithTimeout(ctx, cfg.DialTimeout)
	defer cancel()
	conn, u, err := d.openTLS(ctx, cfg, id)
	if err != nil {
		return nil, err
	}
	if d.current != nil && !d.current() {
		conn.NetConn().Close()
		return nil, errTransportChanged
	}
	u.Scheme = "wss"
	u.Path = strings.TrimSuffix(u.Path, "/") + "/v1/fleet/tunnel"
	raw := conn.NetConn()
	// Cancel a blocked upgrade read or write even before the deadline.
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	t, err := upgrade(ctx, conn, u, id)
	stop()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		raw.Close()
		return nil, err
	}
	return t, nil
}

// Map failures to fixed messages. URL, TLS and HTTP errors may contain
// peer-controlled text. Do not retain response bodies or redirect locations.
func dialError(ctx context.Context, err, fallback error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return fallback
}

// CheckCertificate verifies a pinned master without sending an HTTP request
// or exposing the observed leaf. A probe cannot establish Fleet membership.
func CheckCertificate(ctx context.Context, cfg config.Config, id config.Identity) (time.Time, error) {
	return dialer{connect: (&net.Dialer{}).DialContext}.checkCertificate(ctx, cfg, id)
}

func (d dialer) checkCertificate(ctx context.Context, cfg config.Config, id config.Identity) (time.Time, error) {
	if id.CertificateSHA256.Reveal() == "" {
		return time.Time{}, ErrUnsafeIdentity
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.DialTimeout)
	defer cancel()
	conn, _, err := d.openTLS(ctx, cfg, id)
	if err != nil {
		return time.Time{}, err
	}
	defer conn.NetConn().Close()
	return conn.ConnectionState().PeerCertificates[0].NotAfter.UTC(), nil
}

// Both probes and WebSocket upgrades use exactly the same TLS checks.
func (d dialer) openTLS(ctx context.Context, cfg config.Config, id config.Identity) (*tls.Conn, *url.URL, error) {
	if !id.Valid() {
		return nil, nil, ErrUnsafeIdentity
	}
	if cfg.MasterURL != "" && cfg.MasterURL != id.MasterURL {
		return nil, nil, config.ErrMasterMismatch
	}
	if cfg.DialTimeout <= 0 || cfg.DialTimeout > maxHandshake {
		return nil, nil, ErrDial
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	u, _ := url.Parse(id.MasterURL) // Identity.Valid already parsed the HTTPS URL.
	port := u.Port()
	if port == "" {
		port = "443"
	}
	raw, err := d.connect(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, nil, dialError(ctx, err, ErrDial)
	}

	deadline, _ := ctx.Deadline()
	conn, err := d.verifiedTLS(ctx, raw, deadline, u, id)
	if err != nil {
		raw.Close()
		return nil, nil, err
	}
	return conn, u, nil
}

func (d dialer) verifiedTLS(ctx context.Context, raw net.Conn, deadline time.Time, u *url.URL, id config.Identity) (*tls.Conn, error) {
	if err := raw.SetDeadline(deadline); err != nil {
		return nil, ErrDial
	}
	conn := tls.Client(raw, &tls.Config{
		ServerName: u.Hostname(),
		RootCAs:    d.roots,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, dialError(ctx, err, ErrTLS)
	}
	// Normal chain, name and validity verification must succeed first.
	if pin := id.CertificateSHA256.Reveal(); pin != "" {
		sum := sha256.Sum256(conn.ConnectionState().PeerCertificates[0].Raw)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), pin) {
			return nil, ErrPin
		}
	}
	return conn, nil
}

func upgrade(ctx context.Context, conn *tls.Conn, u *url.URL, id config.Identity) (*Tunnel, error) {
	var nonce [16]byte
	rand.Read(nonce[:])
	key := base64.StdEncoding.EncodeToString(nonce[:])
	req := &http.Request{Method: http.MethodGet, URL: u, Host: u.Host, Header: make(http.Header)}
	req.Header.Set("Authorization", "Fleet "+id.BoxID+":"+id.Key.Reveal())
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	if err := req.Write(conn); err != nil {
		return nil, dialError(ctx, err, ErrUpgrade)
	}

	limited := &io.LimitedReader{R: conn, N: maxUpgradeBytes}
	reader := bufio.NewReader(limited)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, dialError(ctx, err, ErrUpgrade)
	}
	// No HTTP client redirect handling or retry. On rejection dial closes
	// the socket directly without draining an untrusted response body.
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return nil, ErrRefused
	case http.StatusConflict:
		if resp.Header.Get("X-Fleet-Moved") != "" {
			return nil, ErrMoved
		}
		return nil, ErrUpgrade
	case http.StatusSwitchingProtocols:
		if !validUpgrade(resp, key) {
			return nil, ErrUpgrade
		}
	default:
		return nil, ErrUpgrade
	}
	limited.N = math.MaxInt64 // Keep buffered data, lift the HTTP-only limit.
	now := time.Now()
	if conn.SetReadDeadline(now.Add(readTimeout)) != nil || conn.SetWriteDeadline(now.Add(writeTimeout)) != nil {
		return nil, ErrDial
	}
	return &Tunnel{conn: conn, reader: reader}, nil
}

// RFC 6455 section 4.1 mandates SHA-1 for the upgrade challenge only.
// The client offers neither extensions nor a subprotocol.
func validUpgrade(resp *http.Response, key string) bool {
	h := resp.Header
	if resp.Proto != "HTTP/1.1" || resp.Close || len(resp.TransferEncoding) != 0 || h.Values("Content-Length") != nil ||
		h.Values("Sec-WebSocket-Extensions") != nil || h.Values("Sec-WebSocket-Protocol") != nil {
		return false
	}
	upgrade := h.Values("Upgrade")
	if len(upgrade) != 1 || len(upgrade[0]) != len("websocket") || !strings.EqualFold(upgrade[0], "websocket") {
		return false
	}
	digest := sha1.New()
	if _, err := io.WriteString(digest, key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"); err != nil {
		return false // SHA-1 disabled by local policy.
	}
	accept := h.Values("Sec-WebSocket-Accept")
	if len(accept) != 1 || accept[0] != base64.StdEncoding.EncodeToString(digest.Sum(nil)) {
		return false
	}
	for _, line := range h.Values("Connection") {
		for token := range strings.SplitSeq(line, ",") {
			if strings.EqualFold(strings.Trim(token, " \t"), "upgrade") {
				return true
			}
		}
	}
	return false
}

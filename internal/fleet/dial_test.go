package fleet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/security"
)

const testMaster = "https://master.example.invalid"

func dialConfig() config.Config { return config.Config{DialTimeout: 3 * time.Second} }

type fakeMaster struct {
	id       config.Identity
	dialer   dialer
	server   *tls.Config
	requests atomic.Int32
}

// Exercise the TLS and HTTP wire protocols over a duplex stream. No machine
// trust store, DNS, exposed listener or persistent private key is involved.
func newMaster(t *testing.T, expired bool) *fakeMaster {
	t.Helper()
	return newMasterForHost(t, "master.example.invalid", expired)
}

func newMasterForHost(t *testing.T, host string, expired bool) *fakeMaster {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("test key generation failed")
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{host},
		IPAddresses: []net.IP{net.ParseIP("::1")},
		NotBefore:   now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if expired {
		cert.NotAfter = now.Add(-time.Minute)
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal("test certificate generation failed")
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal("test certificate parse failed")
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	pin := sha256.Sum256(der)
	fields := sample()
	fields["u"] = testMaster
	fields["f"] = strings.ToUpper(hex.EncodeToString(pin[:]))
	for _, name := range []string{"r", "j", "n"} {
		delete(fields, name)
	}
	c, err := ParseCode(encodeJSON(t, fields))
	if err != nil {
		t.Fatal("test code rejected")
	}
	id, _, err := c.ForEnrollment()
	if err != nil {
		t.Fatal("test identity rejected")
	}
	return &fakeMaster{
		id: id, dialer: dialer{roots: roots},
		server: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"http/1.1"}},
	}
}

type observedConn struct {
	net.Conn
	setup, read, write time.Time
}

func (c *observedConn) SetDeadline(d time.Time) error { c.setup = d; return c.Conn.SetDeadline(d) }
func (c *observedConn) SetReadDeadline(d time.Time) error {
	c.read = d
	return c.Conn.SetReadDeadline(d)
}
func (c *observedConn) SetWriteDeadline(d time.Time) error {
	c.write = d
	return c.Conn.SetWriteDeadline(d)
}

type reply func(*http.Request, io.Writer)

func (m *fakeMaster) serve(t *testing.T, address string, respond reply) *observedConn {
	t.Helper()
	client, peer := net.Pipe()
	conn := &observedConn{Conn: client}
	connected := false
	m.dialer.connect = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if connected || network != "tcp" || addr != address {
			t.Error("wrong target or unexpected second dial")
			return nil, ErrDial
		}
		connected = true
		return conn, nil
	}
	done := make(chan struct{})
	t.Cleanup(func() { client.Close(); peer.Close(); <-done })
	go func() {
		defer close(done)
		defer peer.Close()
		peer.SetDeadline(time.Now().Add(5 * time.Second))
		server := tls.Server(peer, m.server)
		req, err := http.ReadRequest(bufio.NewReader(server))
		if err != nil {
			return
		} // TLS or pin rejection precedes the request.
		m.requests.Add(1)
		defer req.Body.Close()
		if req.Header.Get("Authorization") != "Fleet "+m.id.BoxID+":"+m.id.Key.Reveal() {
			io.WriteString(server, "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
			return
		}
		respond(req, server)
		io.Copy(io.Discard, server)
	}()
	return conn
}

func switching(req *http.Request) string {
	sum := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return "HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, UpGrAdE\r\nUpgrade: WebSocket\r\nSec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n"
}

func TestDialTunnel(t *testing.T) {
	for _, tc := range []struct {
		name, base, host, addr, path string
		pin                          bool
	}{
		{"default", testMaster, "master.example.invalid", "master.example.invalid:443", "/v1/fleet/tunnel", false},
		{"prefix", testMaster + ":9443/fleet/test/", "master.example.invalid:9443", "master.example.invalid:9443", "/fleet/test/v1/fleet/tunnel", true},
		{"IPv6", "https://[::1]/nested", "[::1]", "[::1]:443", "/nested/v1/fleet/tunnel", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMaster(t, false)
			m.id.MasterURL = tc.base
			if !tc.pin {
				m.id.CertificateSHA256 = security.Secret{}
				m.server.MaxVersion = tls.VersionTLS12
			}
			cfg := dialConfig()
			cfg.MasterURL = tc.base
			early := []byte{0x89, 0} // Ping immediately following the HTTP headers.
			observed := m.serve(t, tc.addr, func(req *http.Request, w io.Writer) {
				h := req.Header
				key, err := base64.StdEncoding.DecodeString(h.Get("Sec-WebSocket-Key"))
				if err != nil || len(key) != 16 || req.Method != "GET" || req.Proto != "HTTP/1.1" || req.RequestURI != tc.path || req.Host != tc.host ||
					h.Get("Upgrade") != "websocket" || h.Get("Connection") != "Upgrade" || h.Get("Sec-WebSocket-Version") != "13" ||
					len(h.Values("Authorization")) != 1 || h.Get("Cookie") != "" || h.Get("Sec-WebSocket-Extensions") != "" || h.Get("Sec-WebSocket-Protocol") != "" {
					t.Error("unexpected upgrade request")
				}
				w.Write(append([]byte(switching(req)), early...))
			})
			start := time.Now()
			ctx, cancel := context.WithCancel(t.Context())
			tunnel, err := m.dialer.dial(ctx, cfg, m.id)
			cancel()
			if err != nil || tunnel == nil {
				t.Fatal("upgrade failed")
			}
			defer tunnel.Close()
			end := time.Now()
			if observed.setup.Before(start.Add(cfg.DialTimeout)) || observed.setup.After(end.Add(cfg.DialTimeout)) ||
				observed.read.Before(start.Add(time.Minute)) || observed.read.After(end.Add(time.Minute)) ||
				observed.write.Before(start.Add(10*time.Second)) || observed.write.After(end.Add(10*time.Second)) {
				t.Fatal("missing or incorrect transport deadlines")
			}
			got := make([]byte, len(early))
			if _, err := io.ReadFull(tunnel.reader, got); err != nil || !bytes.Equal(got, early) {
				t.Fatal("buffered bytes lost or canceled tunnel")
			}
		})
	}
}

func TestDialTrustBeforeAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"untrusted with matching pin", ErrTLS}, {"wrong hostname", ErrTLS}, {"expired", ErrTLS}, {"obsolete TLS", ErrTLS}, {"trusted with stale pin", ErrPin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMaster(t, tc.name == "expired")
			id := m.id
			address := "master.example.invalid:443"
			switch tc.name {
			case "untrusted with matching pin":
				m.dialer.roots = x509.NewCertPool()
			case "wrong hostname":
				id.MasterURL = "https://wrong.example.invalid"
				address = "wrong.example.invalid:443"
			case "obsolete TLS":
				m.server.MinVersion = tls.VersionTLS11
				m.server.MaxVersion = tls.VersionTLS11
			case "trusted with stale pin":
				id.CertificateSHA256 = security.NewSecret(strings.Repeat("0", 64))
			}
			m.serve(t, address, func(*http.Request, io.Writer) { t.Error("credentials sent before verification") })
			c, err := m.dialer.dial(t.Context(), dialConfig(), id)
			if c != nil || err != tc.want || m.requests.Load() != 0 {
				t.Fatal("unsafe trust result")
			}
		})
	}
}

func TestDialRejection(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"wrong key", ErrRefused}, {"handover", ErrMoved}, {"conflict", ErrUpgrade}, {"redirect", ErrUpgrade},
		{"bad challenge", ErrUpgrade}, {"duplicate challenge", ErrUpgrade}, {"no upgrade", ErrUpgrade}, {"bad connection", ErrUpgrade},
		{"extension", ErrUpgrade}, {"subprotocol", ErrUpgrade}, {"HTTP 1.0", ErrUpgrade}, {"oversized", ErrUpgrade}, {"malformed", ErrUpgrade},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMaster(t, false)
			id := m.id
			if tc.name == "wrong key" {
				id.Key = security.NewSecret(strings.Repeat("d", 64))
			}
			m.serve(t, "master.example.invalid:443", func(req *http.Request, w io.Writer) {
				s := switching(req)
				hostile := req.Header.Get("Authorization") + id.CertificateSHA256.Reveal()
				switch tc.name {
				case "wrong key":
					t.Error("wrong key accepted")
				case "handover":
					s = "HTTP/1.1 409 Conflict\r\nX-Fleet-Moved: " + hostile + "\r\n\r\n"
				case "conflict":
					s = "HTTP/1.1 409 Conflict\r\n\r\n"
				case "redirect":
					s = "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://other.example.invalid/\r\n\r\n"
				case "bad challenge":
					s = strings.Replace(s, "Accept: ", "Accept: bad", 1)
				case "duplicate challenge":
					s = "HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: other\r\n" + strings.SplitN(s, "\r\n", 2)[1]
				case "no upgrade":
					s = strings.Replace(s, "WebSocket\r\n", "other\r\n", 1)
				case "bad connection":
					s = strings.Replace(s, "UpGrAdE", "NotUpgrade", 1)
				case "extension":
					s = strings.Replace(s, "\r\n\r\n", "\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n", 1)
				case "subprotocol":
					s = strings.Replace(s, "\r\n\r\n", "\r\nSec-WebSocket-Protocol: other\r\n\r\n", 1)
				case "HTTP 1.0":
					s = strings.Replace(s, "HTTP/1.1", "HTTP/1.0", 1)
				case "oversized":
					s = strings.Replace(s, "\r\n\r\n", "\r\nX-Pad: "+strings.Repeat("z", maxUpgradeBytes)+"\r\n\r\n", 1)
				case "malformed":
					s = hostile + "\r\n\r\n"
				}
				io.WriteString(w, s)
			})
			c, err := m.dialer.dial(t.Context(), dialConfig(), id)
			if c != nil || err != tc.want || m.requests.Load() != 1 {
				t.Fatal("unexpected refusal result")
			}
			var out bytes.Buffer
			slog.New(slog.NewJSONHandler(&out, nil)).Error("dial", "err", err)
			for _, secret := range []string{id.Key.Reveal(), id.CertificateSHA256.Reveal(), id.BoxID, "Fleet " + id.BoxID} {
				if strings.Contains(out.String(), secret) {
					t.Fatal("secret in dial error")
				}
			}
		})
	}
}

func TestDialPreflight(t *testing.T) {
	id := newMaster(t, false).id
	cfg := dialConfig()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if c, err := Dial(ctx, cfg, id); c != nil || err != context.Canceled {
		t.Fatal("ignored cancellation")
	}
	for _, url := range []string{"http://127.0.0.1", "http://host", "https://user@host", "https://host/%2f", "https://host/../x", "https://host?key=value"} {
		bad := id
		bad.MasterURL = url
		if c, err := Dial(t.Context(), cfg, bad); c != nil || err != ErrUnsafeIdentity {
			t.Fatal("invalid address reached dial")
		}
	}
	bad := id
	bad.Key = security.NewSecret(id.Key.Reveal() + "\r\n")
	if c, err := Dial(t.Context(), cfg, bad); c != nil || err != ErrUnsafeIdentity {
		t.Fatal("invalid header reached dial")
	}
	cfg.MasterURL = "https://other.example.invalid"
	if c, err := Dial(t.Context(), cfg, id); c != nil || err != config.ErrMasterMismatch {
		t.Fatal("ignored master constraint")
	}
	for _, timeout := range []time.Duration{0, -1, 16 * time.Second} {
		if c, err := Dial(t.Context(), config.Config{DialTimeout: timeout}, id); c != nil || err != ErrDial {
			t.Fatal("invalid timeout")
		}
	}
	d := dialer{connect: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New(id.Key.Reveal()) }}
	if c, err := d.dial(t.Context(), dialConfig(), id); c != nil || err != ErrDial {
		t.Fatal("raw network error escaped")
	}
}

func TestDialInterrupted(t *testing.T) {
	for _, phase := range []string{"TLS timeout", "upgrade timeout", "upgrade cancel"} {
		t.Run(phase, func(t *testing.T) {
			m := newMaster(t, false)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := context.DeadlineExceeded
			cfg := dialConfig()
			cfg.DialTimeout = 200 * time.Millisecond
			if phase == "TLS timeout" {
				m.dialer.connect = func(context.Context, string, string) (net.Conn, error) {
					client, server := net.Pipe()
					t.Cleanup(func() { server.Close() })
					return client, nil
				}
			} else {
				if phase == "upgrade cancel" {
					want = context.Canceled
					cfg = dialConfig()
				}
				m.serve(t, "master.example.invalid:443", func(*http.Request, io.Writer) {
					if phase == "upgrade cancel" {
						cancel()
					}
				})
			}
			start := time.Now()
			c, err := m.dialer.dial(ctx, cfg, m.id)
			if c != nil || err != want || time.Since(start) > 2*time.Second {
				t.Fatal("blocked handshake did not terminate correctly")
			}
			if phase != "TLS timeout" && m.requests.Load() != 1 {
				t.Fatal("request did not reach upgrade")
			}
		})
	}
}

// RFC 6455 section 1.3, independent of the test server's challenge code.
func TestUpgradeExample(t *testing.T) {
	const key = "dGhlIHNhbXBsZSBub25jZQ=="
	h := make(http.Header)
	h.Set("Upgrade", "websocket")
	h.Set("Connection", "Upgrade")
	h.Set("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
	resp := &http.Response{Proto: "HTTP/1.1", Header: h, StatusCode: 101}
	if !validUpgrade(resp, key) {
		t.Fatal("RFC upgrade example rejected")
	}
	h.Set("Upgrade", "webſocket")
	if validUpgrade(resp, key) {
		t.Fatal("non-ASCII handshake token accepted")
	}
}

type brokenDeadline struct {
	net.Conn
	failSetup bool
	closed    atomic.Bool
}

func (c *brokenDeadline) SetDeadline(d time.Time) error {
	if c.failSetup {
		return errors.New("setup deadline failed")
	}
	return c.Conn.SetDeadline(d)
}
func (c *brokenDeadline) SetWriteDeadline(time.Time) error {
	return errors.New("write deadline failed")
}
func (c *brokenDeadline) Close() error { c.closed.Store(true); return c.Conn.Close() }

func TestDialDeadlineFailure(t *testing.T) {
	for _, setup := range []bool{true, false} {
		m := newMaster(t, false)
		raw := m.serve(t, "master.example.invalid:443", func(req *http.Request, w io.Writer) {
			io.WriteString(w, switching(req))
		})
		conn := &brokenDeadline{Conn: raw, failSetup: setup}
		m.dialer.connect = func(context.Context, string, string) (net.Conn, error) { return conn, nil }
		c, err := m.dialer.dial(t.Context(), dialConfig(), m.id)
		if c != nil || err != ErrDial || !conn.closed.Load() {
			t.Fatal("connection should close when a deadline cannot be set")
		}
		if setup != (m.requests.Load() == 0) {
			t.Fatal("unexpected request during deadline failure")
		}
	}
}

func TestEliteCertificate(t *testing.T) {
	if config.PublicBeta {
		t.Skip("workstation-only certificate exception")
	}
	const host = "elite.example.invalid"
	cfg := dialConfig()
	cfg.MasterURL = "https://" + host
	m := newMasterForHost(t, host, false)
	m.id.MasterURL = cfg.MasterURL
	original := m.id
	original.CertificateSHA256 = security.NewSecret(strings.Repeat("0", 64))
	store := config.Store{Root: t.TempDir()}
	if err := os.Chmod(store.Root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(store.Root, "etc/recasaos-agent/elite.der")
	reject := func(c config.Config, id config.Identity) {
		t.Helper()
		if got, err := store.WithEliteCertificate(c, id); err == nil || got != (config.Identity{}) {
			t.Fatal("unsafe EliteDesk enrollment accepted")
		}
	}
	reject(cfg, original)
	der := m.server.Certificates[0].Certificate[0]
	write := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, data := range [][]byte{
		[]byte("malformed"), bytes.Repeat([]byte{1}, 16385), bytes.Repeat(der, 2),
		newMaster(t, false).server.Certificates[0].Certificate[0],
		newMasterForHost(t, "*.example.invalid", false).server.Certificates[0].Certificate[0],
		newMasterForHost(t, host, true).server.Certificates[0].Certificate[0],
	} {
		write(data)
		reject(cfg, original)
	}
	write(der)
	if err := os.Rename(path, path+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".real", path); err != nil {
		t.Fatal(err)
	}
	reject(cfg, original)
	if err := os.Rename(path+".real", path); err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{"", testMaster, cfg.MasterURL + ":443", cfg.MasterURL + "/prefix", cfg.MasterURL + ".other.invalid"} {
		c, id := cfg, original
		c.MasterURL = url
		reject(c, id)
		id.MasterURL = url
		reject(c, id)
		reject(cfg, id)
	}
	relay := original
	relay.RelayURL = testMaster
	reject(cfg, relay)
	unpinned := original
	unpinned.CertificateSHA256 = security.Secret{}
	reject(cfg, unpinned)
	selected, err := store.WithEliteCertificate(cfg, original)
	if err != nil || !strings.EqualFold(selected.CertificateSHA256.Reveal(), m.id.CertificateSHA256.Reveal()) {
		t.Fatal("correct leaf was not selected")
	}
	want := original
	want.CertificateSHA256 = selected.CertificateSHA256
	if selected != want || selected == original {
		t.Fatal("expected only the pin to change")
	}

	dial := func(peer *fakeMaster, id config.Identity, wantErr error) {
		t.Helper()
		before := peer.requests.Load()
		peer.serve(t, host+":443", func(r *http.Request, w io.Writer) { io.WriteString(w, switching(r)) })
		conn, err := peer.dialer.dial(t.Context(), cfg, id)
		if conn != nil {
			defer conn.Close()
		}
		if err != wantErr || (wantErr == nil) != (conn != nil) {
			t.Fatal("unexpected TLS or pin result")
		}
		wantRequests := before
		if wantErr == nil {
			wantRequests++
		}
		if peer.requests.Load() != wantRequests {
			t.Fatal("unexpected authorization request count")
		}
	}
	dial(m, original, ErrPin)
	dial(m, selected, nil)
	if err := store.SaveIdentity(cfg, selected); err != nil {
		t.Fatal(err)
	}
	rotated := newMasterForHost(t, host, false)
	write(rotated.server.Certificates[0].Certificate[0])
	saved, err := store.LoadIdentity(cfg)
	if err != nil || saved != selected {
		t.Fatal("effective pin did not persist")
	}
	dial(m, saved, nil)
	dial(rotated, saved, ErrPin)
	// Exercise the actual TLS probe and authorization with both leaves.
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "config.yaml"), []byte("master_url: "+cfg.MasterURL+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	der = rotated.server.Certificates[0].Certificate[0]
	candidate, err := config.EliteCandidate(cfg, saved, der)
	if err != nil {
		t.Fatal(err)
	}
	rotated.serve(t, host+":443", func(*http.Request, io.Writer) { t.Error("probe sent HTTP") })
	if _, err := rotated.dialer.checkCertificate(t.Context(), cfg, candidate); err != nil {
		t.Fatal(err)
	}
	if err := store.RenewElite(cfg, saved, saved, der); err != nil {
		t.Fatal(err)
	}
	reopened := config.Store{Root: store.Root}
	wire, err := reopened.TransportIdentity(cfg, saved)
	if err != nil || wire != candidate {
		t.Fatal("renewal not recovered")
	}
	dial(rotated, wire, nil)
	dial(m, wire, ErrPin)
	m.dialer.roots = x509.NewCertPool()
	dial(m, saved, ErrTLS)
}

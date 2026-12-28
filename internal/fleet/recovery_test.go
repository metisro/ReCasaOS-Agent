package fleet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/security"
)

func TestCertificateProbeNeverAuthorizes(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"match", nil}, {"changed", ErrPin}, {"untrusted", ErrTLS}, {"expired", ErrTLS}, {"unpinned", ErrUnsafeIdentity}, {"wrong host", ErrTLS}, {"different config", config.ErrMasterMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMaster(t, tc.name == "expired")
			id := m.id
			cfg := dialConfig()
			switch tc.name {
			case "changed":
				id.CertificateSHA256 = newMaster(t, false).id.CertificateSHA256
			case "untrusted":
				m.dialer.roots = x509.NewCertPool()
			case "unpinned":
				id.CertificateSHA256 = security.Secret{}
			case "wrong host":
				m.server = newMasterForHost(t, "wrong.invalid", false).server
				leaf, _ := x509.ParseCertificate(m.server.Certificates[0].Certificate[0])
				m.dialer.roots.AddCert(leaf)
			case "different config":
				cfg.MasterURL = "https://other.invalid"
			}
			m.serve(t, "master.example.invalid:443", func(*http.Request, io.Writer) { t.Error("probe sent HTTP") })
			expiry, err := m.dialer.checkCertificate(t.Context(), cfg, id)
			if !errors.Is(err, tc.want) || m.requests.Load() != 0 {
				t.Fatal("unexpected certificate probe result")
			}
			if err != nil && !expiry.IsZero() {
				t.Fatal("unverified expiry returned")
			}
			if err == nil {
				leaf, _ := x509.ParseCertificate(m.server.Certificates[0].Certificate[0])
				if !expiry.Equal(leaf.NotAfter) {
					t.Fatal("wrong expiry")
				}
			}
		})
	}
}

// Use real TLS, HTTP upgrade and hello over net.Pipe. Drop a live tunnel,
// simulate lost connectivity, then a different valid leaf and a master restart.
func TestReconnectAfterOutageAndMasterRestart(t *testing.T) {
	m := newMaster(t, false)
	other := newMaster(t, false)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var pauses []time.Duration
	var attempts, ready int
	deps := reconnectDeps{
		jitter: func(d time.Duration) time.Duration { return d },
		wait: func(_ context.Context, d time.Duration) error {
			pauses = append(pauses, d)
			if len(pauses) >= 4 {
				cancel()
				return context.Canceled
			}
			return nil
		},
		dial: func(ctx context.Context, c config.Config, id config.Identity) (reconnectTunnel, error) {
			attempts++
			if id != m.id {
				t.Fatal("saved member changed")
			}
			switch attempts {
			case 2:
				return nil, ErrDial
			case 3:
				other.serve(t, "master.example.invalid:443", func(*http.Request, io.Writer) { t.Error("wrong leaf authorized") })
				_, err := other.dialer.dial(ctx, c, id)
				if err != ErrPin {
					t.Fatal("expected pin mismatch")
				}
				return nil, err
			}
			m.serve(t, "master.example.invalid:443", func(req *http.Request, w io.Writer) {
				conn := w.(*tls.Conn)
				io.WriteString(conn, switching(req))
				golden(t, hello{"hello", "fixture-arm64", "0.0.0-test"}, clientFrame(t, conn, textFrame))
				conn.NetConn().Close()
			})
			return m.dialer.dial(ctx, c, id)
		},
	}
	err := runReconnecting(ctx, dialConfig(), m.id, "fixture-arm64", "0.0.0-test", reconnectTestOptions(), true, func() error { ready++; return nil }, testHandler, deps)
	if err != nil || ready != 2 || m.requests.Load() != 2 || other.requests.Load() != 0 ||
		!slices.Equal(pauses, []time.Duration{5 * time.Second, 5 * time.Second, 10 * time.Second, 5 * time.Second}) {
		t.Fatalf("recovery failed: ready %d, delays %v", ready, pauses)
	}
}

func TestTransportChangedBeforeAuthorization(t *testing.T) {
	m := newMaster(t, false)
	m.serve(t, "master.example.invalid:443", func(*http.Request, io.Writer) { t.Error("stale authorization") })
	m.dialer.current = func() bool { return false }
	conn, err := m.dialer.dial(t.Context(), dialConfig(), m.id)
	if err != errTransportChanged || conn != nil || m.requests.Load() != 0 {
		t.Fatal("did not stop after trust changed")
	}
}

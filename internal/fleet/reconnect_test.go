package fleet

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
)

type fakeReconnectTunnel struct {
	err    error
	closed bool
}

func (t *fakeReconnectTunnel) RunReady(_ context.Context, _, _ string, _ DispatchOptions, ready func() error, _ RequestHandler) error {
	if ready != nil {
		if err := ready(); err != nil {
			return err
		}
	}
	return t.err
}

func (t *fakeReconnectTunnel) Close() error {
	t.closed = true
	return nil
}

func reconnectTestOptions() DispatchOptions {
	return DispatchOptions{MaxInFlight: 1, MaxBodyBytes: maxBody, RequestTimeout: time.Minute, SlowTimeout: 5 * time.Minute}
}

func TestReconnectBackoffAndSessionReset(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var delays []time.Duration
	dials := 0
	var tunnel *fakeReconnectTunnel
	deps := reconnectDeps{
		dial: func(context.Context, config.Config, config.Identity) (reconnectTunnel, error) {
			dials++
			if dials == 1 {
				return nil, ErrDial
			}
			tunnel = &fakeReconnectTunnel{err: ErrSession}
			return tunnel, nil
		},
		wait: func(_ context.Context, d time.Duration) error {
			delays = append(delays, d)
			if len(delays) == 2 {
				cancel()
				return context.Canceled
			}
			return nil
		},
		jitter: func(d time.Duration) time.Duration { return d },
	}
	readyCalls := 0
	err := runReconnecting(ctx, config.Config{}, config.Identity{}, "node", "dev", reconnectTestOptions(), false, func() error {
		readyCalls++
		return nil
	}, testHandler, deps)
	if err != nil || dials != 2 || readyCalls != 1 || tunnel == nil || !tunnel.closed {
		t.Fatal("reconnect did not establish, run and close the tunnel")
	}
	if len(delays) != 2 || delays[0] != 5*time.Second || delays[1] != 5*time.Second {
		t.Fatalf("unexpected retry delays: %v", delays)
	}
}

func TestReconnectJitterBounds(t *testing.T) {
	base := 100 * time.Second
	for range 1000 {
		got := jitterDelay(base)
		if got < 80*time.Second || got > 120*time.Second {
			t.Fatal("reconnect jitter exceeded the documented ±20% bound")
		}
	}
}

func TestRetryDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, "Fleet tunnel closed"},
		{ErrDial, "Fleet TCP connection failed"},
		{ErrTLS, "Fleet TLS handshake failed"},
		{fmt.Errorf("synthetic-private-value: %w", ErrPin), "Fleet certificate pin mismatch"},
		{ErrUpgrade, "Fleet WebSocket upgrade failed"},
		{ErrRefused, "Fleet credentials refused"},
		{context.DeadlineExceeded, "Fleet connection timed out"},
		{errors.New("synthetic-private-value"), "Fleet session failed"},
	} {
		if retryReason(tc.err) != tc.want {
			t.Errorf("expected fixed diagnostic %q", tc.want)
		}
	}
}

func TestRetryReportsActualDelayBeforeWaiting(t *testing.T) {
	for _, failure := range []error{ErrPin, ErrUpgrade, ErrRefused} {
		ctx, cancel := context.WithCancel(t.Context())
		var reported time.Duration
		var waits, reports int
		deps := reconnectDeps{
			dial: func(context.Context, config.Config, config.Identity) (reconnectTunnel, error) {
				return nil, failure
			},
			jitter: func(d time.Duration) time.Duration { return d + 123*time.Millisecond },
			retry: func(reason string, delay time.Duration) {
				reports++
				reported = delay
				if reason != retryReason(failure) {
					t.Error("wrong failure category")
				}
			},
			wait: func(_ context.Context, d time.Duration) error {
				waits++
				cancel()
				if reported != d || d%time.Second != 123*time.Millisecond {
					t.Error("retry delay was not reported accurately before waiting")
				}
				return context.Canceled
			},
		}
		err := runReconnecting(ctx, config.Config{}, config.Identity{}, "node", "dev", reconnectTestOptions(), failure == ErrRefused, nil, testHandler, deps)
		cancel()
		if err != nil || reports != 1 || waits != 1 {
			t.Fatal("expected one report and one wait")
		}
	}
}

func TestReconnectExponentialCap(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var delays []time.Duration
	deps := reconnectDeps{
		dial: func(context.Context, config.Config, config.Identity) (reconnectTunnel, error) { return nil, ErrDial },
		wait: func(_ context.Context, d time.Duration) error {
			delays = append(delays, d)
			if len(delays) == 7 {
				cancel()
				return context.Canceled
			}
			return nil
		},
		jitter: func(d time.Duration) time.Duration { return d },
	}
	if err := runReconnecting(ctx, config.Config{}, config.Identity{}, "node", "dev", reconnectTestOptions(), false, nil, testHandler, deps); err != nil {
		t.Fatal("canceled reconnect loop returned an error")
	}
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second, 5 * time.Minute}
	if len(delays) != len(want) {
		t.Fatalf("wrong number of retries: %v", delays)
	}
	for i := range want {
		if delays[i] != want[i] {
			t.Fatalf("retry %d: got %s, want %s", i, delays[i], want[i])
		}
	}
}

func TestReconnectRefusalAndMoved(t *testing.T) {
	t.Run("first refusal returns immediately", func(t *testing.T) {
		waited := false
		deps := reconnectDeps{
			dial:   func(context.Context, config.Config, config.Identity) (reconnectTunnel, error) { return nil, ErrRefused },
			wait:   func(context.Context, time.Duration) error { waited = true; return nil },
			jitter: func(d time.Duration) time.Duration { return d },
		}
		if err := runReconnecting(t.Context(), config.Config{}, config.Identity{}, "node", "dev", reconnectTestOptions(), false, nil, testHandler, deps); !errors.Is(err, ErrRefused) || waited {
			t.Fatal("initial refusal should stop join without retry")
		}
	})

	t.Run("moved tunnel is not followed", func(t *testing.T) {
		waited := false
		deps := reconnectDeps{
			dial:   func(context.Context, config.Config, config.Identity) (reconnectTunnel, error) { return nil, ErrMoved },
			wait:   func(context.Context, time.Duration) error { waited = true; return nil },
			jitter: func(d time.Duration) time.Duration { return d },
		}
		if err := runReconnecting(t.Context(), config.Config{}, config.Identity{}, "node", "dev", reconnectTestOptions(), false, nil, testHandler, deps); !errors.Is(err, ErrMoved) || waited {
			t.Fatal("moved tunnel should not be followed or retried")
		}
	})

	t.Run("revocation waits ten minutes", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		dials := 0
		var delays []time.Duration
		deps := reconnectDeps{
			dial: func(context.Context, config.Config, config.Identity) (reconnectTunnel, error) {
				dials++
				if dials == 1 {
					return &fakeReconnectTunnel{err: ErrSession}, nil
				}
				return nil, ErrRefused
			},
			wait: func(_ context.Context, d time.Duration) error {
				delays = append(delays, d)
				if len(delays) == 2 {
					cancel()
					return context.Canceled
				}
				return nil
			},
			jitter: func(d time.Duration) time.Duration { return d },
		}
		if err := runReconnecting(ctx, config.Config{}, config.Identity{}, "node", "dev", reconnectTestOptions(), false, nil, testHandler, deps); err != nil {
			t.Fatal("revoked session should remain stopped during delay")
		}
		if len(delays) != 2 || delays[0] != 5*time.Second || delays[1] != 10*time.Minute {
			t.Fatalf("wrong revocation delay: %v", delays)
		}
	})
}

package fleet

import (
	"context"
	"errors"
	"math/rand"
	"net"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
)

var errTransportChanged = errors.New("Fleet transport authorization changed")

const (
	initialReconnectDelay = 5 * time.Second
	maxReconnectDelay     = 5 * time.Minute
	refusedReconnectDelay = 10 * time.Minute
)

type reconnectTunnel interface {
	RunReady(context.Context, string, string, DispatchOptions, func() error, RequestHandler) error
	Close() error
}

type reconnectDial func(context.Context, config.Config, config.Identity) (reconnectTunnel, error)
type reconnectWait func(context.Context, time.Duration) error
type reconnectJitter func(time.Duration) time.Duration

type reconnectDeps struct {
	dial   reconnectDial
	wait   reconnectWait
	jitter reconnectJitter
	retry  func(reason string, delay time.Duration)
}

func defaultReconnectDeps(current func() bool) reconnectDeps {
	return reconnectDeps{
		dial: func(ctx context.Context, cfg config.Config, id config.Identity) (reconnectTunnel, error) {
			return dialer{connect: (&net.Dialer{}).DialContext, current: current}.dial(ctx, cfg, id)
		},
		wait:   waitContext,
		jitter: jitterDelay,
	}
}

func jitterDelay(delay time.Duration) time.Duration {
	span := delay / 5
	if span <= 0 {
		return delay
	}
	return delay - span + time.Duration(rand.Int63n(int64(2*span+1)))
}

func waitContext(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// retryReason never forwards peer text, input, or wrapped errors.
func retryReason(err error) string {
	switch {
	case err == nil:
		return "Fleet tunnel closed"
	case errors.Is(err, ErrDial):
		return "Fleet TCP connection failed"
	case errors.Is(err, ErrTLS):
		return "Fleet TLS handshake failed"
	case errors.Is(err, ErrPin):
		return "Fleet certificate pin mismatch"
	case errors.Is(err, ErrUpgrade):
		return "Fleet WebSocket upgrade failed"
	case errors.Is(err, ErrRefused):
		return "Fleet credentials refused"
	case errors.Is(err, context.DeadlineExceeded):
		return "Fleet connection timed out"
	default:
		return "Fleet session failed"
	}
}

func (d reconnectDeps) waitRetry(ctx context.Context, err error, base time.Duration) error {
	delay := d.jitter(base)
	if d.retry != nil {
		d.retry(retryReason(err), delay)
	}
	return d.wait(ctx, delay)
}

// RunReconnecting keeps an authorized member connected until cancellation.
// ready runs after the first hello on each accepted tunnel. A refusal before
// the first ready callback is returned immediately; later 401s use the Fleet
// release's 600-second base delay. Moved tunnels are not followed.
// current gates authorization after TLS. A change returns control to the owner.
// retry optionally receives a fixed diagnostic and the actual scheduled delay.
func RunReconnecting(ctx context.Context, cfg config.Config, id config.Identity, hostname, version string, options DispatchOptions, alreadyJoined bool, ready func() error, handle RequestHandler, retry func(string, time.Duration), current func() bool) error {
	deps := defaultReconnectDeps(current)
	deps.retry = retry
	return runReconnecting(ctx, cfg, id, hostname, version, options, alreadyJoined, ready, handle, deps)
}

func runReconnecting(ctx context.Context, cfg config.Config, id config.Identity, hostname, version string, options DispatchOptions, alreadyJoined bool, ready func() error, handle RequestHandler, deps reconnectDeps) error {
	if deps.dial == nil || deps.wait == nil || deps.jitter == nil || handle == nil {
		return ErrSession
	}
	joined := alreadyJoined
	delay := initialReconnectDelay
	for {
		if ctx.Err() != nil {
			return nil
		}
		tunnel, err := deps.dial(ctx, cfg, id)
		served := false
		if err == nil {
			if tunnel == nil {
				return ErrSession
			}
			var readyErr error
			err = tunnel.RunReady(ctx, hostname, version, options, func() error {
				if ready != nil {
					readyErr = ready()
					if readyErr != nil {
						return readyErr
					}
				}
				joined = true
				served = true
				return nil
			}, handle)
			_ = tunnel.Close()
			if readyErr != nil {
				return readyErr
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errTransportChanged) {
			return nil
		}
		if errors.Is(err, ErrMoved) {
			return ErrMoved
		}
		if errors.Is(err, ErrRefused) && !joined {
			return ErrRefused
		}
		if errors.Is(err, ErrRefused) {
			if waitErr := deps.waitRetry(ctx, err, refusedReconnectDelay); waitErr != nil {
				if ctx.Err() != nil {
					return nil
				}
				return ErrSession
			}
			delay = initialReconnectDelay
			continue
		}
		waitFor := delay
		if served {
			waitFor = initialReconnectDelay
			delay = initialReconnectDelay
		}
		if waitErr := deps.waitRetry(ctx, err, waitFor); waitErr != nil {
			if ctx.Err() != nil {
				return nil
			}
			return ErrSession
		}
		if !served && delay < maxReconnectDelay {
			delay *= 2
			if delay > maxReconnectDelay {
				delay = maxReconnectDelay
			}
		}
	}
}

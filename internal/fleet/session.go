package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

var ErrSession = errors.New("Fleet session ended")

// RequestHandler runs one validated Fleet request. It must honor ctx so a
// timed out request can release its bounded dispatch slot.
type RequestHandler func(context.Context, Request) (Response, error)

// DispatchOptions bounds local request execution. Slow identifies routes
// whose release contract permits the longer timeout; route policy remains
// the compatibility handler's responsibility.
type DispatchOptions struct {
	MaxInFlight    int
	MaxBodyBytes   int
	RequestTimeout time.Duration
	SlowTimeout    time.Duration
	Slow           func(Request) bool
}

func (o DispatchOptions) valid() bool {
	return o.MaxInFlight >= 1 && o.MaxInFlight <= 16 &&
		o.MaxBodyBytes >= 1 && o.MaxBodyBytes <= maxBody &&
		o.RequestTimeout > 0 && o.RequestTimeout <= time.Minute &&
		o.SlowTimeout >= o.RequestTimeout && o.SlowTimeout <= 5*time.Minute
}

func errorResponse(status int, message string) Response {
	body, _ := json.Marshal(struct {
		Message string `json:"message"`
	}{message})
	return Response{Status: status, Headers: map[string]string{"Content-Type": "application/json"}, Body: body}
}

func (s *session) sendResponse(id string, result Response) error {
	if result.Status < 100 || result.Status > 599 || len(result.Body) > maxBody {
		result = errorResponse(http.StatusBadGateway, "invalid Fleet handler response")
	}
	if result.Headers == nil {
		result.Headers = map[string]string{"Content-Type": "application/octet-stream"}
	}
	data, err := json.Marshal(response{
		Type: "res", ID: id, Status: result.Status,
		Headers: result.Headers, Body: result.Body,
	})
	if err != nil || len(data) > maxMessage {
		data, _ = json.Marshal(response{
			Type: "res", ID: id, Status: http.StatusBadGateway,
			Headers: map[string]string{"Content-Type": "application/json"},
			Body:    []byte(`{"message":"invalid Fleet handler response"}`),
		})
	}
	return s.write(textFrame, data)
}

func (s *session) send(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return ErrFrame
	}
	return s.write(textFrame, data)
}

// Run consumes this tunnel once and closes it on return. Request handlers run
// concurrently up to options.MaxInFlight; Fleet writes remain serialized.
// No handler executes controls.
func (t *Tunnel) Run(ctx context.Context, hostname, version string, options DispatchOptions, handle RequestHandler) (result error) {
	return t.RunReady(ctx, hostname, version, options, nil, handle)
}

// RunReady is Run with a callback invoked after hello is written. Lifecycle
// code uses it to persist membership only after the master accepts the
// authenticated WebSocket upgrade and the initial hello is sent.
func (t *Tunnel) RunReady(ctx context.Context, hostname, version string, options DispatchOptions, ready func() error, handle RequestHandler) (result error) {
	if !options.valid() || handle == nil {
		_ = t.Close()
		return ErrSession
	}
	if !t.started.CompareAndSwap(false, true) {
		return ErrSession
	}
	s := &session{Tunnel: t}
	runCtx, cancel := context.WithCancel(ctx)
	// Interrupt a pending read or write without waiting for a TLS close alert.
	abort := func() {
		cancel()
		_ = t.conn.NetConn().Close()
	}
	stop := context.AfterFunc(runCtx, func() {
		// Give the master a normal WebSocket close indication before the
		// underlying TLS stream is closed on SIGTERM or local leave.
		_ = s.write(closeFrame, []byte{0x03, 0xe8})
		_ = t.conn.NetConn().Close()
	})
	var workers sync.WaitGroup
	semaphore := make(chan struct{}, options.MaxInFlight)
	done := make(chan struct{})
	defer func() {
		stop()
		close(done)
		abort()
		workers.Wait()
		if ctx.Err() != nil {
			result = ctx.Err()
		}
	}()
	if runCtx.Err() != nil {
		return runCtx.Err()
	}
	if err := s.send(hello{"hello", label(hostname), label(version)}); err != nil {
		return err
	}
	if ready != nil {
		if err := ready(); err != nil {
			return err
		}
	}
	ticker := time.NewTicker(30 * time.Second)
	workers.Go(func() {
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if s.write(ping, nil) != nil {
					abort()
					return
				}
			}
		}
	})
	for {
		data, err := s.readMessage()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		r, err := decodeRequest(data)
		if err != nil {
			return err
		}
		if r.Type == "ctl" {
			err = s.send(response{
				Type: "res", ID: r.ID, Status: 403,
				Headers: map[string]string{"Content-Type": "application/json"},
				Body:    []byte(`{"message":"unsupported Fleet control"}`),
			})
		} else if len(r.Body) > options.MaxBodyBytes {
			err = s.sendResponse(r.ID, errorResponse(http.StatusRequestEntityTooLarge, "Fleet request body too large"))
		} else {
			select {
			case semaphore <- struct{}{}:
				workers.Go(func() {
					defer func() { <-semaphore }()
					timeout := options.RequestTimeout
					if options.Slow != nil && options.Slow(r) {
						timeout = options.SlowTimeout
					}
					requestCtx, stopRequest := context.WithTimeout(runCtx, timeout)
					defer stopRequest()
					result, handlerErr := handle(requestCtx, r)
					if runCtx.Err() != nil {
						return
					}
					if errors.Is(handlerErr, context.DeadlineExceeded) || errors.Is(requestCtx.Err(), context.DeadlineExceeded) {
						result = errorResponse(http.StatusGatewayTimeout, "Fleet request timed out")
					} else if handlerErr != nil {
						result = errorResponse(http.StatusInternalServerError, "Fleet request failed")
					} else if len(result.Body) > options.MaxBodyBytes {
						result = errorResponse(http.StatusBadGateway, "invalid Fleet handler response")
					}
					if s.sendResponse(r.ID, result) != nil {
						abort()
					}
				})
			default:
				err = s.sendResponse(r.ID, errorResponse(http.StatusServiceUnavailable, "Fleet request capacity exceeded"))
			}
		}
		if err != nil {
			return ErrSession
		}
	}
}

package power

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/compat"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
)

func TestFleetPower(t *testing.T) {
	for path, want := range map[string]action{"/v1/sys/state/restart": restart, "/v1/sys/state/off": shutdown} {
		t.Run(want.String(), func(t *testing.T) {
			var buf bytes.Buffer
			enabled := false
			calls := 0
			c := controller{approved: func() bool { return enabled }, audit: log.New(&buf, "", 0), submit: func(ctx context.Context, a action) error {
				calls++
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > 4*time.Second || a != want {
					t.Fatal("wrong submission")
				}
				return nil
			}}
			g, err := compat.New(4096, c.handlers())
			if err != nil {
				t.Fatal(err)
			}
			req := fleet.Request{Type: "req", ID: "0123456789abcdef", Method: "PUT", Path: path}
			check := func(code int) {
				t.Helper()
				res, err := g.Handle(t.Context(), req)
				if err != nil || res.Status != code {
					t.Fatalf("got %d %v want %d", res.Status, err, code)
				}
				if code == 200 {
					var body struct {
						Success       int
						Message, Data string
					}
					if json.Unmarshal(res.Body, &body) != nil || body.Success != 200 || body.Message != "ok" || body.Data != "The operation will be completed shortly." {
						t.Fatal("invalid acknowledgement")
					}
				}
			}
			check(403)
			c.mu.Lock()
			check(403)
			c.mu.Unlock()
			enabled = true
			c.blocked = func() bool { return true }
			check(409)
			c.blocked = func() bool { return false }
			req.Method = "POST"
			check(403)
			req.Method = "PUT"
			req.Path = path + "/extra"
			check(403)
			req.Path = path
			req.Query = "extra=secret"
			check(400)
			req.Query = ""
			req.Body = []byte("secret")
			check(400)
			req.Body = nil
			req.Op = "secret"
			check(400)
			req.Op = ""
			c.mu.Lock()
			check(409)
			c.mu.Unlock()
			if calls != 0 {
				t.Fatal("submitted before approval or with invalid arguments")
			}
			check(200)
			c.until = time.Time{}
			check(409)
			c.until = time.Now().Add(time.Minute)
			req.ID = "fedcba9876543210"
			req.Path = "/v1/sys/state/restart"
			check(409)
			if calls != 1 || strings.Contains(buf.String(), "secret") || strings.Contains(buf.String(), req.ID) || !strings.Contains(buf.String(), "action="+want.String()+" status=200") {
				t.Fatal("duplicate submission or bad audit")
			}
		})
	}
}

type unavailableLog struct{}

func (unavailableLog) Write([]byte) (int, error) { return 0, errors.New("unavailable") }

func TestPowerFailureDoesNotRetry(t *testing.T) {
	var buf bytes.Buffer
	calls := 0
	c := controller{approved: func() bool { return true }, audit: log.New(unavailableLog{}, "", 0), submit: func(context.Context, action) error {
		calls++
		return errors.New("private scheduling error")
	}}
	req := fleet.Request{Method: "PUT", Path: "/v1/sys/state/off", ID: "0123456789abcdef"}
	send := c.handler(shutdown)
	if res, _ := send(t.Context(), req); res.Status != 503 || calls != 0 {
		t.Fatal("failed audit allowed action")
	}
	c.audit = log.New(&buf, "", 0)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if res, _ := send(ctx, req); res.Status != 503 || calls != 0 {
		t.Fatal("cancelled request submitted")
	}
	if res, _ := send(t.Context(), req); res.Status != 503 || calls != 1 || strings.Contains(string(res.Body)+buf.String(), "private") {
		t.Fatal("failure not handled")
	}
	req.ID = "fedcba9876543210"
	if res, _ := send(t.Context(), req); res.Status != 409 || calls != 1 {
		t.Fatal("retried uncertain action")
	}
}

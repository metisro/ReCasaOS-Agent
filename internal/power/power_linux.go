// Package power maps exactly two empty Fleet requests to a separately
// installed, root-only helper. No command, argument or environment comes
// from the request.
package power

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/compat"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/providers/apt"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/security"
)

const helper = "/usr/local/sbin/recasaos-agent-power"

type action uint8

const (
	restart action = iota + 1
	shutdown
)

func (a action) String() string {
	switch a {
	case restart:
		return "restart"
	case shutdown:
		return "off"
	default:
		return "invalid"
	}
}

func invoke(ctx context.Context, a action) error {
	if a != restart && a != shutdown {
		return errors.New("unknown power operation")
	}
	if !security.PrivateHelper(helper) {
		return errors.New("private power helper unavailable")
	}
	cmd := exec.CommandContext(ctx, helper, "schedule", a.String())
	cmd.Env = []string{"PATH=/usr/bin:/usr/sbin", "LC_ALL=C"}
	cmd.Dir = "/"
	return cmd.Run()
}

type controller struct {
	approved func() bool
	blocked  func() bool
	submit   func(context.Context, action) error
	audit    *log.Logger
	mu       sync.Mutex
	until    time.Time
	lastID   string
}

func Handlers(store config.Store, id config.Identity, audit io.Writer) map[compat.Operation]compat.Handler {
	c := &controller{
		approved: func() bool { return os.Geteuid() == 0 && store.Root == "/" && store.PowerApproved(id) },
		blocked: func() bool {
			state, err := (apt.Member{Store: store, ID: id}).Load()
			return err != nil || state.Busy() || state.Ready(time.Now())
		},
		submit: invoke, audit: log.New(audit, "power ", log.Ldate|log.Ltime|log.LUTC),
	}
	return c.handlers()
}

func (c *controller) handlers() map[compat.Operation]compat.Handler {
	return map[compat.Operation]compat.Handler{
		{Method: "PUT", Path: "/v1/sys/state/restart"}: c.handler(restart),
		{Method: "PUT", Path: "/v1/sys/state/off"}:     c.handler(shutdown),
	}
}

func result(code int, message string) (fleet.Response, error) {
	var data string
	if code == 200 {
		data = "The operation will be completed shortly."
	}
	body, err := json.Marshal(struct {
		Success int    `json:"success"`
		Message string `json:"message"`
		Data    string `json:"data,omitempty"`
	}{code, message, data})
	return fleet.Response{Status: code, Headers: map[string]string{"Content-Type": "application/json"}, Body: body}, err
}

func (c *controller) handler(a action) compat.HandlerFunc {
	return func(ctx context.Context, r fleet.Request) (fleet.Response, error) {
		finish := func(code int, msg string) (fleet.Response, error) {
			c.audit.Printf("action=%s status=%d", a, code)
			return result(code, msg)
		}
		if r.Method != "PUT" || r.Path != "/v1/sys/state/"+a.String() || r.Query != "" || len(r.Body) != 0 || r.Op != "" {
			return finish(400, "Invalid power request")
		}
		if !c.approved() {
			return finish(403, "Host power control is disabled")
		}
		if !c.mu.TryLock() {
			return finish(409, "Power operation busy")
		}
		defer c.mu.Unlock()
		if c.blocked != nil && c.blocked() {
			return finish(409, "Check local package approval or update status first")
		}
		if time.Now().Before(c.until) || r.ID == c.lastID {
			return finish(409, "Power operation already requested")
		}
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		if ctx.Err() != nil || c.audit.Output(1, "submitting action="+a.String()) != nil {
			return result(503, "Cannot submit power request")
		}
		// Even a lost acknowledgement may mean a timer was accepted.
		c.until, c.lastID = time.Now().Add(time.Minute), r.ID
		if c.submit(ctx, a) != nil {
			return finish(503, "Power request could not be confirmed")
		}
		return finish(200, "ok")
	}
}

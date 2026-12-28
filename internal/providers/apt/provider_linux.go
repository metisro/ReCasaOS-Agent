package apt

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/compat"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/security"
)

const packages = "/v1/sys/packages"

type provider struct {
	member    Member
	inspect   func(context.Context, bool) (Plan, error)
	launch    func(context.Context, string) error
	audit     *log.Logger
	mu        sync.Mutex
	lastCheck time.Time
}

func Handlers(m Member, audit io.Writer) map[compat.Operation]compat.Handler {
	p := &provider{member: m, inspect: Check, launch: startUnit, audit: log.New(audit, "apt ", log.Ldate|log.Ltime|log.LUTC)}
	return p.handlers()
}
func (p *provider) handlers() map[compat.Operation]compat.Handler {
	return map[compat.Operation]compat.Handler{
		{Method: "GET", Path: packages}:                    compat.HandlerFunc(p.handle),
		{Method: "GET", Path: packages + "/update/status"}: compat.HandlerFunc(p.handle),
		{Method: "POST", Path: packages + "/update"}:       compat.HandlerFunc(p.handle),
	}
}

func startUnit(ctx context.Context, job string) error {
	if !validJob.MatchString(job) || !security.PrivateHelper(Helper) {
		return ErrDenied
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--quiet", "--collect", "--no-ask-password", "--service-type=exec", "--unit=recasaos-agent-apt", "--property=LimitCORE=0", Helper, "apply", job)
	cmd.Dir = "/"
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin"}
	return cmd.Run()
}

type inventory struct {
	Supported bool       `json:"supported"`
	Manager   string     `json:"manager,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	Updates   []struct{} `json:"updates"`
	Count     int        `json:"count"`
	Checked   *time.Time `json:"checked_at,omitempty"`
	Reboot    bool       `json:"reboot_required"`
}
type status struct {
	Supported bool       `json:"supported"`
	Manager   string     `json:"manager,omitempty"`
	State     string     `json:"state"`
	Failure   string     `json:"error,omitempty"`
	Started   *time.Time `json:"started_at,omitempty"`
	Completed *time.Time `json:"completed_at,omitempty"`
	Reboot    bool       `json:"reboot_required"`
}

func needsReboot() bool { _, err := os.Stat("/run/reboot-required"); return err == nil }
func progress(s State) status {
	if !s.Enabled() {
		return status{State: "idle"}
	}
	out := status{true, "apt", s.Phase, s.Failure, s.Started, s.Completed, needsReboot()}
	if s.Interrupted() {
		out.State = "failed"
		out.Failure = "Interrupted update. Check package state locally."
	}
	return out
}
func result(code int, message string, data any) (fleet.Response, error) {
	b, err := json.Marshal(struct {
		Success int    `json:"success"`
		Message string `json:"message"`
		Data    any    `json:"data,omitempty"`
	}{code, message, data})
	return fleet.Response{Status: code, Headers: map[string]string{"Content-Type": "application/json"}, Body: b}, err
}

func (p *provider) handle(ctx context.Context, r fleet.Request) (fleet.Response, error) {
	if r.Op != "" || r.Query != "" || len(r.Body) != 0 {
		return result(400, "Unexpected package arguments", nil)
	}
	s, err := p.member.Load()
	if err != nil {
		return result(500, "Package settings unavailable", nil)
	}
	if r.Method == "GET" && r.Path == packages+"/update/status" {
		return result(200, "ok", progress(s))
	}
	if !p.mu.TryLock() {
		return result(409, "Package operation busy", progress(s))
	}
	defer p.mu.Unlock()
	if r.Method == "GET" && r.Path == packages {
		return p.check(ctx, s)
	}
	if r.Method != "POST" || r.Path != packages+"/update" {
		return result(400, "Invalid package request", nil)
	}
	return p.start(ctx, s)
}
func (p *provider) check(ctx context.Context, s State) (fleet.Response, error) {
	info := inventory{Updates: []struct{}{}}
	if !s.Enabled() {
		info.Reason = "Package provider disabled"
		return result(200, "ok", info)
	}
	if s.Busy() || time.Since(p.lastCheck) < 10*time.Second {
		return result(409, "Package check busy or too frequent", info)
	}
	p.lastCheck = time.Now()
	plan, err := p.inspect(ctx, false)
	if err == ErrStale || err == ErrHost {
		info.Reason = err.Error()
		return result(200, "ok", info)
	}
	if err != nil {
		return result(500, "Package simulation failed", nil)
	}
	now := time.Now().UTC()
	info.Supported, info.Manager, info.Count, info.Checked, info.Reboot = true, "apt", len(plan), &now, needsReboot()
	return result(200, "ok", info)
}
func (p *provider) start(ctx context.Context, s State) (fleet.Response, error) {
	if !s.Enabled() {
		return result(501, "Package provider disabled", progress(s))
	}
	if !s.Ready(time.Now()) {
		return result(409, "Review and approve a fresh package plan locally", progress(s))
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if ctx.Err() != nil || p.audit.Output(1, "submitting locally approved plan") != nil {
		return result(500, "Cannot submit package plan", nil)
	}
	if p.launch(ctx, s.Job) != nil {
		p.audit.Print("submission unconfirmed")
		return result(500, "Cannot confirm launch. Check local status.", nil)
	}
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		current, err := p.member.Load()
		if err != nil || current.Job != s.Job {
			return result(409, "Package plan changed", nil)
		}
		if current.Phase != "idle" {
			p.audit.Print("worker claimed approval")
			return result(200, "ok", progress(current))
		}
		select {
		case <-ctx.Done():
			return result(504, "Check package status", nil)
		case <-tick.C:
		}
	}
}

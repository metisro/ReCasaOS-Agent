package docker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
)

const (
	MaxTargets      = 8
	composePath     = "/v2/app_management/compose/"
	statusPath      = composePath + "{id}/status"
	alias           = "docker."
	enginePath      = "http://docker/v1.44/containers/"
	maxInspectBytes = 1 << 20
)

// A Candidate is selected by position in a local snapshot. Only this package
// can populate its ID. Never resolve a name, prefix or label into permission.
type Candidate struct {
	id          string
	Name, State string
}

type target struct {
	candidate                    Candidate
	slot                         int
	busy, detailsBusy, statsBusy atomic.Bool
}

type controls struct {
	allowed map[string]*target
	audit   *log.Logger
	current func() bool
	revoked atomic.Bool
}

// Foreground consent ends with its process. Service consent must still
// match the complete startup selection. Never adopt new permissions here.
func (c *controls) approved() bool {
	if c == nil || c.revoked.Load() {
		return false
	}
	if c.current != nil && !c.current() {
		if !c.revoked.Swap(true) {
			c.audit.Print("Docker service approval unavailable or changed. Inventory only until restart.")
		}
		return false
	}
	return !c.revoked.Load()
}

func managed(labels map[string]string) bool {
	for key := range labels {
		key = strings.ToLower(key)
		if strings.HasPrefix(key, "com.docker.compose.") || strings.HasPrefix(key, "com.docker.swarm.") ||
			strings.HasPrefix(key, "com.docker.stack.") || strings.HasPrefix(key, "io.kubernetes.") {
			return true
		}
	}
	return false
}

func stable(state string) bool {
	return state == "running" || state == "created" || state == "exited"
}

func (p *Provider) Candidates(ctx context.Context) ([]Candidate, error) {
	rows, status, message := p.list(ctx)
	if status != http.StatusOK {
		return nil, errors.New(message)
	}
	var choices []Candidate
	for _, r := range rows {
		if !r.managed && stable(r.Status) {
			choices = append(choices, Candidate{id: r.Name, Name: r.Title.English, State: r.Status})
		}
	}
	return choices, nil
}

// WithControls produces a new provider. The existing inventory provider
// stays read-only even when validation of a later selection fails.
func (p *Provider) WithControls(ctx context.Context, choices []Candidate, audit io.Writer) (*Provider, error) {
	return p.buildControls(ctx, choices, audit, true)
}

// ApprovalKeys returns only previously approved IDs and canonical names, in slot order.
func (p *Provider) ApprovalKeys() []string {
	if p.controls == nil {
		return nil
	}
	keys := make([]string, len(p.controls.allowed))
	for id, t := range p.controls.allowed {
		keys[t.slot-1] = id + "/" + t.candidate.Name
	}
	return keys
}

// RestoreControls loads local approvals without requiring Docker at boot.
// Each remote operation still inspects the exact target before access.
func (p *Provider) RestoreControls(keys []string, audit io.Writer, current func() bool) (*Provider, error) {
	if current == nil {
		return nil, errors.New("missing Docker approval check")
	}
	var choices []Candidate
	for _, key := range keys {
		id, name, _ := strings.Cut(key, "/")
		choices = append(choices, Candidate{id: id, Name: name})
	}
	restored, err := p.buildControls(context.Background(), choices, audit, false)
	if err != nil {
		return nil, err
	}
	restored.controls.current = current
	return restored, nil
}

func (p *Provider) buildControls(ctx context.Context, choices []Candidate, audit io.Writer, verify bool) (*Provider, error) {
	invalid := errors.New("invalid or unavailable Docker selection")
	if audit == nil || len(choices) == 0 || len(choices) > MaxTargets || p.controls != nil {
		return nil, invalid
	}
	c := &controls{allowed: make(map[string]*target), audit: log.New(audit, "", log.Ldate|log.Ltime|log.LUTC)}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for i, v := range choices {
		if !containerID.MatchString(v.id) || !containerName.MatchString("/"+v.Name) || c.allowed[v.id] != nil {
			return nil, invalid
		}
		if verify {
			if _, code := p.inspect(ctx, v); code != 200 {
				return nil, invalid
			}
		}
		c.allowed[v.id] = &target{candidate: v, slot: i + 1}
	}
	return &Provider{transport: p.transport, controls: c}, nil
}

// The Fleet UI only renders lifecycle buttons for v2app. Keep the distinction
// visible and use an alias outside the Compose project grammar (spec §7.6).
func (c *controls) decorate(r *item) {
	t := c.allowed[r.Name]
	if t == nil || t.candidate.Name != r.Title.English || r.managed || !stable(r.Status) {
		return
	}
	r.Type = "v2app"
	r.Name = alias + r.Name
	r.Title.English = "Standalone Docker · " + r.Title.English
}

// Inspect contains sensitive Docker data. Decode only the authorization
// fields and never forward the body, a daemon error, or arbitrary labels.
func (p *Provider) inspect(ctx context.Context, v Candidate) (inspection, int) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, enginePath+v.id+"/json", nil)
	if err != nil {
		return inspection{}, 502
	}
	res, err := p.transport.RoundTrip(req)
	if err != nil {
		return inspection{}, 503
	}
	defer res.Body.Close()
	if res.StatusCode == 404 {
		return inspection{}, 404
	}
	if res.StatusCode != 200 || res.ContentLength > maxInspectBytes {
		return inspection{}, 502
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxInspectBytes+1))
	var current inspection
	if err != nil || len(data) > maxInspectBytes || json.Unmarshal(data, &current) != nil ||
		current.Config == nil || current.HostConfig.AutoRemove == nil {
		return inspection{}, 502
	}
	if current.ID != v.id || current.Name != "/"+v.Name || managed(current.Config.Labels) || *current.HostConfig.AutoRemove || !stable(current.State.Status) {
		return inspection{}, 409
	}
	return current, 200
}

func parseAction(r fleet.Request) string {
	if r.Method != http.MethodPut || r.Query != "" || len(r.Body) > 32 {
		return ""
	}
	media, params, err := mime.ParseMediaType(r.Headers["Content-Type"])
	if err != nil || media != "application/json" || (len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8"))) {
		return ""
	}
	switch string(r.Body) {
	case `"start"`:
		return "start"
	case `"stop"`:
		return "stop"
	case `"restart"`:
		return "restart"
	}
	return ""
}

func (p *Provider) status(ctx context.Context, r fleet.Request) (fleet.Response, error) {
	c := p.controls
	action := parseAction(r)
	slot := 0
	finish := func(code int, message string) (fleet.Response, error) {
		c.audit.Printf("docker action=%s slot=%d status=%d", action, slot, code)
		return response(code, message, nil)
	}
	if action == "" {
		action = "invalid"
		return finish(400, "Invalid standalone action")
	}
	path, ok := strings.CutPrefix(r.Path, composePath+alias)
	id, suffix := strings.CutSuffix(path, "/status")
	t := c.allowed[id]
	if !ok || !suffix || !containerID.MatchString(id) || t == nil || !c.approved() {
		return finish(403, "Target is not authorized")
	}
	slot = t.slot
	if !t.busy.CompareAndSwap(false, true) {
		return finish(409, "Container operation in progress")
	}
	defer t.busy.Store(false)
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	current, code := p.inspect(ctx, t.candidate)
	if code != 200 {
		return finish(code, "Cannot verify standalone container")
	}
	state := current.State.Status
	if action == "start" && state == "running" || action != "start" && state != "running" {
		return finish(409, "Action does not match current state")
	}

	// Build from the local full ID and the closed action set. No Fleet
	// query, body, header or URL is passed through. Never retry a write.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, enginePath+t.candidate.id+"/"+action, nil)
	if err != nil || ctx.Err() != nil {
		return finish(503, "Action cancelled")
	}
	if err := c.audit.Output(1, "docker action="+action+" slot="+strconv.Itoa(slot)+" submitting"); err != nil {
		return finish(503, "Action audit unavailable")
	}
	if !c.approved() {
		return finish(403, "Target is not authorized")
	}
	res, err := p.transport.RoundTrip(req)
	if err != nil {
		return finish(502, "Docker result uncertain. Refresh before retrying.")
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusNoContent:
		return finish(200, "Standalone Docker action completed")
	case http.StatusNotModified, http.StatusConflict:
		return finish(409, "Container state conflict")
	case http.StatusNotFound:
		return finish(404, "Container unavailable")
	default:
		return finish(502, "Docker action failed. Check container state.")
	}
}

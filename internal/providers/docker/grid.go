// Package docker supports inventory and separately authorized standalone
// actions. Possession of the Engine socket confers root-equivalent privileges.
package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/compat"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/security"
)

const (
	gridPath      = "/v2/app_management/web/appgrid"
	listURL       = "http://docker/v1.44/containers/json?all=1"
	maxListBytes  = 4 << 20
	maxContainers = 2048
	gridMessage   = "This data is for internal use ONLY - will not be supported for public use."
)

var (
	containerID    = regexp.MustCompile("^[0-9a-f]{64}$")
	containerName  = regexp.MustCompile("^/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}$")
	projectName    = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,254}$")
	errInvalidList = errors.New("invalid Docker inventory")
)

// New does no I/O. The socket and API target cannot be supplied by a
// Fleet request, environment variable or staging root.
func New() *Provider {
	return newProvider("/var/run/docker.sock")
}

type Provider struct {
	transport *http.Transport
	busy      atomic.Bool
	controls  *controls
}

func newProvider(socket string) *Provider {
	return &Provider{transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if !security.DockerSocket(socket) {
				return nil, errors.New("Docker socket unavailable or unsafe")
			}
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
		DisableCompression:     true,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 32 << 10,
	}}
}

func (p *Provider) Handlers() map[compat.Operation]compat.Handler {
	handlers := map[compat.Operation]compat.Handler{
		{Method: http.MethodGet, Path: gridPath}: compat.HandlerFunc(p.grid),
	}
	if p.controls != nil {
		handlers[compat.Operation{Method: http.MethodPut, Path: statusPath}] = compat.HandlerFunc(p.status)
		handlers[compat.Operation{Method: http.MethodGet, Path: detailsPath}] = compat.HandlerFunc(p.details)
		handlers[compat.Operation{Method: http.MethodGet, Path: detailsPath + "/stats"}] = compat.HandlerFunc(p.stats)
	}
	return handlers
}

type summary struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	State  string            `json:"State"`
	Labels map[string]string `json:"Labels"`
}

type title struct {
	English string `json:"en_us"`
}

// Only fields known to the pinned UI. Never marshal the Engine summary.
type item struct {
	Type    string `json:"app_type"`
	Name    string `json:"name"`
	Title   title  `json:"title"`
	Status  string `json:"status"`
	Project string `json:"compose_project,omitempty"`
	managed bool   // Also reject malformed or partial orchestration labels for controls.
}

func row(c summary) (item, error) {
	if !containerID.MatchString(c.ID) {
		return item{}, errInvalidList
	}
	var name string
	for _, n := range c.Names {
		// Network aliases may include an extra path component.
		if containerName.MatchString(n) {
			name = strings.TrimPrefix(n, "/")
			break
		}
	}
	if name == "" || c.State == "" {
		return item{}, errInvalidList
	}
	state := strings.ToLower(c.State)
	switch state {
	case "created", "running", "paused", "restarting", "removing", "exited", "dead":
	default:
		state = "unknown"
	}
	r := item{Type: "container", Name: c.ID, Title: title{name}, Status: state}
	r.managed = managed(c.Labels)
	if project := c.Labels["com.docker.compose.project"]; projectName.MatchString(project) {
		r.Project = project
	}
	return r, nil
}

func inventory(data []byte) ([]item, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if start, err := dec.Token(); err != nil || start != json.Delim('[') {
		return nil, errInvalidList
	}
	seen := make(map[string]item)
	rows := make([]item, 0)
	for n := 0; dec.More(); n++ {
		var c summary
		if n >= maxContainers || dec.Decode(&c) != nil {
			return nil, errInvalidList
		}
		r, err := row(c)
		if err != nil {
			return nil, err
		}
		if previous, found := seen[r.Name]; found {
			if previous != r {
				return nil, errInvalidList
			}
			continue
		}
		seen[r.Name] = r
		rows = append(rows, r)
	}
	if end, err := dec.Token(); err != nil || end != json.Delim(']') || dec.Decode(new(any)) != io.EOF {
		return nil, errInvalidList
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	return rows, nil
}

type envelope struct {
	Message string  `json:"message"`
	Data    *[]item `json:"data,omitempty"`
}

func response(status int, message string, data *[]item) (fleet.Response, error) {
	body, err := json.Marshal(envelope{Message: message, Data: data})
	return fleet.Response{Status: status, Headers: map[string]string{"Content-Type": "application/json"}, Body: body}, err
}

func (p *Provider) grid(ctx context.Context, r fleet.Request) (fleet.Response, error) {
	if r.Method != http.MethodGet || r.Path != gridPath || r.Query != "" || len(r.Body) != 0 {
		return response(http.StatusBadRequest, "Invalid inventory request", nil)
	}
	rows, status, message := p.list(ctx)
	if status != http.StatusOK {
		return response(status, message, nil)
	}
	if p.controls.approved() {
		for i := range rows {
			p.controls.decorate(&rows[i])
		}
	}
	return response(http.StatusOK, gridMessage, &rows)
}

func (p *Provider) list(ctx context.Context) ([]item, int, string) {
	if !p.busy.CompareAndSwap(false, true) {
		return nil, http.StatusServiceUnavailable, "Docker inventory busy"
	}
	defer p.busy.Store(false)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
	if err != nil {
		return nil, http.StatusInternalServerError, "Docker inventory unavailable"
	}
	// RoundTrip never follows redirects. Do not copy any Fleet headers.
	res, err := p.transport.RoundTrip(req)
	if err != nil {
		return nil, http.StatusServiceUnavailable, "Docker inventory unavailable"
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.ContentLength > maxListBytes {
		return nil, http.StatusBadGateway, "Docker inventory request failed"
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxListBytes+1))
	if err != nil || len(data) > maxListBytes {
		return nil, http.StatusBadGateway, "Incomplete or oversized Docker inventory"
	}
	rows, err := inventory(data)
	if err != nil {
		return nil, http.StatusBadGateway, "Invalid Docker inventory"
	}
	return rows, http.StatusOK, ""
}

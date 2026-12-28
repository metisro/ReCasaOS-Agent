// Package compat validates and dispatches Fleet relay requests to typed,
// in-process handlers. It never opens a management listener or proxies raw
// requests to another service.
package compat

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
)

const maxQueryBytes = 16 << 10

var (
	idPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	vmActions  = map[string]bool{"start": true, "shutdown": true, "reboot": true, "force-off": true}
	errGateway = errors.New("invalid compatibility gateway configuration")
)

type Handler interface {
	Handle(context.Context, fleet.Request) (fleet.Response, error)
}

type HandlerFunc func(context.Context, fleet.Request) (fleet.Response, error)

func (handler HandlerFunc) Handle(ctx context.Context, request fleet.Request) (fleet.Response, error) {
	return handler(ctx, request)
}

type Gateway struct {
	maxBody  int
	handlers map[Operation]Handler
}

// New builds a handler over the exact target-release route allowlist. Handler
// registrations may only name an allowlisted method and path pattern.
func New(maxBodyBytes int, handlers map[Operation]Handler) (*Gateway, error) {
	if maxBodyBytes < 1 || maxBodyBytes > 4<<20 {
		return nil, errGateway
	}
	registered := make(map[Operation]Handler, len(handlers))
	for operation, handler := range handlers {
		if !knownOperation(operation) || handler == nil {
			return nil, errGateway
		}
		registered[operation] = handler
	}
	return &Gateway{maxBody: maxBodyBytes, handlers: registered}, nil
}

func knownOperation(operation Operation) bool {
	for _, rule := range releaseRoutes {
		if rule.Operation == operation {
			return true
		}
	}
	return false
}

func pathSafe(path string) bool {
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#%\\") || !utf8.ValidString(path) {
		return false
	}
	for _, r := range path {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	for _, segment := range strings.Split(path[1:], "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func matchPath(pattern, path string) bool {
	patternParts := strings.Split(pattern[1:], "/")
	pathParts := strings.Split(path[1:], "/")
	if len(patternParts) != len(pathParts) {
		return false
	}
	for i, expected := range patternParts {
		actual := pathParts[i]
		switch expected {
		case "{id}":
			if !idPattern.MatchString(actual) {
				return false
			}
		case "{action}":
			if !vmActions[actual] {
				return false
			}
		default:
			if actual != expected {
				return false
			}
		}
	}
	return true
}

func findRule(method, path string) (routeRule, bool) {
	if !pathSafe(path) {
		return routeRule{}, false
	}
	for _, rule := range releaseRoutes {
		if method == rule.Method && matchPath(rule.Path, path) {
			return rule, true
		}
	}
	return routeRule{}, false
}

// IsSlow reports the release timeout class for a valid allowlisted request.
// It can be assigned directly to fleet.DispatchOptions.Slow.
func (g *Gateway) IsSlow(request fleet.Request) bool {
	rule, ok := findRule(request.Method, request.Path)
	return ok && rule.timeout > time.Minute
}

func jsonResponse(status int, message string, maxBody int) fleet.Response {
	body, _ := json.Marshal(struct {
		Message string `json:"message"`
	}{message})
	if len(body) > maxBody {
		body = nil
	}
	return fleet.Response{
		Status:  status,
		Headers: map[string]string{"Content-Type": "application/json"},
		Body:    body,
	}
}

func safeQueryText(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) < 0
}

func cleanQuery(raw string) (string, error) {
	if len(raw) > maxQueryBytes || strings.HasPrefix(raw, "?") || strings.ContainsAny(raw, "#\r\n\x00") {
		return "", errGateway
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", errGateway
		}
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", errGateway
	}
	// Validate the decoded query as well as the raw representation.
	for key, items := range values {
		if !safeQueryText(key) {
			return "", errGateway
		}
		for _, item := range items {
			if !safeQueryText(item) {
				return "", errGateway
			}
		}
	}
	values.Del("token")
	return values.Encode(), nil
}

func cleanHeaders(input map[string]string) (map[string]string, error) {
	if len(input) > 2 {
		return nil, errGateway
	}
	cleaned := make(map[string]string, len(input))
	for key, value := range input {
		canonical := ""
		switch strings.ToLower(key) {
		case "accept":
			canonical = "Accept"
		case "content-type":
			canonical = "Content-Type"
		default:
			return nil, errGateway
		}
		if _, exists := cleaned[canonical]; exists || len(value) == 0 || len(value) > 4096 || !utf8.ValidString(value) {
			return nil, errGateway
		}
		for _, r := range value {
			if r < 0x20 || r == 0x7f {
				return nil, errGateway
			}
		}
		if canonical == "Content-Type" {
			if _, _, err := mime.ParseMediaType(value); err != nil {
				return nil, errGateway
			}
		}
		if canonical == "Accept" {
			for _, media := range strings.Split(value, ",") {
				if _, _, err := mime.ParseMediaType(strings.TrimSpace(media)); err != nil {
					return nil, errGateway
				}
			}
		}
		cleaned[canonical] = value
	}
	return cleaned, nil
}

func cleanRequest(request fleet.Request, maxBody int) (fleet.Request, routeRule, fleet.Response, bool) {
	if request.Type != "req" || request.Op != "" || len(request.ID) != 16 || len(request.Body) > maxBody {
		if len(request.Body) > maxBody {
			return fleet.Request{}, routeRule{}, jsonResponse(http.StatusRequestEntityTooLarge, "Fleet request body too large", maxBody), false
		}
		return fleet.Request{}, routeRule{}, jsonResponse(http.StatusBadRequest, "invalid Fleet request", maxBody), false
	}
	for _, c := range request.ID {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return fleet.Request{}, routeRule{}, jsonResponse(http.StatusBadRequest, "invalid Fleet request", maxBody), false
		}
	}
	rule, ok := findRule(request.Method, request.Path)
	if !ok {
		return fleet.Request{}, routeRule{}, jsonResponse(http.StatusForbidden, "route is not allowed", maxBody), false
	}
	query, err := cleanQuery(request.Query)
	if err != nil {
		return fleet.Request{}, routeRule{}, jsonResponse(http.StatusBadRequest, "invalid Fleet query", maxBody), false
	}
	headers, err := cleanHeaders(request.Headers)
	if err != nil {
		return fleet.Request{}, routeRule{}, jsonResponse(http.StatusBadRequest, "invalid Fleet headers", maxBody), false
	}
	request.Query = query
	request.Headers = headers
	return request, rule, fleet.Response{}, true
}

// Handle validates and dispatches one Fleet request. Fleet treats an absent
// VM module specially. Other unregistered operations remain unsupported.
func (g *Gateway) Handle(ctx context.Context, request fleet.Request) (fleet.Response, error) {
	cleaned, rule, rejected, ok := cleanRequest(request, g.maxBody)
	if !ok {
		return rejected, nil
	}
	handler := g.handlers[rule.Operation]
	if handler == nil {
		if rule.Method == http.MethodGet && rule.Path == "/v2/virt_management/vms" {
			return jsonResponse(http.StatusNotFound, "VM provider unavailable", g.maxBody), nil
		}
		return jsonResponse(http.StatusNotImplemented, "Fleet operation is not implemented", g.maxBody), nil
	}
	result, err := handler.Handle(ctx, cleaned)
	if err != nil {
		return jsonResponse(http.StatusInternalServerError, "Fleet operation failed", g.maxBody), nil
	}
	if result.Status < 100 || result.Status > 599 || len(result.Body) > g.maxBody {
		return jsonResponse(http.StatusBadGateway, "invalid Fleet handler response", g.maxBody), nil
	}
	if result.Headers == nil {
		result.Headers = map[string]string{"Content-Type": "application/octet-stream"}
	}
	contentTypes := 0
	for key, value := range result.Headers {
		if !strings.EqualFold(key, "Content-Type") || len(value) > 4096 || strings.ContainsAny(value, "\r\n") {
			return jsonResponse(http.StatusBadGateway, "invalid Fleet handler response", g.maxBody), nil
		}
		contentTypes++
		if _, _, err := mime.ParseMediaType(value); err != nil {
			return jsonResponse(http.StatusBadGateway, "invalid Fleet handler response", g.maxBody), nil
		}
	}
	if contentTypes > 1 {
		return jsonResponse(http.StatusBadGateway, "invalid Fleet handler response", g.maxBody), nil
	}
	if len(result.Headers) == 0 {
		result.Headers = map[string]string{"Content-Type": "application/octet-stream"}
	}
	return result, nil
}

// TargetTimeout returns the release's request deadline for a valid route.
func (g *Gateway) TargetTimeout(request fleet.Request) (time.Duration, bool) {
	rule, ok := findRule(request.Method, request.Path)
	return rule.timeout, ok
}

package fleet

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	maxBody    = 4 << 20
	maxMessage = maxBody/3*4 + 65536
)

var (
	ErrFrame  = errors.New("invalid Fleet frame")
	requestID = regexp.MustCompile("^[0-9a-f]{16}$")
)

// Separate outgoing types prevent advertising unsupported capabilities.
type hello struct {
	Type     string `json:"t"`
	Hostname string `json:"hostname,omitempty"`
	Version  string `json:"version,omitempty"`
}

func label(s string) string {
	if len(s) > 255 {
		s = s[:255]
	}
	return strings.ToValidUTF8(s, "")
}

// RequestBody decodes only Fleet's padded Base64 string representation.
// It is exported so in-process handlers can inspect the decoded bytes.
type RequestBody []byte

func (b *RequestBody) UnmarshalJSON(data []byte) error {
	var encoded string
	if len(data) == 0 || data[0] != '"' || json.Unmarshal(data, &encoded) != nil ||
		len(encoded) > base64.StdEncoding.EncodedLen(maxBody) || strings.ContainsAny(encoded, "\r\n") {
		return ErrFrame
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) > maxBody {
		return ErrFrame
	}
	*b = decoded
	return nil
}

// Request contains untrusted input. Only req messages reach the dispatcher.
type Request struct {
	Type    string            `json:"t"`
	ID      string            `json:"id,omitempty"`
	Method  string            `json:"method,omitempty"`
	Path    string            `json:"path,omitempty"`
	Query   string            `json:"query,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    RequestBody       `json:"body,omitempty"`
	Op      string            `json:"op,omitempty"`
}

type response struct {
	Type    string            `json:"t"`
	ID      string            `json:"id,omitempty"`
	Status  int               `json:"status,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    []byte            `json:"body,omitempty"`
}

// Response is the HTTP-like result returned for a relayed Fleet request.
// The tunnel supplies the Fleet frame type and correlation ID.
type Response struct {
	Status  int
	Headers map[string]string
	Body    []byte
}

// Decode the release's exact field names once. Go's normal struct decoder
// accepts case aliases and overwrites duplicate fields. Never dispatch an
// ambiguous method, path, body or header, even if its final value is valid.
func decodeRequest(data []byte) (Request, error) {
	if len(data) > maxMessage || !utf8.Valid(data) {
		return Request{}, ErrFrame
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return Request{}, ErrFrame
	}
	var r Request
	seen := make(map[string]bool, 8)
	for d.More() {
		key, err := stringToken(d)
		if err != nil || seen[key] {
			return Request{}, ErrFrame
		}
		seen[key] = true
		switch key {
		case "t":
			r.Type, err = stringToken(d)
		case "id":
			r.ID, err = stringToken(d)
		case "method":
			r.Method, err = stringToken(d)
		case "path":
			r.Path, err = stringToken(d)
		case "query":
			r.Query, err = stringToken(d)
		case "op":
			r.Op, err = stringToken(d)
		case "body":
			err = d.Decode(&r.Body)
		case "headers":
			r.Headers, err = frameHeaders(d)
		default:
			return Request{}, ErrFrame
		}
		if err != nil {
			return Request{}, ErrFrame
		}
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') {
		return Request{}, ErrFrame
	}
	if _, err := d.Token(); err != io.EOF || !requestID.MatchString(r.ID) {
		return Request{}, ErrFrame
	}
	switch r.Type {
	case "req":
		if seen["op"] || r.Method == "" || r.Path == "" {
			return Request{}, ErrFrame
		}
	case "ctl":
		if r.Op == "" || seen["method"] || seen["path"] || seen["query"] || seen["headers"] {
			return Request{}, ErrFrame
		}
	default:
		return Request{}, ErrFrame
	}
	return r, nil
}

func stringToken(d *json.Decoder) (string, error) {
	token, err := d.Token()
	s, ok := token.(string)
	if err != nil || !ok || len(s) > 16<<10 {
		return "", ErrFrame
	}
	return s, nil
}

func frameHeaders(d *json.Decoder) (map[string]string, error) {
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, ErrFrame
	}
	headers := make(map[string]string, 2)
	for d.More() {
		if len(headers) >= 2 {
			return nil, ErrFrame
		}
		name, err := stringToken(d)
		if err != nil {
			return nil, ErrFrame
		}
		for previous := range headers {
			if strings.EqualFold(name, previous) {
				return nil, ErrFrame
			}
		}
		value, err := stringToken(d)
		if err != nil {
			return nil, ErrFrame
		}
		headers[name] = value
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') {
		return nil, ErrFrame
	}
	return headers, nil
}

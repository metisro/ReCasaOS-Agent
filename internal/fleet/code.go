package fleet

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/security"
)

// Local allocation limit, checked before Base64 decoding.
const maxCodeBytes = 16 << 10

var (
	ErrInvalidCode    = errors.New("invalid Fleet enrollment code")
	ErrUnsafeIdentity = errors.New("enrollment identity does not meet local requirements")
	joinKeyShape      = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]{15,255}$")
	fleetIDShape      = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
)

// Code holds a parsed, untrusted enrollment. Only ForEnrollment releases
// its contents. The one-time relay key stays outside the reusable identity.
type Code struct {
	identity config.Identity
	joinKey  security.Secret
}

func (Code) Format(w fmt.State, _ rune) { _, _ = w.Write([]byte("[redacted enrollment code]")) }
func (Code) LogValue() slog.Value       { return slog.StringValue("[redacted enrollment code]") }

// ForEnrollment applies the agent's stricter address and credential rules.
// A relay without a join key can indicate rotation. The caller must check
// network membership separately before using a relay identity.
func (c Code) ForEnrollment() (config.Identity, security.Secret, error) {
	if !c.identity.Valid() {
		return config.Identity{}, security.Secret{}, ErrUnsafeIdentity
	}
	return c.identity, c.joinKey, nil
}

// ParseCode follows v0.5.352 pkg/fleet/code.go within the local size limit.
// Keep Go's RawURLEncoding and JSON struct semantics, including unknown fields.
// Never propagate decoder or URL errors, which may contain credential data.
func ParseCode(s string) (Code, error) {
	if len(s) > maxCodeBytes {
		return Code{}, ErrInvalidCode
	}
	data, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return Code{}, ErrInvalidCode
	}
	var wire struct {
		MasterURL string `json:"u"`
		BoxID     string `json:"b"`
		Key       string `json:"k"`
		Pin       string `json:"f"`
		Relay     string `json:"r"`
		JoinKey   string `json:"j"`
		Fleet     string `json:"n"`
		Gen       int    `json:"g"`
	}
	if json.Unmarshal(data, &wire) != nil || wire.BoxID == "" || wire.Key == "" || !validCodeURL(wire.MasterURL) {
		return Code{}, ErrInvalidCode
	}
	if wire.Pin != "" {
		if pin, err := hex.DecodeString(wire.Pin); err != nil || len(pin) != 32 {
			return Code{}, ErrInvalidCode
		}
	}
	if wire.Gen < 0 || wire.Gen > 1<<30 ||
		(wire.Relay != "" && !validCodeURL(wire.Relay)) ||
		(wire.JoinKey != "" && (wire.Relay == "" || !joinKeyShape.MatchString(wire.JoinKey))) ||
		(wire.Fleet != "" && (wire.Relay == "" || !fleetIDShape.MatchString(wire.Fleet))) {
		return Code{}, ErrInvalidCode
	}
	return Code{
		identity: config.Identity{
			MasterURL:         wire.MasterURL,
			BoxID:             wire.BoxID,
			Key:               security.NewSecret(wire.Key),
			CertificateSHA256: security.NewSecret(wire.Pin),
			RelayURL:          wire.Relay,
			FleetID:           wire.Fleet,
			Generation:        wire.Gen,
		},
		joinKey: security.NewSecret(wire.JoinKey),
	}, nil
}

// validCodeURL reproduces the upstream parser's HTTP test exceptions.
// These exceptions never authorize a connection or persistence.
func validCodeURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		ip := net.ParseIP(host)
		return host == "localhost" || ip.IsLoopback() || ip.IsUnspecified()
	}
	return false
}

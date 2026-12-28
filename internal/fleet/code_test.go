package fleet

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/security"
)

type fixture struct {
	Name    string
	ParseOK bool `json:"parse_ok"`
	Code    string
	Decoded struct {
		U, B, K, F, R, J, N string
		G                   int
	}
}

func fixtures(t testing.TB) []fixture {
	t.Helper()
	data, err := os.ReadFile("../../testdata/fleet/enrollment.json")
	var cases []fixture
	if err != nil || json.Unmarshal(data, &cases) != nil || len(cases) != 25 {
		t.Fatal("cannot load the 25 pinned enrollment fixtures")
	}
	return cases
}

func TestEnrollmentFixtures(t *testing.T) {
	for _, tc := range fixtures(t) {
		t.Run(tc.Name, func(t *testing.T) {
			c, err := ParseCode(tc.Code)
			if !tc.ParseOK {
				if c != (Code{}) || err != ErrInvalidCode {
					t.Fatal("expected a safe rejection")
				}
				return
			}
			if err != nil {
				t.Fatal("valid code rejected")
			}
			d := tc.Decoded
			id := c.identity
			if id.MasterURL != d.U || id.BoxID != d.B || id.Key.Reveal() != d.K ||
				id.CertificateSHA256.Reveal() != d.F || id.RelayURL != d.R || c.joinKey.Reveal() != d.J ||
				id.FleetID != d.N || id.Generation != d.G {
				t.Fatal("decoded fields differ from golden values")
			}
			checkEnrollment(t, c, tc.Name != "loopback-test")
		})
	}
}

func checkEnrollment(t *testing.T, c Code, allowed bool) {
	t.Helper()
	id, join, err := c.ForEnrollment()
	if allowed {
		if err != nil || id != c.identity || join != c.joinKey {
			t.Fatal("incorrect enrollment result")
		}
	} else if err != ErrUnsafeIdentity || id != (config.Identity{}) || join != (security.Secret{}) {
		t.Fatal("unsafe identity did not fail closed")
	}
}

func encodeJSON(t testing.TB, fields map[string]any) string {
	t.Helper()
	data, err := json.Marshal(fields)
	if err != nil {
		t.Fatal("cannot encode test data")
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

func sample() map[string]any {
	return map[string]any{
		"u": "https://master.example.invalid/prefix/",
		"b": strings.Repeat("a", 16),
		"k": strings.Repeat("b", 64),
		"f": strings.Repeat("C", 64),
		"r": "https://relay.example.invalid",
		"j": "synthetic_join-key",
		"n": "F",
		"g": 1,
	}
}

func TestCodeBoundaries(t *testing.T) {
	for _, tc := range []struct {
		field         string
		value         any
		parse, enroll bool
	}{
		{"u", "http://LOCALHOST.:8080", true, false},
		{"u", "http://127.1.2.3", true, false},
		{"u", "http://[::1]", true, false},
		{"u", "http://0.0.0.0", true, false},
		{"r", "http://[::]", true, false},
		{"r", "https://[::]", true, false},
		{"u", "https://host/../admin", true, false},
		{"u", "https://host:65536", true, false},
		{"u", "https://host?", false, false},
		{"u", "https:///path", false, false},
		{"u", "wss://host", false, false},
		{"u", "http://localhost.example.invalid", false, false},
		{"r", "https://user@host", false, false},
		{"r", "https://host/%zz", false, false},
		{"b", "", false, false},
		{"b", "x/y", true, false},
		{"k", "", false, false},
		{"k", "x\r\nunsafe", true, false},
		{"f", strings.Repeat("0", 62), false, false},
		{"f", strings.Repeat("G", 64), false, false},
		{"f", strings.Repeat("F", 64), true, true},
		{"j", strings.Repeat("a", 15), false, false},
		{"j", strings.Repeat("a", 16), true, true},
		{"j", strings.Repeat("a", 256), true, true},
		{"j", strings.Repeat("a", 257), false, false},
		{"j", "-invalid-leading-hyphen", false, false},
		{"j", "file:/invalid-join-key", false, false},
		{"n", strings.Repeat("a", 64), true, true},
		{"n", strings.Repeat("a", 65), false, false},
		{"n", "_bad", false, false},
		{"g", 1.5, false, false},
		{"unknown", true, true, true},
	} {
		t.Run(tc.field, func(t *testing.T) {
			fields := sample()
			fields[tc.field] = tc.value
			c, err := ParseCode(encodeJSON(t, fields))
			if !tc.parse {
				if c != (Code{}) || err != ErrInvalidCode {
					t.Fatal("expected a safe rejection")
				}
				return
			}
			if err != nil {
				t.Fatal("unexpected parse failure")
			}
			checkEnrollment(t, c, tc.enroll)
		})
	}
	fields := sample()
	for _, k := range []string{"r", "n", "j"} {
		delete(fields, k)
	}
	c, err := ParseCode(encodeJSON(t, fields))
	if err != nil || c.identity.Generation != 1 {
		t.Fatal("generation without relay should parse")
	}
	checkEnrollment(t, c, true)
}

func TestEncoding(t *testing.T) {
	s := encodeJSON(t, sample())
	// RawURLEncoding ignores CR/LF but does not trim other whitespace.
	wrapped := s[:4] + "\r\n" + s[4:]
	if _, err := ParseCode(wrapped); err != nil {
		t.Fatal("line break rejected")
	}
	bound := s + strings.Repeat("\n", maxCodeBytes-len(s))
	if _, err := ParseCode(bound); err != nil {
		t.Fatal("code at limit rejected")
	}
	for _, bad := range []string{" " + s, s + " ", bound + "\n"} {
		if c, err := ParseCode(bad); err != ErrInvalidCode || c != (Code{}) {
			t.Fatal("invalid input accepted")
		}
	}
}

func TestCodeRedaction(t *testing.T) {
	fields := sample()
	s := encodeJSON(t, fields)
	c, err := ParseCode(s)
	if err != nil {
		t.Fatal("sample rejected")
	}
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("test", "code", c)
	data, err := json.Marshal(c)
	if err != nil || string(data) != "{}" {
		t.Fatal("code must have no JSON fields")
	}
	output := fmt.Sprintf("%v %+v %#v %q %s", c, c, c, c, log.String())
	for _, k := range []string{"u", "b", "k", "f", "r", "j"} {
		if strings.Contains(output, fields[k].(string)) || strings.Contains(output, s) {
			t.Fatal("enrollment data exposed")
		}
	}
	fields["u"] = "https://" + fields["k"].(string) + "%zz"
	if got, err := ParseCode(encodeJSON(t, fields)); err != ErrInvalidCode || got != (Code{}) {
		t.Fatal("malformed URL must return a fixed error and no data")
	}
}

func FuzzParseCode(f *testing.F) {
	for _, tc := range fixtures(f) {
		f.Add(tc.Code)
		if data, err := base64.RawURLEncoding.DecodeString(tc.Code); err == nil {
			f.Add(string(data))
		}
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > maxCodeBytes+1 {
			return
		}
		// Exercise both the transport encoding and the inner JSON decoder.
		for _, raw := range []string{s, base64.RawURLEncoding.EncodeToString([]byte(s))} {
			c, err := ParseCode(raw)
			if err != nil {
				if err != ErrInvalidCode || c != (Code{}) {
					t.Fatal("unsafe parse failure")
				}
				continue
			}
			checkEnrollment(t, c, c.identity.Valid())
		}
	})
}

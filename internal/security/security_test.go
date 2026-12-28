package security

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestAddress(t *testing.T) {
	for _, s := range []string{
		"https://box",
		"https://box.example.invalid:443/",
		"https://192.0.2.1:8443/prefix/",
		"https://[2001:db8::1]/a/b",
		"https://arm-1.local",
	} {
		if !ValidAddress(s) {
			t.Errorf("valid address refused: %q", s)
		}
	}
	for _, s := range []string{
		"",
		"http://localhost",
		"http://127.0.0.1",
		"http://box",
		"wss://box",
		"https://",
		"https:///a",
		"https://user:pass@box",
		"https://box?",
		"https://box#",
		"https://box?token=x",
		"https://box/a#b",
		"https://box/%2e",
		"https://box/..",
		"https://box/./x",
		"https://box//x",
		"https://box:65536",
		"https://box:",
		"https://box:0",
		"https://box:abc",
		"https://[]",
		"https://[bad]",
		"https://0.0.0.0",
		"https://[::]",
		"https://[ff02::1]",
		"https://bad..host",
		"https://bad_host",
		"https://-bad",
		"https://a\\b",
		"https://host/\nnext",
		"https://box/a b",
		"https://box/" + strings.Repeat("x", 2048),
	} {
		if ValidAddress(s) {
			t.Errorf("unsafe address accepted: %q", s)
		}
	}
}

func TestSecret(t *testing.T) {
	const value = "SYNTHETIC-PRIVATE"
	s := NewSecret(value)
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("example", "s", s)
	fmt.Fprintf(&log, "%v %+v %#v %s %q %x", s, s, s, s, s, s)
	if err := json.NewEncoder(&log).Encode(s); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log.String(), value) || !strings.Contains(log.String(), "[redacted]") || s.Reveal() != value {
		t.Fatal("secret handling failed")
	}
}

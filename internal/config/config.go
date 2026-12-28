package config

import (
	_ "embed"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/security"
)

//go:embed default.yaml
var defaultYAML []byte

const maxFileSize = 16 << 10

type Config struct {
	MasterURL      string
	LogLevel       string
	SystemEnabled  bool
	DockerEnabled  bool
	DialTimeout    time.Duration
	RequestTimeout time.Duration
	SlowTimeout    time.Duration
	MaxInFlight    int
	MaxBodyBytes   int
}

var errConfig = errors.New("invalid or oversized agent configuration")

// Parse accepts a single flat YAML mapping of explicitly supported scalars.
// Do not pass an underlying parser error or user-provided key to the caller.
func Parse(data []byte) (Config, error) {
	if len(data) > maxFileSize || !utf8.Valid(data) {
		return Config{}, errConfig
	}
	c := Config{
		LogLevel:       "info",
		SystemEnabled:  true,
		DialTimeout:    15 * time.Second,
		RequestTimeout: time.Minute,
		SlowTimeout:    5 * time.Minute,
		MaxInFlight:    16,
		MaxBodyBytes:   4 << 20,
	}
	seen := make(map[string]bool)
	for i, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		bad := func() (Config, error) { return Config{}, fmt.Errorf("%w at line %d", errConfig, i+1) }
		if strings.IndexFunc(line, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
			return bad()
		}
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimLeft(line, " "), "#") {
			continue
		}
		line, _, _ = strings.Cut(line, " #")
		key, raw, ok := strings.Cut(line, ": ")
		if !ok || seen[key] {
			return bad()
		}
		seen[key] = true
		value := strings.Trim(raw, " ")
		switch key {
		case "master_url", "log_level":
			if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
				value = value[1 : len(value)-1]
			} else if value == "" {
				return bad()
			}
			if key == "master_url" {
				if value != "" && !security.ValidAddress(value) {
					return bad()
				}
				c.MasterURL = value
			} else {
				switch value {
				case "debug", "info", "warn", "error":
					c.LogLevel = value
				default:
					return bad()
				}
			}
		case "system_enabled", "docker_enabled":
			if value != "true" && value != "false" {
				return bad()
			}
			if key == "system_enabled" {
				c.SystemEnabled = value == "true"
			} else {
				c.DockerEnabled = value == "true"
			}
		case "storage_enabled", "updates_enabled":
			// Disabled until each provider has been reviewed and implemented.
			if value != "false" {
				return bad()
			}
		case "dial_timeout_seconds", "request_timeout_seconds", "slow_timeout_seconds", "max_in_flight", "max_body_bytes":
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 || strconv.Itoa(n) != value {
				return bad()
			}
			switch key {
			case "dial_timeout_seconds":
				if n > 15 {
					return bad()
				}
				c.DialTimeout = time.Duration(n) * time.Second
			case "request_timeout_seconds":
				if n > 60 {
					return bad()
				}
				c.RequestTimeout = time.Duration(n) * time.Second
			case "slow_timeout_seconds":
				if n > 300 {
					return bad()
				}
				c.SlowTimeout = time.Duration(n) * time.Second
			case "max_in_flight":
				if n > 16 {
					return bad()
				}
				c.MaxInFlight = n
			case "max_body_bytes":
				if n > 4<<20 {
					return bad()
				}
				c.MaxBodyBytes = n
			}
		default:
			return bad()
		}
	}
	if len(seen) == 0 || c.SlowTimeout < c.RequestTimeout {
		return Config{}, errConfig
	}
	return c, nil
}

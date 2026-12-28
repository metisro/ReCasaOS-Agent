package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDefaultAndCustomConfig(t *testing.T) {
	c, err := Parse(defaultYAML)
	if err != nil ||
		c.MasterURL != "" ||
		c.LogLevel != "info" ||
		!c.SystemEnabled ||
		c.DockerEnabled ||
		c.DialTimeout != 15*time.Second ||
		c.RequestTimeout != time.Minute ||
		c.SlowTimeout != 5*time.Minute ||
		c.MaxInFlight != 16 ||
		c.MaxBodyBytes != 4<<20 {
		t.Fatal("unsafe defaults")
	}
	partial, err := Parse([]byte("log_level: info"))
	if err != nil || partial != c {
		t.Fatal("partial settings must inherit safe defaults")
	}
	c, err = Parse([]byte("# example\r\n" +
		"master_url: 'https://box.local:8443/prefix' # local\r\n" +
		"log_level: \"warn\"\n" +
		"system_enabled: false\n" +
		"docker_enabled: true\n" +
		"dial_timeout_seconds: 4\n" +
		"request_timeout_seconds: 12\n" +
		"slow_timeout_seconds: 20\n" +
		"max_in_flight: 2\n" +
		"max_body_bytes: 4096\n"))
	if err != nil ||
		c.MasterURL != "https://box.local:8443/prefix" ||
		c.LogLevel != "warn" ||
		c.SystemEnabled ||
		!c.DockerEnabled ||
		c.DialTimeout != 4*time.Second ||
		c.RequestTimeout != 12*time.Second ||
		c.SlowTimeout != 20*time.Second ||
		c.MaxInFlight != 2 ||
		c.MaxBodyBytes != 4096 {
		t.Fatalf("custom values failed: %v", err)
	}
}

func TestConfigRejectsUnsafeInput(t *testing.T) {
	for _, s := range []string{
		"",
		"# empty",
		"\xff",
		"log_level: debug\x00",
		"log_level: debug\nlog_level: info",
		"log_level: noisy",
		"log_level: *alias",
		"---\nlog_level: warn",
		"system_enabled: yes",
		"system_enabled: null",
		"system_enabled: 'false'",
		"docker_enabled: 1",
		"docker_enabled: 'true'",
		"docker_enabled: false\ndocker_enabled: true",
		"storage_enabled: true",
		"updates_enabled: true",
		"max_in_flight: 0",
		"max_in_flight: 17",
		"max_in_flight: 02",
		"max_body_bytes: 4194305",
		"max_body_bytes: -2",
		"dial_timeout_seconds: 16",
		"request_timeout_seconds: 61",
		"slow_timeout_seconds: 301",
		"slow_timeout_seconds: 59",
		"slow_timeout_seconds: 18446744073709551616",
		"master_url: ",
		"master_url: http://box",
		"master_url: https://PRIVATE@box",
		"member_key: PRIVATE",
		"PRIVATE: x",
		"log_level: PRIVATE",
		"max_in_flight: PRIVATE",
		"master_url: https://box?token=PRIVATE", strings.Repeat("#", maxFileSize+1),
	} {
		c, err := Parse([]byte(s))
		if !errors.Is(err, errConfig) || c != (Config{}) || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("unsafe or malformed config was accepted or disclosed")
		}
	}
}

// Package buildinfo identifies the agent independently of the master's release.
package buildinfo

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var release string

func Version() string { return strings.TrimSpace(release) }

func Label() string { return "ReCasaOS-Agent " + Version() }

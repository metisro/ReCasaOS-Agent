package security

import (
	"fmt"
	"log/slog"
)

// Secret requires an explicit Reveal at the persistence or transport boundary.
// It has no exported data for reflection-based serializers.
type Secret struct{ value string }

func NewSecret(value string) Secret       { return Secret{value: value} }
func (s Secret) Reveal() string           { return s.value }
func (Secret) Format(w fmt.State, _ rune) { _, _ = w.Write([]byte("[redacted]")) }
func (Secret) LogValue() slog.Value       { return slog.StringValue("[redacted]") }

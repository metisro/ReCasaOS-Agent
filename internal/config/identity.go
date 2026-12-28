package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/security"
)

// Identity contains reusable member state only. The enrollment code and
// one-time network join key have no representation here.
type Identity struct {
	MasterURL         string
	BoxID             string
	Key               security.Secret
	CertificateSHA256 security.Secret
	RelayURL          string
	FleetID           string
	Generation        int
}

func (Identity) Format(w fmt.State, _ rune) { _, _ = w.Write([]byte("[redacted identity]")) }
func (Identity) LogValue() slog.Value       { return slog.StringValue("[redacted identity]") }

var (
	ErrCorrupt        = errors.New("invalid or corrupt identity file, preserve it for recovery")
	ErrMasterMismatch = errors.New("configured address does not match enrolled master")
	errIdentity       = errors.New("invalid member identity")
	boxID             = regexp.MustCompile("^[0-9a-f]{16}$")
	memberKey         = regexp.MustCompile("^[0-9a-f]{64}$")
	pin               = regexp.MustCompile("^[0-9a-fA-F]{64}$")
	fleetID           = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
)

// Valid reports whether the identity meets local production and storage rules.
func (id Identity) Valid() bool {
	fp := id.CertificateSHA256.Reveal()
	return security.ValidAddress(id.MasterURL) && boxID.MatchString(id.BoxID) &&
		memberKey.MatchString(id.Key.Reveal()) && (fp == "" || pin.MatchString(fp)) &&
		(id.RelayURL == "" || security.ValidAddress(id.RelayURL)) &&
		(id.FleetID == "" || id.RelayURL != "" && fleetID.MatchString(id.FleetID)) &&
		id.Generation >= 0 && id.Generation <= 1<<30
}

// diskRecord is private to the codec. The checksum detects accidental
// corruption, including changes that still have valid JSON and field shapes.
type diskRecord struct {
	Version    int    `json:"version"`
	MasterURL  string `json:"master_url"`
	BoxID      string `json:"box_id"`
	Key        string `json:"member_key"`
	Pin        string `json:"certificate_sha256,omitempty"`
	RelayURL   string `json:"relay_url,omitempty"`
	FleetID    string `json:"fleet_id,omitempty"`
	Generation int    `json:"generation,omitempty"`
	Checksum   string `json:"checksum,omitempty"`
}

func encode(id Identity) ([]byte, error) {
	if !id.Valid() {
		return nil, errIdentity
	}
	r := diskRecord{
		Version:    1,
		MasterURL:  id.MasterURL,
		BoxID:      id.BoxID,
		Key:        id.Key.Reveal(),
		Pin:        id.CertificateSHA256.Reveal(),
		RelayURL:   id.RelayURL,
		FleetID:    id.FleetID,
		Generation: id.Generation,
	}
	data, err := json.Marshal(r)
	if err != nil {
		return nil, errIdentity
	}
	sum := sha256.Sum256(data)
	r.Checksum = hex.EncodeToString(sum[:])
	return json.Marshal(r)
}

func decode(data []byte) (Identity, error) {
	var r diskRecord
	if json.Unmarshal(data, &r) != nil || r.Version != 1 {
		return Identity{}, ErrCorrupt
	}
	id := Identity{
		MasterURL:         r.MasterURL,
		BoxID:             r.BoxID,
		Key:               security.NewSecret(r.Key),
		CertificateSHA256: security.NewSecret(r.Pin),
		RelayURL:          r.RelayURL,
		FleetID:           r.FleetID,
		Generation:        r.Generation,
	}
	// Reject unexpected, duplicate and reordered fields in this machine-only file.
	canonical, err := encode(id)
	if err != nil || !bytes.Equal(data, canonical) {
		return Identity{}, ErrCorrupt
	}
	return id, nil
}

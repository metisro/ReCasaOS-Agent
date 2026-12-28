package config

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"slices"
	"syscall"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/security"
)

func pinnedElite(c Config, id Identity) bool {
	return !PublicBeta && c.MasterURL == "https://"+eliteHost && id.MasterURL == c.MasterURL && id.Valid() &&
		id.RelayURL == "" && id.FleetID == "" && id.CertificateSHA256.Reveal() != ""
}

// WithEliteCertificate selects an independently provisioned leaf for the
// RA-013 Direct test. It never trusts a peer observed by the Fleet dialer.
func (s Store) WithEliteCertificate(c Config, id Identity) (Identity, error) {
	if !pinnedElite(c, id) {
		return Identity{}, errors.New("expected a pinned Direct code and matching EliteDesk configuration")
	}
	dir, err := s.directory(configDir, false)
	if err != nil {
		return Identity{}, err
	}
	defer syscall.Close(dir)
	data, err := readFile(dir, "elite.der")
	if err != nil {
		return Identity{}, errors.New("missing or unsafe EliteDesk certificate file")
	}
	return EliteCandidate(c, id, data)
}

// EliteCandidate parses the independent leaf. It is not proof of TLS trust.
func EliteCandidate(c Config, id Identity, data []byte) (Identity, error) {
	if !pinnedElite(c, id) || len(data) > maxFileSize {
		return Identity{}, errIdentity
	}
	leaf, err := x509.ParseCertificate(data)
	now := time.Now()
	if err != nil || leaf.IsCA || !slices.Contains(leaf.DNSNames, eliteHost) ||
		now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return Identity{}, errors.New("expected a current EliteDesk public leaf certificate")
	}
	// The production dialer still verifies the chain, hostname and this
	// exact DER digest before exposing any Fleet authorization header.
	sum := sha256.Sum256(leaf.Raw)
	id.CertificateSHA256 = security.NewSecret(hex.EncodeToString(sum[:]))
	return id, nil
}

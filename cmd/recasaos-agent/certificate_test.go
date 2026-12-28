package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/security"
)

func TestCertificateStatus(t *testing.T) {
	store := config.Store{Root: t.TempDir()}
	if os.Chmod(store.Root, 0700) != nil || store.Init() != nil {
		t.Fatal("init")
	}
	var out bytes.Buffer
	args := []string{"certificate-status", "--root", store.Root}
	if run(args, nil, &out, &out) != 1 || run(append(args, "--elite-cert"), nil, &out, &out) != 2 {
		t.Fatal("expected pinned enrollment and no overrides")
	}
	id := config.Identity{MasterURL: "https://master.example.invalid", BoxID: "0123456789abcdef",
		Key: security.NewSecret(strings.Repeat("c", 64)), CertificateSHA256: security.NewSecret(strings.Repeat("d", 64))}
	if err := store.SaveIdentity(config.Config{}, id); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		days, exit int
		err        error
		want       string
	}{
		{30, 0, nil, "Saved pin matches"}, {2, 0, nil, "within 14 days"}, {0, 1, fleet.ErrPin, "pin mismatch"}, {0, 1, errors.New("PRIVATE"), "Cannot verify"},
	} {
		out.Reset()
		check := func(_ context.Context, _ config.Config, got config.Identity) (time.Time, error) {
			if got != id {
				t.Fatal("wrong identity")
			}
			return time.Now().AddDate(0, 0, tc.days), tc.err
		}
		if certificateStatus(store, &out, &out, check) != tc.exit || !strings.Contains(out.String(), tc.want) {
			t.Fatal("unexpected diagnostic")
		}
		for _, s := range []string{"PRIVATE", id.Key.Reveal(), id.CertificateSHA256.Reveal(), id.BoxID, id.MasterURL} {
			if strings.Contains(out.String(), s) {
				t.Fatal("diagnostic leaked sensitive data")
			}
		}
		if saved, err := store.LoadIdentity(config.Config{}); err != nil || saved != id {
			t.Fatal("probe changed identity")
		}
	}
	if store.RemoveIdentity() != nil || store.SaveIdentity(config.Config{}, id) != nil {
		t.Fatal("leave setup")
	}
	if certificateStatus(store, &out, &out, nil) != 1 {
		t.Fatal("pending leave ignored")
	}
}

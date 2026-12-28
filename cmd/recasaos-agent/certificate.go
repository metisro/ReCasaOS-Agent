package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
)

type checkTLS func(context.Context, config.Config, config.Identity) (time.Time, error)

func certificateStatus(store config.Store, stdout, stderr io.Writer, check checkTLS) int {
	c, err := store.LoadConfig()
	if err != nil {
		fmt.Fprintln(stderr, "Cannot load the agent configuration.")
		return 1
	}
	id, err := store.LoadIdentity(c)
	leaving, leaveErr := store.LeaveRequested()
	if err != nil || leaveErr != nil || leaving || id.CertificateSHA256.Reveal() == "" {
		fmt.Fprintln(stderr, "A current pinned enrollment is required.")
		return 1
	}
	wire, err := store.TransportIdentity(c, id)
	if err != nil {
		fmt.Fprintln(stderr, "Cannot verify current transport identity.")
		return 1
	}
	expiry, err := check(context.Background(), c, wire)
	if err != nil {
		if err == fleet.ErrPin {
			fmt.Fprintln(stderr, "Fleet certificate pin mismatch. Verify the master certificate independently.")
		} else {
			fmt.Fprintln(stderr, "Cannot verify the master certificate. Check connectivity, clock and TLS trust.")
		}
		return 1
	}
	fmt.Fprintln(stdout, "TLS verified. Saved pin matches. Certificate expires", expiry.UTC().Format(time.RFC3339))
	if time.Until(expiry) <= 14*24*time.Hour {
		fmt.Fprintln(stdout, "Certificate expires within 14 days. Plan a verified renewal.")
	}
	return 0
}

func confirmRenewal() bool {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer tty.Close()
	return readRenewalConsent(tty, tty)
}

func readRenewalConsent(in io.Reader, out io.Writer) bool {
	fmt.Fprint(out, "Only proceed if this public certificate came from trusted EliteDesk SSH.\nType RENEW to replace the saved EliteDesk pin and reconnect this member. Enter cancels.\n> ")
	line, err := bufio.NewReaderSize(in, 32).ReadSlice('\n')
	return err == nil && string(line) == "RENEW\n"
}

func renewCertificate(store config.Store, in io.Reader, out, errOut io.Writer, apply bool, check checkTLS, confirm func() bool) int {
	fail := func(message string) int { fmt.Fprintln(errOut, message); return 1 }
	c, err := store.LoadConfig()
	if err != nil {
		return fail("Cannot load the agent configuration.")
	}
	id, err := store.LoadIdentity(c)
	if err != nil {
		return fail("Cannot load the enrolled member.")
	}
	previous, err := store.TransportIdentity(c, id)
	if err != nil {
		return fail("Cannot verify current transport identity.")
	}
	der, err := io.ReadAll(io.LimitReader(in, (16<<10)+1))
	if err != nil {
		return fail("Cannot read the independent certificate.")
	}
	next, err := config.EliteCandidate(c, id, der)
	if err != nil {
		return fail("Expected the pinned Direct EliteDesk enrollment and one current public leaf.")
	}
	expiry, err := check(context.Background(), c, next)
	if err != nil {
		return fail("EliteDesk TLS or independent certificate verification failed.")
	}
	fmt.Fprintln(out, "Independent certificate matches verified member TLS. Expires", expiry.UTC().Format(time.RFC3339))
	if strings.EqualFold(previous.CertificateSHA256.Reveal(), next.CertificateSHA256.Reveal()) {
		fmt.Fprintln(out, "Saved pin already matches. No changes.")
		return 0
	}
	if !apply {
		fmt.Fprintln(out, "Saved pin differs. Verify the renewal independently before using --apply.")
		return 0
	}
	if !confirm() {
		return fail("Renewal cancelled. No changes.")
	}
	// The operator may have left the prompt open while the server changed.
	if _, err = check(context.Background(), c, next); err != nil {
		return fail("Final certificate verification failed. No changes.")
	}
	if err = store.RenewElite(c, id, previous, der); err != nil {
		return fail("Renewal could not be confirmed. Check local certificate status before retrying.")
	}
	fmt.Fprintln(out, "Verified EliteDesk pin saved. Check Fleet for reconnection.")
	return 0
}

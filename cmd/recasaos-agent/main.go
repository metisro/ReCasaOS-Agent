// Command recasaos-agent is the member-side CLI for ReCasaOS Fleet.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"slices"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/buildinfo"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/compat"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/power"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/providers/apt"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/providers/docker"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/providers/system"
)

const usage = `Usage: recasaos-agent [command | --help | --version]

  init [--root DIR]                   Create default config and state directory
  check-config [--root DIR]           Validate configuration and saved identity
  join --code - [--root DIR]          Read a code from a pipe and keep Fleet connected
` + enrollmentHelp + `  join --code - --once [--root DIR]   Save a new Direct identity and exit after hello
  resume [--root DIR]                 Reconnect using the saved Fleet identity
  resume --docker-inventory [--root DIR]  Enable Docker inventory for this run
  resume --docker-inventory --docker-controls [--root DIR]
                                      Select standalone containers locally for this run
  approve-controls [--root DIR]       Select persistent Docker controls on the local terminal
  resume --docker-inventory --service-controls [--root DIR]
                                      Use private service approvals if valid
  storage [--smart] [--json]          List local disks and mounts, optionally read SMART health
` + renewalHelp + `  certificate-status [--root DIR]     Check the pinned master TLS certificate and expiry
  status [--root DIR]                 Show local enrollment state
  leave [--root DIR]                  Remove local Fleet identity and stop join
  --help                              Show this help
  --version                           Print the agent build version

Private-network enrollment codes with a one-time join key are not supported.
Join the member to that private network before using a relay identity.`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

type options struct {
	root                                          string
	eliteCert, inventory, controls, service, once bool
}

func parseOptions(args []string, command string) (options, bool) {
	opts := options{root: "/"}
	seenRoot, seenCode := false, false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--root":
			if seenRoot || i+1 == len(args) || args[i+1] == "" {
				return options{}, false
			}
			seenRoot = true
			opts.root = args[i+1]
			i++
		case "--code":
			if command != "join" || seenCode || i+1 == len(args) || args[i+1] != "-" {
				return options{}, false
			}
			seenCode = true
			i++
		case "--once":
			if command != "join" || opts.once || opts.eliteCert {
				return options{}, false
			}
			opts.once = true
		case "--elite-cert":
			if config.PublicBeta || command != "join" || opts.eliteCert || opts.once {
				return options{}, false
			}
			opts.eliteCert = true
		case "--docker-inventory":
			if command != "resume" || opts.inventory {
				return options{}, false
			}
			opts.inventory = true
		case "--service-controls":
			if command != "resume" || opts.service {
				return options{}, false
			}
			opts.service = true
		case "--docker-controls":
			if command != "resume" || opts.controls {
				return options{}, false
			}
			opts.controls = true
		default:
			return options{}, false
		}
	}
	return opts, (command != "join" || seenCode) && (!(opts.controls || opts.service) || opts.inventory) && !(opts.controls && opts.service)
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	switch {
	case len(args) == 0, len(args) == 1 && (args[0] == "--help" || args[0] == "-h"):
		fmt.Fprintln(stdout, usage)
		return 0
	case !config.PublicBeta && len(args) > 0 && args[0] == "renew-elite-cert":
		if len(args) > 2 || len(args) == 2 && args[1] != "--apply" {
			return invalidArgs(stderr)
		}
		return renewCertificate(config.Store{Root: "/"}, stdin, stdout, stderr, len(args) == 2, fleet.CheckCertificate, confirmRenewal)
	case len(args) > 0 && args[0] == "certificate-status":
		opts, ok := parseOptions(args[1:], args[0])
		if !ok {
			return invalidArgs(stderr)
		}
		return certificateStatus(config.Store{Root: opts.root}, stdout, stderr, fleet.CheckCertificate)
	case len(args) > 0 && args[0] == "storage":
		return storageCommand(args[1:], stdout, stderr)
	case len(args) == 1 && args[0] == "--version":
		fmt.Fprintln(stdout, buildinfo.Label())
		return 0
	case len(args) > 0 && (args[0] == "init" || args[0] == "check-config" || args[0] == "status" || args[0] == "leave" || args[0] == "resume" || args[0] == "approve-controls"):
		opts, ok := parseOptions(args[1:], args[0])
		if !ok {
			return invalidArgs(stderr)
		}
		store := config.Store{Root: opts.root}
		switch args[0] {
		case "init":
			if err := store.Init(); err != nil {
				fmt.Fprintln(stderr, "Initialization failed:", err)
				return 1
			}
			return checkConfig(store, stdout, stderr)
		case "check-config":
			return checkConfig(store, stdout, stderr)
		case "status":
			return status(store, stdout, stderr)
		case "resume", "approve-controls":
			return resume(store, opts, args[0] == "approve-controls", stdout, stderr)
		case "leave":
			if err := store.RemoveIdentity(); err != nil {
				fmt.Fprintln(stderr, "Could not remove Fleet identity:", err)
				return 1
			}
			fmt.Fprintln(stdout, "Fleet identity removed. Any active join process will stop and will not reconnect.")
			return 0
		}
	case len(args) > 0 && args[0] == "join":
		opts, ok := parseOptions(args[1:], args[0])
		if !ok {
			return invalidArgs(stderr)
		}
		// Match the parser's 16 KiB limit, allowing CRLF and one
		// extra byte to detect truncation. Never print input errors.
		const limit = 16 << 10
		data, err := io.ReadAll(io.LimitReader(stdin, limit+3))
		data = bytes.TrimSuffix(data, []byte("\n"))
		data = bytes.TrimSuffix(data, []byte("\r"))
		if err != nil || len(data) == 0 || len(data) > limit || bytes.ContainsAny(data, "\r\n") {
			fmt.Fprintln(stderr, "Expected one Fleet enrollment code on standard input.")
			return 1
		}
		return join(config.Store{Root: opts.root}, string(data), opts, stdout, stderr)
	}
	return invalidArgs(stderr)
}

func invalidArgs(stderr io.Writer) int {
	// An unrecognized argument could be an enrollment code.
	fmt.Fprintln(stderr, "Invalid arguments. Run recasaos-agent --help for usage.")
	return 2
}

func checkConfig(store config.Store, stdout, stderr io.Writer) int {
	c, err := store.LoadConfig()
	if err != nil {
		fmt.Fprintln(stderr, "Configuration check failed:", err)
		return 1
	}
	id, err := store.LoadIdentity(c)
	if err == nil {
		if _, err := store.TransportIdentity(c, id); err != nil {
			fmt.Fprintln(stderr, "Cannot verify current transport identity.")
			return 1
		}
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		fmt.Fprintln(stdout, "Configuration valid. No member identity saved.")
	case err != nil:
		fmt.Fprintln(stderr, "Identity check failed:", err)
		return 1
	default:
		fmt.Fprintln(stdout, "Configuration and member identity valid.")
	}
	return 0
}

func status(store config.Store, stdout, stderr io.Writer) int {
	c, err := store.LoadConfig()
	if err != nil {
		fmt.Fprintln(stderr, "Configuration check failed:", err)
		return 1
	}
	_, err = store.LoadIdentity(c)
	switch {
	case errors.Is(err, os.ErrNotExist):
		fmt.Fprintln(stdout, "Not joined to Fleet.")
	case err != nil:
		fmt.Fprintln(stderr, "Identity check failed:", err)
		return 1
	default:
		fmt.Fprintln(stdout, "Fleet identity saved. This local status does not confirm the remote tunnel is online.")
	}
	return 0
}

func resume(store config.Store, opts options, approve bool, stdout, stderr io.Writer) int {
	c, err := store.LoadConfig()
	if err != nil {
		fmt.Fprintln(stderr, "Configuration check failed:", err)
		return 1
	}
	id, err := store.LoadIdentity(c)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(stderr, "No saved Fleet identity to resume.")
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, "Identity check failed:", err)
		return 1
	}
	if leaving, err := store.LeaveRequested(); err != nil || leaving {
		fmt.Fprintln(stderr, "Cannot resume with pending or unreadable leave state.")
		return 1
	}
	c.DockerEnabled = c.DockerEnabled || opts.inventory
	var selected *docker.Provider
	if opts.controls || approve {
		selected, err = selectControls(stderr, approve)
		if err != nil {
			fmt.Fprintln(stderr, "Docker controls disabled:", err)
			return 1
		}
	}
	if approve {
		if err := store.SaveControls(id, selected.ApprovalKeys()); err != nil {
			fmt.Fprintln(stderr, "Could not save Docker approvals.")
			return 1
		}
		fmt.Fprintln(stdout, "Service approvals saved. Restart the service to apply them.")
		return 0
	}
	if opts.service {
		keys, err := store.LoadControls(id)
		if err == nil {
			selected, err = docker.New().RestoreControls(keys, stderr, func() bool {
				current, err := store.LoadControls(id)
				return err == nil && slices.Equal(keys, current)
			})
		}
		if err != nil {
			fmt.Fprintln(stderr, "No valid service approvals. Docker inventory only.")
		}
	}
	return runTunnel(store, c, id, true, false, selected, stdout, stderr)
}

func join(store config.Store, encoded string, opts options, stdout, stderr io.Writer) int {
	c, err := store.LoadConfig()
	if err != nil {
		fmt.Fprintln(stderr, "Configuration check failed:", err)
		return 1
	}
	code, err := fleet.ParseCode(encoded)
	if err != nil {
		fmt.Fprintln(stderr, "Invalid Fleet enrollment code.")
		return 1
	}
	id, joinKey, err := code.ForEnrollment()
	if err != nil {
		fmt.Fprintln(stderr, "Enrollment identity does not meet local requirements.")
		return 1
	}
	if joinKey.Reveal() != "" {
		fmt.Fprintln(stderr, "Private-network enrollment is not supported. Join this device to the network first, then use a relay identity without a join key.")
		return 1
	}
	if c.MasterURL != "" && c.MasterURL != id.MasterURL {
		fmt.Fprintln(stderr, "Configured address does not match enrolled master.")
		return 1
	}
	existing, existingErr := store.LoadIdentity(c)
	if existingErr != nil && !errors.Is(existingErr, os.ErrNotExist) {
		fmt.Fprintln(stderr, "Identity check failed:", existingErr)
		return 1
	}
	if !store.JoinAllowed() {
		fmt.Fprintln(stderr, "Renewal state present or unsafe. Use resume, or explicitly leave before joining again.")
		return 1
	}
	if opts.once && (existingErr == nil || c.MasterURL == "" || id.RelayURL != "") {
		fmt.Fprintln(stderr, "One-time setup requires a new member, configured HTTPS address and Direct code.")
		return 1
	}
	if !config.PublicBeta && opts.eliteCert {
		id, err = store.WithEliteCertificate(c, id)
		if err != nil {
			fmt.Fprintln(stderr, "EliteDesk enrollment failed:", err)
			return 1
		}
		if existingErr == nil && existing != id {
			fmt.Fprintln(stderr, "EliteDesk enrollment cannot replace a saved identity.")
			return 1
		}
		fmt.Fprintln(stdout, "Using the staged EliteDesk certificate in place of the Direct code pin. Normal TLS verification remains required.")
	}
	if err := store.ClearLeaveRequest(); err != nil {
		fmt.Fprintln(stderr, "Could not prepare Fleet join:", err)
		return 1
	}
	return runTunnel(store, c, id, existingErr == nil && existing == id, opts.once, nil, stdout, stderr)
}

func providerHandlers(c config.Config, selected *docker.Provider, host *system.Provider) map[compat.Operation]compat.Handler {
	handlers := make(map[compat.Operation]compat.Handler)
	if c.SystemEnabled {
		maps.Copy(handlers, host.Handlers())
	}
	if c.DockerEnabled {
		if selected == nil {
			selected = docker.New()
		}
		maps.Copy(handlers, selected.Handlers())
	}
	return handlers
}

func runTunnel(store config.Store, c config.Config, id config.Identity, alreadyJoined, once bool, selected *docker.Provider, stdout, stderr io.Writer) int {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		fmt.Fprintln(stderr, "Could not determine local hostname.")
		return 1
	}
	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	options := fleet.DispatchOptions{
		MaxInFlight: c.MaxInFlight, MaxBodyBytes: c.MaxBodyBytes,
		RequestTimeout: c.RequestTimeout, SlowTimeout: c.SlowTimeout,
	}
	if c.DockerEnabled {
		fmt.Fprintln(stdout, "Docker inventory enabled. Direct Docker socket access is root-equivalent.")
	}
	if selected != nil {
		fmt.Fprintln(stdout, "Standalone Docker controls enabled for locally approved targets.")
	}
	host := system.New("/")
	handlers := providerHandlers(c, selected, host)
	// Only the installed root service can use a separate power approval.
	exe, exeErr := os.Executable()
	if alreadyJoined && store.Root == "/" && os.Geteuid() == 0 && os.Getppid() == 1 &&
		os.Getenv("INVOCATION_ID") != "" && exeErr == nil && exe == "/usr/local/bin/recasaos-agent" {
		if c.SystemEnabled && os.Getenv("RECASAOS_HOST_HISTORY") != "off" {
			stopHistory := host.StartHistory(ctx, config.HistoryFiles{Store: store, ID: id}, stderr)
			defer stopHistory()
		}
		maps.Copy(handlers, power.Handlers(store, id, stderr))
		maps.Copy(handlers, apt.Handlers(apt.Member{Store: store, ID: id}, stderr))
	}
	gateway, err := compat.New(c.MaxBodyBytes, handlers)
	if err != nil {
		fmt.Fprintln(stderr, "Could not prepare Fleet request handler.")
		return 1
	}
	options.Slow = gateway.IsSlow
	var saved atomic.Bool
	saved.Store(alreadyJoined)
	ready := func() error {
		leaving, err := store.LeaveRequested()
		if err != nil || leaving {
			return errors.New("Fleet leave requested")
		}
		if saved.Load() {
			current, err := store.LoadIdentity(c)
			if err != nil || current != id {
				return errors.New("saved Fleet identity changed")
			}
			fmt.Fprintln(stdout, "Fleet tunnel reconnected.")
			return nil
		}
		if err := store.SaveIdentity(c, id); err != nil {
			return err
		}
		saved.Store(true)
		fmt.Fprintln(stdout, "Fleet tunnel connected and identity saved.")
		if once {
			// Hand the saved identity to systemd only after authenticated hello.
			cancel()
		}
		return nil
	}
	if alreadyJoined {
		fmt.Fprintln(stdout, "Connecting with saved Fleet identity...")
	} else {
		fmt.Fprintln(stdout, "Enrollment code parsed. Connecting to Fleet...")
	}
	retry := func(reason string, delay time.Duration) {
		fmt.Fprintf(stderr, "%s. Retrying in %s.\n", reason, delay.Round(time.Second))
	}
	err = followTransport(ctx, store, c, id, &saved, func(session context.Context, wire config.Identity) error {
		current := func() bool {
			if !saved.Load() {
				leaving, e := store.LeaveRequested()
				return e == nil && !leaving && store.JoinAllowed()
			}
			active, e := store.TransportIdentity(c, id)
			return e == nil && active == wire
		}
		return fleet.RunReconnecting(session, c, wire, hostname, buildinfo.Label(), options, saved.Load(), ready, gateway.Handle, retry, current)
	})
	if once {
		if saved.Load() {
			return 0
		}
		fmt.Fprintln(stderr, "Enrollment did not complete.")
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, "Fleet connection stopped:", err)
		return 1
	}
	return 0
}

// Keep the same host sampler and authorization state across an explicit
// pin change. A new tunnel starts only after the previous session drains.
func followTransport(ctx context.Context, store config.Store, c config.Config, id config.Identity, saved *atomic.Bool, run func(context.Context, config.Identity) error) error {
	wire := id
	if saved.Load() {
		var err error
		wire, err = store.TransportIdentity(c, id)
		if err != nil {
			return err
		}
	}
	for ctx.Err() == nil {
		session, stop := context.WithCancel(ctx)
		go stopWhenIdentityChanges(session, stop, store, c, id, wire, saved)
		err := run(session, wire)
		stop()
		if ctx.Err() != nil || !saved.Load() || err != nil {
			return err
		}
		if leaving, e := store.LeaveRequested(); e != nil || leaving {
			return e
		}
		next, e := store.TransportIdentity(c, id)
		if e != nil {
			return e
		}
		if next == wire {
			return nil
		}
		wire = next
	}
	return nil
}

func stopWhenIdentityChanges(ctx context.Context, cancel context.CancelFunc, store config.Store, c config.Config, id, wire config.Identity, saved *atomic.Bool) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			leaving, err := store.LeaveRequested()
			if err != nil || leaving {
				cancel()
				return
			}
			if !saved.Load() {
				continue
			}
			current, err := store.TransportIdentity(c, id)
			if err != nil || current != wire {
				cancel()
				return
			}
		}
	}
}

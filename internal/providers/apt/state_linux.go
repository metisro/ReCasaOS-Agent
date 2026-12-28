package apt

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
)

const ApprovalLife = 10 * time.Minute

var (
	ErrDenied = errors.New("APT operation unavailable or approval changed")
	validJob  = regexp.MustCompile(`^[A-Z2-7]{26,64}$`)
)

type Member struct {
	Store config.Store
	ID    config.Identity
}

type State struct {
	Phase     string
	Job       string
	Digest    string
	Boot      string
	Approved  time.Time
	Started   *time.Time
	Completed *time.Time
	PID       int
	Failure   string
	// Omitted when off so pre-0.0.20 records retain their exact encoding.
	AutoRefresh bool `json:",omitempty"`
}

func bootID() string {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func (s State) Enabled() bool { return s.Phase != "" }
func (s State) Busy() bool    { return s.Phase == "running" || s.Phase == "finalizing" }
func (s State) Ready(now time.Time) bool {
	return s.Phase == "idle" && validJob.MatchString(s.Job) && len(s.Digest) == 64 && s.Boot != "" && s.Boot == bootID() && !now.Before(s.Approved) && now.Sub(s.Approved) < ApprovalLife
}
func (s State) CanRefresh(now time.Time) bool {
	return (s.Phase == "idle" || s.Phase == "succeeded") && !s.Ready(now)
}

func (s State) Interrupted() bool {
	if !s.Busy() {
		return false
	}
	if s.Boot != bootID() {
		return true
	}
	_, err := os.Stat("/proc/" + strconv.Itoa(s.PID))
	return os.IsNotExist(err)
}

func (m Member) Load() (State, error) {
	b, err := m.Store.LoadAPT(m.ID)
	if err != nil || len(b) == 0 {
		return State{}, err
	}
	var s State
	if json.Unmarshal(b, &s) != nil || !s.Enabled() {
		return State{}, ErrDenied
	}
	return s, nil
}

func encoded(s State) []byte {
	if !s.Enabled() {
		return nil
	}
	b, _ := json.Marshal(s)
	return b
}

func (m Member) replace(old, next State) error {
	return m.Store.SwapAPT(m.ID, encoded(old), encoded(next))
}

// Set is local-only. Replacing an approval or active transaction is refused.
func (m Member) Set(old State, action string, p Plan) error {
	if old.Busy() && !old.Interrupted() {
		return ErrDenied
	}
	next := State{Phase: "idle", AutoRefresh: old.AutoRefresh}
	switch action {
	case "enable":
		if old.Enabled() {
			return nil
		}
	case "disable":
		next = State{}
	case "refresh-enable", "refresh-disable":
		if !old.Enabled() || old.Busy() || (action == "refresh-enable" && !old.CanRefresh(time.Now())) {
			return ErrDenied
		}
		next = old
		next.AutoRefresh = action == "refresh-enable"
	case "cancel":
		if !old.Enabled() {
			return ErrDenied
		}
	case "approve":
		if !old.Enabled() || old.Ready(time.Now()) || len(p) == 0 {
			return ErrDenied
		}
		next.Boot = bootID()
		if next.Boot == "" {
			return ErrDenied
		}
		next.Approved = time.Now().UTC()
		next.Job = rand.Text()
		next.Digest = p.Digest()
	default:
		return ErrDenied
	}
	return m.replace(old, next)
}

// Claim persists running before the first APT command. A second worker or a
// delayed start from an older approval cannot consume a replacement plan.
func (m Member) Claim(job string) (State, error) {
	old, err := m.Load()
	now := time.Now().UTC()
	if err != nil || !old.Ready(now) || old.Job != job {
		return State{}, ErrDenied
	}
	next := old
	next.Started = &now
	next.PID = os.Getpid()
	next.Phase = "running"
	return next, m.replace(old, next)
}

func (m Member) Transition(current *State, phase, reason string) error {
	if !current.Busy() {
		return ErrDenied
	}
	next := *current
	switch phase {
	case "finalizing":
		if current.Phase != "running" {
			return ErrDenied
		}
	case "succeeded", "failed":
		now := time.Now().UTC()
		next.Completed = &now
		next.Digest = ""
		next.PID = 0
	default:
		return ErrDenied
	}
	next.Phase = phase
	next.Failure = reason
	if err := m.replace(*current, next); err != nil {
		return err
	}
	*current = next
	return nil
}

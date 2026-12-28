package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/providers/docker"
)

// Only the controlling terminal can grant write access. No selection is
// inherited from configuration, environment, piped input or a Fleet frame.
func selectControls(audit io.Writer, persistent bool) (*docker.Provider, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("an interactive member terminal is required")
	}
	defer tty.Close()
	fmt.Fprintln(tty, "Docker socket access is root-equivalent. Checking local inventory.")
	p := docker.New()
	ctx := context.Background()
	choices, err := p.Candidates(ctx)
	if err != nil {
		return nil, err
	}
	selected, err := chooseTargets(tty, tty, choices, persistent)
	if err != nil {
		return nil, err
	}
	return p.WithControls(ctx, selected, audit)
}

func chooseTargets(in io.Reader, out io.Writer, choices []docker.Candidate, persistent bool) ([]docker.Candidate, error) {
	if len(choices) == 0 {
		return nil, errors.New("no standalone candidates")
	}
	for i, v := range choices {
		fmt.Fprintf(out, "%d. %s (%s)\n", i+1, v.Name, v.State)
	}
	fmt.Fprintf(out, "Select up to %d container numbers separated by spaces. Enter cancels.\n> ", docker.MaxTargets)
	r := bufio.NewReaderSize(in, 128)
	line, err := r.ReadSlice('\n')
	invalid := errors.New("selection cancelled or invalid")
	if err != nil {
		return nil, invalid
	}
	fields := strings.Fields(string(line))
	if len(fields) == 0 || len(fields) > docker.MaxTargets {
		return nil, invalid
	}
	seen := make(map[int]bool)
	var selected []docker.Candidate
	for _, field := range fields {
		n, err := strconv.Atoi(field)
		if err != nil || n < 1 || n > len(choices) || strconv.Itoa(n) != field || seen[n] {
			return nil, invalid
		}
		seen[n] = true
		selected = append(selected, choices[n-1])
	}
	fmt.Fprintln(out, "Anyone with Fleet relay write access can start, stop and restart these containers, including in bulk.")
	for i, v := range selected {
		fmt.Fprintf(out, "Slot %d — %s (%s)\n", i+1, v.Name, v.State)
	}
	fmt.Fprintln(out, "Fleet readers can view CPU, memory, published ports and age for approved containers.")
	word := "ENABLE"
	if persistent {
		word = "PERSIST"
		fmt.Fprintln(out, "This replaces the service allowlist and grants access across restarts and reboots.")
	} else {
		fmt.Fprintln(out, "Approval lasts for this foreground run only.")
	}
	fmt.Fprintf(out, "Type %s to approve, or press Enter to cancel.\n> ", word)
	confirm, err := r.ReadSlice('\n')
	if err != nil || string(confirm) != word+"\n" {
		return nil, invalid
	}
	return selected, nil
}

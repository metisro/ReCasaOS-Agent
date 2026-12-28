package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/providers/storage"
)

func storageCommand(args []string, stdout, stderr io.Writer) int {
	var smart, asJSON bool
	for _, arg := range args {
		switch {
		case arg == "--smart" && !smart:
			smart = true
		case arg == "--json" && !asJSON:
			asJSON = true
		default:
			return invalidArgs(stderr)
		}
	}
	devices, err := storage.Snapshot(context.Background(), smart)
	if err != nil {
		fmt.Fprintln(stderr, "Storage inventory unavailable.", err)
		return 1
	}
	if err := writeStorage(stdout, devices, asJSON); err != nil {
		fmt.Fprintln(stderr, "Could not write storage report.")
		return 1
	}
	return 0
}

func capacity(n *uint64) string {
	if n == nil {
		return "-"
	}
	size := float64(*n)
	for _, unit := range []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"} {
		if size < 1024 {
			if unit == "B" {
				return strconv.FormatUint(*n, 10) + " B"
			}
			return fmt.Sprintf("%.1f %s", size, unit)
		}
		size /= 1024
	}
	return "-"
}

// Keep control bytes and bidirectional characters out of terminal output.
func display(s string) string {
	if s == "" {
		return "-"
	}
	q := strconv.QuoteToASCII(s)
	return q[1 : len(q)-1]
}

func writeStorage(out io.Writer, devices []storage.Device, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(out).Encode(devices)
	}
	if len(devices) == 0 {
		_, err := fmt.Fprintln(out, "No non-loop block devices found.")
		return err
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "DEVICE\tPARENT\tTYPE\tSIZE\tFS\tFS SIZE\tUSED\tAVAIL\tSMART\tMOUNTS")
	for _, d := range devices {
		fmt.Fprintln(w, strings.Join([]string{display(d.Name), display(d.Parent), display(d.Type),
			capacity(d.Size), display(d.Filesystem), capacity(d.Total), capacity(d.Used),
			capacity(d.Available), display(d.SMART), display(strings.Join(d.Mounts, ", "))}, "\t"))
	}
	return w.Flush()
}

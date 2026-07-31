package client

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/banner-fingerprint/pkg/models"
)

// RenderTable writes a formatted table of fingerprint results to w.
// The output includes a header row, one data row per result, and a summary row.
func RenderTable(w io.Writer, results []models.FingerprintResult) {
	tw := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)

	// Header
	fmt.Fprintln(tw, "IP\tPort\tProtocol\tProduct\tVersion\tOS\tConfidence")

	// Data rows
	for _, r := range results {
		version := r.Version
		if version == "" {
			version = "-"
		}
		product := r.Product
		if product == "" {
			product = "-"
		}
		osHint := r.OSHint
		if osHint == "" {
			osHint = "-"
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%s\t%.2f\n",
			r.IP, r.Port, r.Protocol, product, version, osHint, r.Confidence)
	}
	tw.Flush()

	// Summary row
	fmt.Fprintln(w)
	fmt.Fprintln(w, strings.Repeat("-", 80))
	fmt.Fprintf(w, "Total: %d results\n", len(results))

	// Protocol distribution
	protoCount := make(map[string]int)
	for _, r := range results {
		protoCount[r.Protocol]++
	}
	protos := make([]string, 0, len(protoCount))
	for p := range protoCount {
		protos = append(protos, p)
	}
	sort.Strings(protos)

	fmt.Fprint(w, "Protocols: ")
	parts := make([]string, 0, len(protos))
	for _, p := range protos {
		parts = append(parts, fmt.Sprintf("%s=%d", p, protoCount[p]))
	}
	fmt.Fprintln(w, strings.Join(parts, ", "))

	// Average confidence
	var totalConf float64
	for _, r := range results {
		totalConf += r.Confidence
	}
	if len(results) > 0 {
		fmt.Fprintf(w, "Avg Confidence: %.2f\n", totalConf/float64(len(results)))
	}
}

// RenderJSON writes fingerprint results as JSON to w.
// If pretty is true, the output is indented; otherwise it is compact.
func RenderJSON(w io.Writer, results []models.FingerprintResult, pretty bool) error {
	var data []byte
	var err error

	if pretty {
		data, err = json.MarshalIndent(results, "", "  ")
	} else {
		data, err = json.Marshal(results)
	}
	if err != nil {
		return fmt.Errorf("marshal results: %w", err)
	}

	_, err = w.Write(data)
	if err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	// Add trailing newline for terminal friendliness
	_, _ = fmt.Fprintln(w)
	return nil
}

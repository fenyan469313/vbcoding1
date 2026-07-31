package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/banner-fingerprint/internal/client"
	"github.com/banner-fingerprint/pkg/models"
)

func main() {
	var (
		filePath    string
		serverURL   string
		jsonOutput  bool
		prettyJSON  bool
		timeoutSecs int
	)
	flag.StringVar(&filePath, "f", "", "JSON file path (required)")
	flag.StringVar(&serverURL, "server", "http://server:8080", "Server address")
	flag.BoolVar(&jsonOutput, "json", false, "Output JSON format (default table)")
	flag.BoolVar(&prettyJSON, "pretty", false, "JSON pretty-print (default false)")
	flag.IntVar(&timeoutSecs, "timeout", 30, "HTTP timeout in seconds")
	flag.Parse()

	if filePath == "" {
		fmt.Fprintln(os.Stderr, "Error: -f flag is required")
		flag.Usage()
		os.Exit(1)
	}

	// Read input file
	data, err := os.ReadFile(filePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading file %s: %v\n", filePath, err)
		os.Exit(1)
	}

	// Parse input: support both [scans] and {"scans": [scans]}
	scans, err := parseInput(data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing input: %v\n", err)
		os.Exit(1)
	}

	if len(scans) == 0 {
		fmt.Fprintln(os.Stderr, "Error: no scan records found in input")
		os.Exit(1)
	}

	// Create client and send request
	cli := client.NewClient(serverURL, time.Duration(timeoutSecs)*time.Second)
	resp, err := cli.SendBatch(scans)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error calling server: %v\n", err)
		os.Exit(1)
	}

	// Output results
	if jsonOutput {
		err = client.RenderJSON(os.Stdout, resp.Results, prettyJSON)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error rendering JSON: %v\n", err)
			os.Exit(1)
		}
	} else {
		client.RenderTable(os.Stdout, resp.Results)
	}
}

// parseInput parses a JSON file that is either a bare array of ScanRequest
// or an object with a "scans" key containing the array.
func parseInput(data []byte) ([]models.ScanRequest, error) {
	// Try parsing as raw array first
	var scans []models.ScanRequest
	if err := json.Unmarshal(data, &scans); err == nil {
		return scans, nil
	}

	// Try parsing as FingerprintRequest object
	var req models.FingerprintRequest
	if err := json.Unmarshal(data, &req); err == nil {
		return req.Scans, nil
	}

	return nil, fmt.Errorf("input must be a JSON array of scans or a {\"scans\": [...]} object")
}

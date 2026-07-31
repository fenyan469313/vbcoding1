package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/banner-fingerprint/internal/engine"
	"github.com/banner-fingerprint/pkg/models"
)

// minimalRules is a small ruleset used for handler tests.
const minimalRules = `
rules:
  - id: ssh-openssh
    protocol: SSH
    product: OpenSSH
    priority: 100
    matchers:
      - pattern: 'SSH-\d+\.\d+-OpenSSH[_\s](\S+)'
        flags: i
        captures:
          version: 1
    base_confidence: 0.9
    port_hints: [22]
  - id: http-nginx
    protocol: HTTP
    product: nginx
    priority: 100
    matchers:
      - pattern: 'Server:\s*nginx/(\S+)'
        flags: i
        captures:
          version: 1
    base_confidence: 0.9
    port_hints: [80, 443]
  - id: http-generic
    protocol: HTTP
    product: ""
    priority: 40
    matchers:
      - pattern: 'HTTP/(\d+\.\d+)\s+\d{3}'
        captures:
          version: 1
    base_confidence: 0.75
    port_hints: [80, 443, 8080]
`

// newTestEngine creates an engine loaded with minimal rules for testing.
func newTestEngine(t *testing.T) *engine.Engine {
	t.Helper()
	eng, err := engine.New(strings.NewReader(minimalRules))
	if err != nil {
		t.Fatalf("failed to create test engine: %v", err)
	}
	return eng
}

// newTestServer creates a test HTTP server backed by a test engine.
func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	eng := newTestEngine(t)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /fingerprint", handleFingerprint(eng))
	mux.HandleFunc("GET /health", handleHealth(eng))
	return httptest.NewServer(mux)
}

func TestHandleFingerprint_Normal(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	body := models.FingerprintRequest{
		Scans: []models.ScanRequest{
			{IP: "1.2.3.4", Port: 22, Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"},
			{IP: "1.2.3.5", Port: 80, Banner: "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0"},
		},
	}
	b, _ := json.Marshal(body)

	resp, err := http.Post(ts.URL+"/fingerprint", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var result models.FingerprintResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if len(result.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(result.Results))
	}

	// First result: SSH
	if result.Results[0].Protocol != "SSH" {
		t.Errorf("expected SSH, got %s", result.Results[0].Protocol)
	}
	if result.Results[0].IP != "1.2.3.4" {
		t.Errorf("expected IP 1.2.3.4, got %s", result.Results[0].IP)
	}

	// Second result: HTTP
	if result.Results[1].Protocol != "HTTP" {
		t.Errorf("expected HTTP, got %s", result.Results[1].Protocol)
	}
}

func TestHandleFingerprint_EmptyList(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	body := models.FingerprintRequest{Scans: []models.ScanRequest{}}
	b, _ := json.Marshal(body)

	resp, err := http.Post(ts.URL+"/fingerprint", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var result models.FingerprintResponse
	json.NewDecoder(resp.Body).Decode(&result)
	if len(result.Results) != 0 {
		t.Errorf("expected 0 results, got %d", len(result.Results))
	}
}

func TestHandleFingerprint_InvalidJSON(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/fingerprint", "application/json", strings.NewReader(`not json`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

func TestHandleFingerprint_MissingIP(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	body := `{"scans":[{"port":80,"banner":"HTTP/1.1 200"}]}`
	resp, err := http.Post(ts.URL+"/fingerprint", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("expected 422, got %d", resp.StatusCode)
	}
}

func TestHandleFingerprint_PortZero(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	body := `{"scans":[{"ip":"1.2.3.4","port":0,"banner":"HTTP/1.1 200"}]}`
	resp, err := http.Post(ts.URL+"/fingerprint", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("expected 422, got %d", resp.StatusCode)
	}
}

func TestHandleFingerprint_PortOutOfRange(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	body := `{"scans":[{"ip":"1.2.3.4","port":99999,"banner":"HTTP/1.1 200"}]}`
	resp, err := http.Post(ts.URL+"/fingerprint", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("expected 422, got %d", resp.StatusCode)
	}
}

func TestHandleFingerprint_TooManyScans(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	// Build 1001 scans
	scans := make([]models.ScanRequest, 1001)
	for i := range scans {
		scans[i] = models.ScanRequest{IP: "1.2.3.4", Port: 80, Banner: "HTTP/1.1 200 OK"}
	}
	body := models.FingerprintRequest{Scans: scans}
	b, _ := json.Marshal(body)

	resp, err := http.Post(ts.URL+"/fingerprint", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("expected 422, got %d", resp.StatusCode)
	}
}

func TestHandleFingerprint_OversizedBody(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	// Create a body larger than 10MB
	// We'll send a request with Content-Length larger than 10MB but only a small body
	// since we can't practically send 10MB in a test — use Content-Length header trick
	smallBody := `{"scans":[{"ip":"1.2.3.4","port":80,"banner":"test"}]}`

	req, _ := http.NewRequest("POST", ts.URL+"/fingerprint", strings.NewReader(smallBody))
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = 11 << 20 // 11 MB

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("expected 413, got %d", resp.StatusCode)
	}
}

func TestHandleHealth(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var health models.HealthResponse
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if health.Status != "ok" {
		t.Errorf("expected status 'ok', got %q", health.Status)
	}
	if health.RulesLoaded != 3 {
		t.Errorf("expected 3 rules loaded, got %d", health.RulesLoaded)
	}
}

func TestHandleFingerprint_UnknownBanner(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	body := models.FingerprintRequest{
		Scans: []models.ScanRequest{
			{IP: "1.2.3.4", Port: 12345, Banner: "QUIT\r\n"},
		},
	}
	b, _ := json.Marshal(body)

	resp, err := http.Post(ts.URL+"/fingerprint", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var result models.FingerprintResponse
	json.NewDecoder(resp.Body).Decode(&result)

	if len(result.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(result.Results))
	}
	if result.Results[0].Protocol != "unknown" {
		t.Errorf("expected unknown, got %s", result.Results[0].Protocol)
	}
	if result.Results[0].Confidence != 0 {
		t.Errorf("expected confidence 0, got %f", result.Results[0].Confidence)
	}
}

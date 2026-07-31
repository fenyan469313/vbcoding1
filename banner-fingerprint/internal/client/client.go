package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/banner-fingerprint/pkg/models"
)

// Client is an HTTP client for the banner fingerprint API.
type Client struct {
	ServerURL string
	httpCli   *http.Client
}

// NewClient creates a new Client with the given server URL and timeout.
func NewClient(serverURL string, timeout time.Duration) *Client {
	return &Client{
		ServerURL: serverURL,
		httpCli:   &http.Client{Timeout: timeout},
	}
}

// SendBatch sends a batch of ScanRequests to the server and returns the fingerprint results.
func (c *Client) SendBatch(scans []models.ScanRequest) (*models.FingerprintResponse, error) {
	reqBody := models.FingerprintRequest{Scans: scans}
	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	resp, err := c.httpCli.Post(
		c.ServerURL+"/fingerprint",
		"application/json",
		bytes.NewReader(bodyBytes),
	)
	if err != nil {
		return nil, fmt.Errorf("http post: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		var errResp models.ErrorResponse
		if json.Unmarshal(respBytes, &errResp) == nil && errResp.Error != "" {
			return nil, fmt.Errorf("server error (%d): %s", resp.StatusCode, errResp.Error)
		}
		return nil, fmt.Errorf("server returned status %d", resp.StatusCode)
	}

	var result models.FingerprintResponse
	if err := json.Unmarshal(respBytes, &result); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}
	return &result, nil
}

package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/banner-fingerprint/pkg/models"
)

const maxBodySize = 10 << 20 // 10 MB

// validateRequest checks the fingerprint request for required fields and limits.
// It returns an empty error message and 0 status when validation passes.
func validateRequest(req *models.FingerprintRequest) (msg string, status int) {
	if len(req.Scans) > 1000 {
		return "too many scans, max 1000", http.StatusUnprocessableEntity
	}

	for i := range req.Scans {
		s := &req.Scans[i]
		if s.IP == "" {
			return fmt.Sprintf("scans[%d]: ip is required", i), http.StatusUnprocessableEntity
		}
		if s.Port < 1 || s.Port > 65535 {
			return fmt.Sprintf("scans[%d]: port must be 1-65535", i), http.StatusUnprocessableEntity
		}
	}

	return "", 0
}

// decodeAndValidate reads the request body, parses JSON, and validates the result.
// On success it returns the parsed request; on failure it writes an error response to w.
func decodeAndValidate(w http.ResponseWriter, r *http.Request) (*models.FingerprintRequest, error) {
	// Enforce body size limit
	if r.ContentLength > maxBodySize {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return nil, fmt.Errorf("body too large")
	}

	limitedReader := io.LimitReader(r.Body, maxBodySize)
	var req models.FingerprintRequest

	decoder := json.NewDecoder(limitedReader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return nil, err
	}

	if msg, code := validateRequest(&req); code != 0 {
		writeError(w, code, msg)
		return nil, fmt.Errorf("%s", msg)
	}

	return &req, nil
}

// writeError sends a JSON error response with the given status code and message.
func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(models.ErrorResponse{Error: msg})
}

// writeJSON sends a JSON success response.
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

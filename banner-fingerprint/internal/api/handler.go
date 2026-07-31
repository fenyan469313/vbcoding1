package api

import (
	"net/http"

	"github.com/banner-fingerprint/internal/engine"
	"github.com/banner-fingerprint/pkg/models"
)

// handleFingerprint returns an http.HandlerFunc that processes POST /fingerprint requests.
func handleFingerprint(eng *engine.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req, err := decodeAndValidate(w, r)
		if err != nil {
			return // error already written by decodeAndValidate
		}

		results := eng.IdentifyBatch(req.Scans)
		writeJSON(w, http.StatusOK, models.FingerprintResponse{Results: results})
	}
}

// handleHealth returns an http.HandlerFunc that processes GET /health requests.
func handleHealth(eng *engine.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, models.HealthResponse{
			Status:      "ok",
			RulesLoaded: eng.RulesCount(),
		})
	}
}

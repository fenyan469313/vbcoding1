package engine

import (
	"io"
	"sort"
	"sync"

	"github.com/banner-fingerprint/pkg/models"
)

// Engine is the banner fingerprint identification engine.
// It is safe for concurrent use from multiple goroutines.
type Engine struct {
	mu    sync.RWMutex
	rules []CompiledRule
}

// New creates a new Engine by loading YAML rules from an io.Reader.
func New(reader io.Reader) (*Engine, error) {
	rules, err := ParseRules(reader)
	if err != nil {
		return nil, err
	}

	// Sort rules by priority descending (higher priority first)
	sort.Slice(rules, func(i, j int) bool {
		return rules[i].Rule.Priority > rules[j].Rule.Priority
	})

	return &Engine{
		rules: rules,
	}, nil
}

// Identify processes a single ScanRequest and returns a FingerprintResult.
// This method is safe for concurrent use.
func (e *Engine) Identify(scan models.ScanRequest) models.FingerprintResult {
	e.mu.RLock()
	defer e.mu.RUnlock()

	// Preprocess banner
	banner := preprocessBanner(scan.Banner)

	// Empty or whitespace-only banners get no match
	if len(banner) == 0 {
		return models.FingerprintResult{
			IP:         scan.IP,
			Port:       scan.Port,
			Protocol:   "unknown",
			Product:    "",
			Version:    "",
			OSHint:     "",
			Confidence: 0,
		}
	}

	// Special handling for MySQL binary handshake packets
	// Check for TLS first
	if matchTLS(banner) {
		// Find the TLS rule and match it
		for _, rule := range e.rules {
			if rule.Rule.Protocol == "TLS" {
				confidence := calcConfidence(&rule, matchPartial, scan.Port)
				return models.FingerprintResult{
					IP:         scan.IP,
					Port:       scan.Port,
					Protocol:   rule.Rule.Protocol,
					Product:    rule.Rule.Product,
					Version:    "",
					OSHint:     "",
					Confidence: confidence,
				}
			}
		}
	}

	// Check for MySQL binary handshake
	isMySQLBinary := false
	var mysqlVersion string
	if isMySQLBinaryData(banner) {
		ver, matched := matchMySQL(banner)
		if matched {
			isMySQLBinary = true
			mysqlVersion = ver
		}
	}

	// Try matching all rules in priority order
	// Track multiple matches for each rule
	type candidate struct {
		result      *matchResult
		confidence  float64
		isMySQLRule bool
	}

	var bestHit *candidate

	for i := range e.rules {
		rule := &e.rules[i]
		isMySQLRule := rule.Rule.Protocol == "MySQL"

		var mr *matchResult
		if isMySQLBinary && isMySQLRule {
			// MySQL binary: use extracted version
			mr = &matchResult{
				Rule:       rule,
				Version:    mysqlVersion,
				OS:         "",
				MatchLevel: matchFull,
			}
		} else if isMySQLBinary && !isMySQLRule {
			// Skip non-MySQL rules for binary MySQL banner
			continue
		} else {
			mr = matchOne(rule, banner, scan.Port)
		}

		if mr.MatchLevel == matchNone {
			continue
		}

		confidence := calcConfidence(rule, mr.MatchLevel, scan.Port)

		// Pick the best: higher confidence, then higher priority
		if bestHit == nil ||
			confidence > bestHit.confidence ||
			(confidence == bestHit.confidence && rule.Rule.Priority > bestHit.result.Rule.Rule.Priority) {
			bestHit = &candidate{
				result:      mr,
				confidence:  confidence,
				isMySQLRule: isMySQLRule,
			}
		}
	}

	if bestHit == nil {
		return models.FingerprintResult{
			IP:         scan.IP,
			Port:       scan.Port,
			Protocol:   "unknown",
			Product:    "",
			Version:    "",
			OSHint:     "",
			Confidence: 0,
		}
	}

	// Build result
	product := bestHit.result.Rule.Rule.Product
	// For rules where Product is empty, use Protocol
	if product == "" {
		product = bestHit.result.Rule.Rule.Protocol
	}

	return models.FingerprintResult{
		IP:         scan.IP,
		Port:       scan.Port,
		Protocol:   bestHit.result.Rule.Rule.Protocol,
		Product:    product,
		Version:    bestHit.result.Version,
		OSHint:     bestHit.result.OS,
		Confidence: bestHit.confidence,
	}
}

// IdentifyBatch processes multiple ScanRequests and returns results.
// Results are in the same order as the input scans.
func (e *Engine) IdentifyBatch(scans []models.ScanRequest) []models.FingerprintResult {
	results := make([]models.FingerprintResult, len(scans))
	for i, scan := range scans {
		results[i] = e.Identify(scan)
	}
	return results
}

// RulesCount returns the number of loaded rules.
func (e *Engine) RulesCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.rules)
}

// isMySQLBinaryData checks if the banner looks like a MySQL binary handshake packet.
func isMySQLBinaryData(banner string) bool {
	if len(banner) < 5 {
		return false
	}
	// MySQL handshake: first 4 bytes are the payload length, byte 5 is sequence number (0x00)
	// Byte 4 is the protocol version (\n = 0x0a = 10)
	b := []byte(banner)
	if len(b) < 5 {
		return false
	}
	// Check for the version delimiter \n near the start (around bytes 4-15)
	for i := 3; i < len(b) && i < 20; i++ {
		if b[i] == 0x0a {
			// Check next bytes for version pattern
			if i+1 < len(b) {
				rest := banner[i+1:]
				nullIdx := -1
				for j, c := range []byte(rest) {
					if c == 0x00 {
						nullIdx = j
						break
					}
				}
				if nullIdx > 0 && nullIdx < 50 {
					versionStr := rest[:nullIdx]
					// Must look like a version number
					if len(versionStr) >= 5 && contains(versionStr, '.') {
						return true
					}
				}
			}
		}
	}
	return false
}

func contains(s string, c byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return true
		}
	}
	return false
}

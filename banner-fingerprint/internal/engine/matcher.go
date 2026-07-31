package engine

import (
	"math"
	"regexp"
	"strings"
)

// matchResult holds the outcome of matching a single rule against a banner.
type matchResult struct {
	Rule       *CompiledRule
	Version    string
	OS         string
	MatchLevel float64 // 1.0 / 0.8 / 0.5 / 0
}

const (
	matchFull         = 1.0 // full match with version
	matchPartial      = 0.8 // partial match without version
	matchPortHintOnly = 0.5 // only port hint matched
	matchNone         = 0   // no match
)

// matchOne tries to match a single CompiledRule against the given banner and port.
func matchOne(rule *CompiledRule, banner string, port int) *matchResult {
	if len(rule.Matchers) == 0 {
		return &matchResult{Rule: rule, MatchLevel: matchNone}
	}

	// Try to match all matchers against the banner.
	// Matchers have AND semantics: all must match for a full hit.
	var version string
	allMatched := true

	for _, m := range rule.Matchers {
		re := m.Re
		// For patterns like `^\x16\x03` we need to match against the raw banner bytes
		matches := re.FindStringSubmatch(banner)
		if matches == nil {
			allMatched = false
			break
		}
		// Extract version from capture groups
		if version == "" && m.Captures != nil {
			if idx, ok := m.Captures["version"]; ok {
				if idx > 0 && idx < len(matches) {
					version = matches[idx]
				}
			}
		}
	}

	if !allMatched {
		// Check port hint fallback
		if portInHints(port, rule.Rule.PortHints) {
			return &matchResult{Rule: rule, MatchLevel: matchPortHintOnly}
		}
		return &matchResult{Rule: rule, MatchLevel: matchNone}
	}

	// Determine match level
	level := matchPartial
	if version != "" {
		level = matchFull
	}

	// Extract OS hints
	osHint := extractOS(rule, banner)

	return &matchResult{
		Rule:       rule,
		Version:    version,
		OS:         osHint,
		MatchLevel: level,
	}
}

// calcConfidence calculates the final confidence score.
// confidence = base_confidence × match_quality × port_bonus, clamped [0, 1]
func calcConfidence(rule *CompiledRule, matchLevel float64, port int) float64 {
	if matchLevel == matchNone {
		return 0
	}

	baseConf := rule.Rule.BaseConfidence
	matchQuality := matchLevel

	// Port bonus
	var portBonus float64
	if portInHints(port, rule.Rule.PortHints) {
		portBonus = 1.05
	} else if matchLevel >= matchPartial {
		portBonus = 1.0
	} else {
		portBonus = 0.9
	}

	confidence := baseConf * matchQuality * portBonus
	return math.Max(0, math.Min(1.0, confidence))
}

// extractOS finds the first matching OS pattern from the rule.
func extractOS(rule *CompiledRule, banner string) string {
	for _, osp := range rule.OSRe {
		if osp.Re.MatchString(banner) {
			return osp.Product
		}
	}
	return ""
}

// portInHints checks if the given port is in the hints list.
func portInHints(port int, hints []int) bool {
	for _, h := range hints {
		if h == port {
			return true
		}
	}
	return false
}

// matchMySQL handles MySQL binary handshake packets.
// MySQL handshake: 4-byte length + 1-byte sequence + protocol version (\n = 10) + null-terminated version string.
func matchMySQL(banner string) (version string, matched bool) {
	// Quick check: look for binary signature bytes \x00\x00\x00
	if !strings.Contains(banner, "\x00\x00\x00") {
		// Try the non-binary regex path for any matchers
		return extractMySQLVersion(banner), hasMySQLVersion(banner)
	}

	// Binary handshake: find the protocol version byte (\n = 0x0a) followed by null-terminated version
	// Structure: [4 bytes length][1 byte seq][1 byte protocol_version=0x0a][null-terminated version]
	idx := strings.Index(banner, "\n")
	if idx < 0 || idx+1 >= len(banner) {
		return "", false
	}

	// Extract the version string (everything between \n and the next \x00)
	versionBytes := banner[idx+1:]
	nullIdx := strings.Index(versionBytes, "\x00")
	if nullIdx < 0 {
		return "", false
	}

	rawVersion := versionBytes[:nullIdx]
	// Validate it looks like a version number (e.g. "8.0.32")
	re := regexp.MustCompile(`^\d+\.\d+\.\d+`)
	if re.MatchString(rawVersion) {
		return rawVersion, true
	}

	return "", false
}

// extractMySQLVersion extracts a version string like 8.0.32 from a banner.
func extractMySQLVersion(banner string) string {
	re := regexp.MustCompile(`(\d+\.\d+\.\d+)`)
	matches := re.FindStringSubmatch(banner)
	if len(matches) > 1 {
		return matches[1]
	}
	return ""
}

// hasMySQLVersion checks if the banner contains a MySQL version pattern.
func hasMySQLVersion(banner string) bool {
	re := regexp.MustCompile(`\d+\.\d+\.\d+`)
	return re.MatchString(banner)
}

// matchTLS checks if the banner starts with a TLS ClientHello byte pattern.
func matchTLS(banner string) bool {
	if len(banner) < 3 {
		return false
	}
	b := []byte(banner)
	// TLS ClientHello starts with 0x16 (handshake) 0x03 (major) 0x00-0x03 (minor)
	return b[0] == 0x16 && b[1] == 0x03 && b[2] <= 0x03
}

// preprocessBanner normalizes a raw banner for matching.
func preprocessBanner(banner string) string {
	// Trim whitespace
	b := strings.TrimSpace(banner)
	// Normalize line endings: \r\n → \n
	b = strings.ReplaceAll(b, "\r\n", "\n")
	// Truncate banners larger than 64KB
	if len(b) > 65536 {
		b = b[:65536]
	}
	return b
}


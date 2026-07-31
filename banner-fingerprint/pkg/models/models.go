// Package models defines all shared data structures used across the banner fingerprint system.
// Every other module imports and depends on the types defined here — do not define
// implicit conventions outside this package.
package models

// ======================== Input Layer ========================

// ScanRequest represents a single raw network scan record.
type ScanRequest struct {
	IP     string `json:"ip"`     // required, IPv4 or IPv6
	Port   int    `json:"port"`   // required, 1–65535
	Banner string `json:"banner"` // raw banner string, may be empty (binary data included as-is)
}

// FingerprintRequest is the request body for POST /fingerprint.
type FingerprintRequest struct {
	Scans []ScanRequest `json:"scans"` // max 1000 entries
}

// ======================== Output Layer ========================

// FingerprintResult represents the identification result for a single scan.
// All fields are always populated; unrecognised banners get Protocol="unknown".
type FingerprintResult struct {
	IP         string  `json:"ip"`
	Port       int     `json:"port"`
	Protocol   string  `json:"protocol"`   // protocol name, or "unknown"
	Product    string  `json:"product"`    // product name, empty if unknown
	Version    string  `json:"version"`    // version string, empty if unknown
	OSHint     string  `json:"os_hint"`    // OS hint, empty if unknown
	Confidence float64 `json:"confidence"` // confidence score [0, 1]
}

// FingerprintResponse is the response body for POST /fingerprint.
type FingerprintResponse struct {
	Results []FingerprintResult `json:"results"`
}

// ======================== Error / Health ========================

// ErrorResponse is the unified error response body.
type ErrorResponse struct {
	Error string `json:"error"`
}

// HealthResponse is the response body for GET /health.
type HealthResponse struct {
	Status      string `json:"status"`       // "ok"
	RulesLoaded int    `json:"rules_loaded"` // number of loaded rules
}

// ======================== Rule Engine Layer ========================

// MatcherDef describes a single regex matcher within a rule.
type MatcherDef struct {
	Pattern  string         `yaml:"pattern"`  // regex pattern (RE2 syntax)
	Flags    string         `yaml:"flags"`    // regex flags, e.g. "i" for case-insensitive
	Captures map[string]int `yaml:"captures"` // field name → capture group index (1-based)
}

// OSPatternDef describes an OS hint extraction rule.
type OSPatternDef struct {
	Pattern string `yaml:"pattern"` // regex to match OS hint
	Product string `yaml:"product"` // OS product name to output on match
}

// RuleDef is a single fingerprint rule, deserialised from rules.yaml.
type RuleDef struct {
	ID             string         `yaml:"id"`              // unique rule identifier
	Protocol       string         `yaml:"protocol"`        // protocol name
	Product        string         `yaml:"product"`         // product name (defaults to protocol if empty)
	Priority       int            `yaml:"priority"`        // higher = preferred when multiple rules match
	Matchers       []MatcherDef   `yaml:"matchers"`        // regex match chain (AND semantics for confidence boost)
	OSPatterns     []OSPatternDef `yaml:"os_patterns"`     // optional OS hint extraction patterns
	BaseConfidence float64        `yaml:"base_confidence"` // baseline confidence [0.5, 1.0]
	PortHints      []int          `yaml:"port_hints"`      // common ports for this protocol
}

// RulesFile is the top-level structure of rules.yaml.
type RulesFile struct {
	Rules []RuleDef `yaml:"rules"`
}

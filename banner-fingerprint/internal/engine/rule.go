package engine

import (
	"fmt"
	"io"
	"regexp"

	"github.com/banner-fingerprint/pkg/models"
	"gopkg.in/yaml.v3"
)

// CompiledRule is a RuleDef with pre-compiled regex patterns for efficient matching.
type CompiledRule struct {
	Rule     models.RuleDef
	Matchers []compiledMatcher
	OSRe     []compiledOSPattern
}

type compiledMatcher struct {
	Re       *regexp.Regexp
	Captures map[string]int // field name → capture group index (1-based)
}

type compiledOSPattern struct {
	Re      *regexp.Regexp
	Product string
}

// ParseRules reads YAML rules from an io.Reader and returns compiled rules.
func ParseRules(reader io.Reader) ([]CompiledRule, error) {
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("failed to read rules data: %w", err)
	}

	var rulesFile models.RulesFile
	if err := yaml.Unmarshal(data, &rulesFile); err != nil {
		return nil, fmt.Errorf("failed to unmarshal rules YAML: %w", err)
	}

	var compiled []CompiledRule
	for i, rule := range rulesFile.Rules {
		cr, err := compileRule(rule)
		if err != nil {
			return nil, fmt.Errorf("rule %q (index %d): %w", rule.ID, i, err)
		}
		compiled = append(compiled, cr)
	}

	return compiled, nil
}

func compileRule(rule models.RuleDef) (CompiledRule, error) {
	if rule.ID == "" {
		return CompiledRule{}, fmt.Errorf("rule ID is required")
	}
	if rule.Protocol == "" {
		return CompiledRule{}, fmt.Errorf("rule %q: protocol is required", rule.ID)
	}

	// Default product to protocol if empty
	if rule.Product == "" {
		rule.Product = rule.Protocol
	}

	// Default base_confidence to 0.8 if not set
	if rule.BaseConfidence == 0 {
		rule.BaseConfidence = 0.8
	}

	// Compile matchers
	var matchers []compiledMatcher
	for j, m := range rule.Matchers {
		re, err := compileRegex(m.Pattern, m.Flags)
		if err != nil {
			return CompiledRule{}, fmt.Errorf("rule %q matcher %d: %w", rule.ID, j, err)
		}
		matchers = append(matchers, compiledMatcher{
			Re:       re,
			Captures: m.Captures,
		})
	}

	// Compile OS patterns
	var osPatterns []compiledOSPattern
	for j, osp := range rule.OSPatterns {
		re, err := compileRegex(osp.Pattern, "")
		if err != nil {
			return CompiledRule{}, fmt.Errorf("rule %q os_pattern %d: %w", rule.ID, j, err)
		}
		osPatterns = append(osPatterns, compiledOSPattern{
			Re:      re,
			Product: osp.Product,
		})
	}

	return CompiledRule{
		Rule:     rule,
		Matchers: matchers,
		OSRe:     osPatterns,
	}, nil
}

func compileRegex(pattern string, flags string) (*regexp.Regexp, error) {
	if pattern == "" {
		return nil, fmt.Errorf("pattern is empty")
	}
	prefix := ""
	if flags != "" {
		prefix = "(?" + flags + ")"
	}
	return regexp.Compile(prefix + pattern)
}

package main

import (
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// RewriteRule models an RE2 regex path rewrite or HTTP redirect:
//   - Internal rewrite: `^/old/(.*)$=/new/$1`
//   - HTTP redirect:    `^/blog/(.*)$=https://blog.example.com/$1:301`
type RewriteRule struct {
	Raw        string
	Pattern    *regexp.Regexp
	Target     string
	StatusCode int // 0 = internal URI rewrite; 301/302/307/308 = external HTTP redirect
}

func ParseRewriteRules(specs []string) ([]RewriteRule, error) {
	var rules []RewriteRule
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		eqIdx := strings.Index(spec, "=")
		if eqIdx <= 0 {
			return nil, fmt.Errorf("invalid -rewrite rule %q (expected <regex>=<target>[:301|302|307|308])", spec)
		}
		patStr := strings.TrimSpace(spec[:eqIdx])
		rhs := strings.TrimSpace(spec[eqIdx+1:])
		if rhs == "" {
			return nil, fmt.Errorf("empty replacement in -rewrite rule %q", spec)
		}

		statusCode := 0
		for _, code := range []int{
			http.StatusMovedPermanently,  // 301
			http.StatusFound,             // 302
			http.StatusTemporaryRedirect, // 307
			http.StatusPermanentRedirect, // 308
		} {
			suffix := ":" + strconv.Itoa(code)
			if strings.HasSuffix(rhs, suffix) {
				statusCode = code
				rhs = strings.TrimSuffix(rhs, suffix)
				break
			}
		}

		// Auto-promote full http(s):// targets without an explicit code to 302 Found.
		if statusCode == 0 && (strings.HasPrefix(rhs, "http://") || strings.HasPrefix(rhs, "https://")) {
			statusCode = http.StatusFound
		}

		re, err := regexp.Compile(patStr)
		if err != nil {
			return nil, fmt.Errorf("invalid regex %q in -rewrite: %w", patStr, err)
		}
		rules = append(rules, RewriteRule{
			Raw:        spec,
			Pattern:    re,
			Target:     rhs,
			StatusCode: statusCode,
		})
	}
	return rules, nil
}

// EvaluateRewritesWithRule tests `reqPath` against rules in order, returning
// (expandedTarget, statusCode, configuredRuleTarget, matched).
func EvaluateRewritesWithRule(reqPath string, rules []RewriteRule) (string, int, string, bool) {
	for _, rule := range rules {
		loc := rule.Pattern.FindStringSubmatchIndex(reqPath)
		if loc == nil {
			continue
		}
		var dst []byte
		dst = rule.Pattern.ExpandString(dst, rule.Target, reqPath, loc)
		return string(dst), rule.StatusCode, rule.Target, true
	}
	return "", 0, "", false
}

// EvaluateRewrites tests `reqPath` against rules in order, returning (newTarget, statusCode, matched).
func EvaluateRewrites(reqPath string, rules []RewriteRule) (string, int, bool) {
	target, code, _, matched := EvaluateRewritesWithRule(reqPath, rules)
	return target, code, matched
}

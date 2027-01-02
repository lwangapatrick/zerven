package ingress

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

type ipACLAction uint8

const (
	ipACLDeny ipACLAction = iota
	ipACLAllow
)

type ipACLRule struct {
	action   ipACLAction
	matchAll bool
	prefix   netip.Prefix
}

func (r ipACLRule) matches(addr netip.Addr) bool {
	if r.matchAll {
		return true
	}
	if !addr.IsValid() {
		return false
	}
	return r.prefix.Contains(addr)
}

type ipACLScope struct {
	prefix       RoutePrefix
	foldedPrefix RoutePrefix
	rules        []ipACLRule
}

// IPAccessControl enforces first-match-wins IPv4/IPv6/CIDR allow & deny rules,
// matching NGINX ngx_http_access_module semantics: the most-specific matching
// `/prefix/=` scope governs the path (falling back to global rules when no scoped
// prefix matches), and within the selected scope rules evaluate in declaration order
// (defaulting to allow if no rule in that scope matches).
type IPAccessControl struct {
	scoped []ipACLScope // sorted longest RoutePrefix first
	global []ipACLRule
}

func parseOneIPACLTarget(raw string) (matchAll bool, pfx netip.Prefix, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false, netip.Prefix{}, errors.New("missing IP, CIDR, or 'all'")
	}
	if strings.EqualFold(s, "all") {
		return true, netip.Prefix{}, nil
	}
	if strings.Contains(s, "/") {
		parsed, pErr := netip.ParsePrefix(s)
		if pErr != nil {
			return false, netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", raw, pErr)
		}
		normAddr := parsed.Addr().Unmap()
		bits := parsed.Bits()
		if parsed.Addr().Is4In6() && bits >= 96 {
			bits -= 96
		}
		return false, netip.PrefixFrom(normAddr, bits).Masked(), nil
	}
	addr, aErr := netip.ParseAddr(strings.Trim(s, "[]"))
	if aErr != nil {
		return false, netip.Prefix{}, fmt.Errorf("invalid IP address %q: %w", raw, aErr)
	}
	addr = addr.Unmap()
	return false, netip.PrefixFrom(addr, addr.BitLen()), nil
}

func parseScopedIPACLSpec(rawSpec string) (hasPrefix bool, rp RoutePrefix, rule ipACLRule, err error) {
	s := strings.TrimSpace(rawSpec)
	if eq := strings.IndexByte(s, '='); eq > 0 {
		lhs := strings.TrimSpace(s[:eq])
		if strings.HasPrefix(lhs, "/") {
			parsedRP, pErr := ParseRoutePrefix(lhs)
			if pErr != nil {
				return false, RoutePrefix{}, ipACLRule{}, fmt.Errorf("ip-acl prefix %q: %w", lhs, pErr)
			}
			s = strings.TrimSpace(s[eq+1:])
			if parsedRP.Clean() != "/" {
				hasPrefix = true
				rp = parsedRP
			}
		}
	}

	verb, target, ok := strings.Cut(s, " ")
	if !ok {
		verb, target, ok = strings.Cut(s, "\t")
	}
	if !ok {
		return false, RoutePrefix{}, ipACLRule{}, fmt.Errorf("invalid ip-acl rule %q (expected '[/prefix/=]allow <ip|cidr|all>' or '[/prefix/=]deny <ip|cidr|all>')", rawSpec)
	}

	var action ipACLAction
	switch strings.ToLower(strings.TrimSpace(verb)) {
	case "allow":
		action = ipACLAllow
	case "deny":
		action = ipACLDeny
	default:
		return false, RoutePrefix{}, ipACLRule{}, fmt.Errorf("invalid ip-acl action %q in %q (expected 'allow' or 'deny')", verb, rawSpec)
	}

	matchAll, pfx, tErr := parseOneIPACLTarget(target)
	if tErr != nil {
		return false, RoutePrefix{}, ipACLRule{}, fmt.Errorf("ip-acl %q: %w", rawSpec, tErr)
	}
	return hasPrefix, rp, ipACLRule{
		action:   action,
		matchAll: matchAll,
		prefix:   pfx,
	}, nil
}

// ParseIPAccessControl compiles declarative `-ip-acl` / `"ip-acl"` specifications.
func ParseIPAccessControl(specs []string) (*IPAccessControl, error) {
	var global []ipACLRule
	scopeIndex := make(map[string]int)
	var scoped []ipACLScope

	for _, raw := range specs {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		hasPrefix, rp, rule, err := parseScopedIPACLSpec(raw)
		if err != nil {
			return nil, err
		}
		if !hasPrefix {
			global = append(global, rule)
			continue
		}
		key := FoldPathForScopeMatch(rp.Clean())
		idx, exists := scopeIndex[key]
		if !exists {
			idx = len(scoped)
			scopeIndex[key] = idx
			scoped = append(scoped, ipACLScope{
				prefix:       rp,
				foldedPrefix: RoutePrefix{clean: key},
			})
		}
		scoped[idx].rules = append(scoped[idx].rules, rule)
	}

	if len(global) == 0 && len(scoped) == 0 {
		return nil, nil
	}
	SortByRoutePrefixDesc(scoped, func(s ipACLScope) RoutePrefix { return s.prefix })
	return &IPAccessControl{
		scoped: scoped,
		global: global,
	}, nil
}

func evaluateIPACLRules(rules []ipACLRule, addr netip.Addr) bool {
	if !addr.IsValid() {
		for _, r := range rules {
			if r.matchAll {
				return r.action == ipACLAllow
			}
			if r.action == ipACLDeny {
				return false
			}
		}
		return true
	}
	for _, r := range rules {
		if r.matches(addr) {
			return r.action == ipACLAllow
		}
	}
	return true
}

func (acl *IPAccessControl) rulesForPath(cp CanonicalPath) []ipACLRule {
	if len(acl.scoped) > 0 {
		folded := CanonicalPath{clean: FoldPathForScopeMatch(cp.Clean())}
		for i := range acl.scoped {
			if acl.scoped[i].prefix.Matches(cp) || acl.scoped[i].foldedPrefix.Matches(folded) {
				return acl.scoped[i].rules
			}
		}
	}
	return acl.global
}

// HasScopedPrefix reports whether acl declares a scoped rule matching foldedCleanPrefix (e.g. "/index.html").
func (acl *IPAccessControl) HasScopedPrefix(foldedCleanPrefix string) bool {
	if acl == nil {
		return false
	}
	for i := range acl.scoped {
		if acl.scoped[i].foldedPrefix.Clean() == foldedCleanPrefix {
			return true
		}
	}
	return false
}

// Allows reports whether clientIP is permitted to access cp under acl.
func (acl *IPAccessControl) Allows(cp CanonicalPath, clientIP string) bool {
	if acl == nil {
		return true
	}
	rules := acl.rulesForPath(cp)
	if len(rules) == 0 {
		return true
	}
	var addr netip.Addr
	if trimmed := strings.Trim(strings.TrimSpace(clientIP), "[]"); trimmed != "" {
		if pct := strings.IndexByte(trimmed, '%'); pct > 0 {
			trimmed = trimmed[:pct]
		}
		if parsed, err := netip.ParseAddr(trimmed); err == nil {
			addr = parsed.Unmap()
		}
	}
	return evaluateIPACLRules(rules, addr)
}

package approval

import (
	"net/http"

	"github.com/brexhq/CrabTrap/pkg/types"
)

// staticURLMatches reports whether a single allow rule with the given pattern
// and match type matches urlStr. Kept as a test helper so the table tests can
// describe a rule as (url, pattern, match type).
func staticURLMatches(urlStr, pattern, matchType string) bool {
	_, action := MatchesStaticRules("GET", urlStr, []types.StaticRule{{URLPattern: pattern, MatchType: matchType}})
	return action == "allow"
}

// staticDenyMatches is staticURLMatches for a deny rule.
func staticDenyMatches(urlStr, pattern, matchType string) bool {
	_, action := MatchesStaticRules("GET", urlStr, []types.StaticRule{{URLPattern: pattern, MatchType: matchType, Action: "deny"}})
	return action == "deny"
}

// staticRuleMatches reports whether rule matches req.
func staticRuleMatches(rule types.StaticRule, req *http.Request) bool {
	matched, _ := matchStaticRules(req.Method, req.URL, []types.StaticRule{rule})
	return matched
}

func ruleCacheLen() int {
	ruleCache.RLock()
	n := len(ruleCache.m)
	ruleCache.RUnlock()
	return n
}

func resetRuleCache() {
	ruleCache.Lock()
	ruleCache.m = make(map[string]ruleCacheEntry)
	ruleCache.Unlock()
}

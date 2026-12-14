package approval

import (
	"bufio"
	"net/http"
	"strings"
	"testing"

	"github.com/brexhq/CrabTrap/pkg/types"
)

// readProxyRequest parses a raw request the way the proxy receives it. A
// plain HTTP proxy request carries an absolute-form target, which
// http.ReadRequest parses into URL.Scheme and URL.Host.
func readProxyRequest(t *testing.T, raw string) *http.Request {
	t.Helper()
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatalf("ReadRequest(%q): %v", raw, err)
	}
	return req
}

// TestStaticRuleHostComesFromParsedURL checks that a rule sees the host the
// proxy forwards to. The matcher used to re-serialise the URL and split it
// by hand, so a "?" in an absolute-form target let the query pose as part of
// the host, and an allow rule skipped the judge for a different host.
func TestStaticRuleHostComesFromParsedURL(t *testing.T) {
	allow := types.StaticRule{URLPattern: "*.corp.test/*", MatchType: "glob", Action: "allow"}

	req := readProxyRequest(t, "GET http://evil.test?x.corp.test/ HTTP/1.1\r\nHost: evil.test\r\n\r\n")
	if req.URL.Hostname() != "evil.test" {
		t.Fatalf("precondition: parsed host = %q, want evil.test", req.URL.Hostname())
	}
	if staticRuleMatches(allow, req) {
		t.Error("allow rule *.corp.test/* matched a request to evil.test")
	}

	for _, u := range []string{
		"http://evil.test?x.corp.test/",
		"https://evil.test/?x=.corp.test/",
		"https://evil.test/x.corp.test/",
		"https://api.corp.test@evil.test/",
		"https://u%40api.corp.test@evil.test/",
	} {
		if staticURLMatches(u, "*.corp.test/*", "glob") {
			t.Errorf("glob *.corp.test/* matched %q, whose host is evil.test", u)
		}
		if staticURLMatches(u, "https://api.corp.test", "prefix") {
			t.Errorf("prefix https://api.corp.test matched %q, whose host is evil.test", u)
		}
	}

	// Positive control.
	req = readProxyRequest(t, "GET http://api.corp.test/?x=1 HTTP/1.1\r\nHost: api.corp.test\r\n\r\n")
	if !staticRuleMatches(allow, req) {
		t.Error("allow rule *.corp.test/* did not match a request to api.corp.test")
	}
}

// TestStaticRuleNewlineInPath checks that a decoded newline cannot switch off
// a glob rule. In a Go regexp "." does not match "\n" unless (?s) is set.
func TestStaticRuleNewlineInPath(t *testing.T) {
	for _, u := range []string{
		"https://api.corp.test/admin/%0Ausers",
		"https://api.corp.test/admin/x?q=%0A",
		"https://api.corp.test/admin/%0D%0A",
	} {
		if !staticDenyMatches(u, "api.corp.test/admin/*", "glob") {
			t.Errorf("deny glob api.corp.test/admin/* did not match %q", u)
		}
	}
}

// TestStaticRuleHostSpellings checks that spellings of the same host and port
// match the same rules: a trailing dot on the host, a zero-padded port, and
// the default port written out or left implicit.
func TestStaticRuleHostSpellings(t *testing.T) {
	cases := []struct {
		url  string
		want bool
	}{
		{"https://blocked.example/x", true},
		{"https://blocked.example./x", true},
		{"https://BLOCKED.Example./x", true},
		{"https://blocked.example:443/x", true},
		{"https://blocked.example:0443/x", true},
		{"https://blocked.example.:00443/x", true},
		{"https://blocked.example:/x", true}, // empty port is the default (RFC 3986, section 3.2.3)
		{"https://blocked.example:8443/x", false},
		{"http://blocked.example/x", false}, // different scheme
	}
	for _, tc := range cases {
		if got := staticDenyMatches(tc.url, "https://blocked.example", "prefix"); got != tc.want {
			t.Errorf("deny prefix on %q = %v, want %v", tc.url, got, tc.want)
		}
	}

	// glob ignores the scheme, so port 443 is only the default for https.
	for _, u := range []string{"https://blocked.example./x", "https://blocked.example:0443/x", "http://blocked.example:080/x"} {
		if !staticDenyMatches(u, "blocked.example/*", "glob") {
			t.Errorf("deny glob blocked.example/* did not match %q", u)
		}
	}

	// A pattern may carry the same spellings.
	for _, p := range []string{"https://blocked.example./", "https://blocked.example:0443/", "HTTPS://Blocked.Example:443/", "https://blocked.example:/"} {
		if !staticDenyMatches("https://blocked.example/x", p, "prefix") {
			t.Errorf("deny prefix %q did not match https://blocked.example/x", p)
		}
	}
}

// TestStaticRuleDotSegments checks how rules treat "." and ".." segments and
// repeated slashes, which servers often resolve before routing. A deny rule
// matches if the path matches either as sent or after cleaning; an allow rule
// only if it matches both ways.
func TestStaticRuleDotSegments(t *testing.T) {
	t.Run("allow prefix does not cover an escape from its subtree", func(t *testing.T) {
		for _, u := range []string{
			"https://api.corp.test/repos/myorg/../../admin",
			"https://api.corp.test/repos/myorg/%2e%2e/%2e%2e/admin",
			"https://api.corp.test/repos/myorg/./../../admin",
			"https://api.corp.test/repos/myorg%2F..%2F..%2Fadmin",
		} {
			if staticURLMatches(u, "https://api.corp.test/repos/myorg/", "prefix") {
				t.Errorf("allow prefix /repos/myorg/ matched %q", u)
			}
		}
	})

	t.Run("deny prefix catches paths that resolve to it", func(t *testing.T) {
		for _, u := range []string{
			"https://api.corp.test/admin",
			"https://api.corp.test/./admin",
			"https://api.corp.test/x/../admin",
			"https://api.corp.test//admin",
			"https://api.corp.test/%2e/admin",
			"https://api.corp.test/admin/./users",
		} {
			if !staticDenyMatches(u, "https://api.corp.test/admin", "prefix") {
				t.Errorf("deny prefix /admin did not match %q", u)
			}
		}
	})

	t.Run("deny glob catches paths that resolve to it", func(t *testing.T) {
		for _, u := range []string{"https://api.corp.test/x/../admin/users", "https://api.corp.test//admin/users"} {
			if !staticDenyMatches(u, "api.corp.test/admin/*", "glob") {
				t.Errorf("deny glob /admin/* did not match %q", u)
			}
		}
	})

	t.Run("allow still matches dot segments inside its subtree", func(t *testing.T) {
		for _, u := range []string{
			"https://api.corp.test/repos/myorg/a/../b",
			"https://api.corp.test/repos/myorg/./b",
		} {
			if !staticURLMatches(u, "https://api.corp.test/repos/myorg/", "prefix") {
				t.Errorf("allow prefix /repos/myorg/ did not match %q", u)
			}
		}
	})

	t.Run("dot segments in the query are left alone", func(t *testing.T) {
		if !staticURLMatches("https://api.corp.test/repos/myorg/x?p=../../admin", "https://api.corp.test/repos/myorg/", "prefix") {
			t.Error("allow prefix did not match a request with '..' only in its query")
		}
	})
}

// TestStaticRuleBehaviourChanges pins the intended differences from the
// string matcher that the parsed matcher replaced, plus a few boundaries that
// the old matcher already had and the new one must keep.
func TestStaticRuleBehaviourChanges(t *testing.T) {
	cases := []struct {
		name      string
		url       string
		pattern   string
		matchType string
		want      bool
	}{
		// Changed: an empty path is "/" (RFC 9110, section 4.2.3).
		{"exact host-only pattern matches /", "https://api.example.com/", "https://api.example.com", "exact", true},
		{"exact host-only url matches /", "https://api.example.com", "https://api.example.com/", "exact", true},
		{"glob host-only pattern matches /", "https://api.example.com/", "api.example.com", "glob", true},
		{"glob /* matches an empty path", "https://api.example.com", "api.example.com/*", "glob", true},

		// Changed: a schemeless glob with a port is compared with the
		// request's port, implied by its scheme when absent. These globs
		// used to match nothing.
		{"glob :443 matches https", "https://api.example.com/x", "api.example.com:443/*", "glob", true},
		{"glob :443 does not match http", "http://api.example.com/x", "api.example.com:443/*", "glob", false},
		{"glob :8443 matches :8443", "https://api.example.com:8443/x", "api.example.com:8443/*", "glob", true},

		// Unchanged: a glob whose port is its own scheme's default treats the
		// port as absent, and a glob ignores the scheme, so it matches any
		// request on its scheme's default port.
		{"glob https :443 matches https", "https://api.example.com/x", "https://api.example.com:443/*", "glob", true},
		{"glob https :443 matches http", "http://api.example.com/x", "https://api.example.com:443/*", "glob", true},
		{"glob http :80 matches https", "https://api.example.com/x", "http://api.example.com:80/*", "glob", true},
		{"glob https :443 does not match http :443", "http://api.example.com:443/x", "https://api.example.com:443/*", "glob", false},
		{"glob https :8443 matches only :8443", "https://api.example.com/x", "https://api.example.com:8443/*", "glob", false},

		// Changed: userinfo is not part of the host, so a request with
		// userinfo matches rules for the host it is sent to.
		{"userinfo request matches its real host", "https://user@api.example.com/v1", "https://api.example.com/", "prefix", true},

		// Unchanged: prefix rules match on a path-segment boundary (#43).
		{"prefix /v1 matches /v1/x", "https://api.example.com/v1/x", "https://api.example.com/v1", "prefix", true},
		{"prefix /v1 matches /v1?x", "https://api.example.com/v1?x=1", "https://api.example.com/v1", "prefix", true},
		{"prefix /v1 does not match /v1beta", "https://api.example.com/v1beta", "https://api.example.com/v1", "prefix", false},
		{"prefix ending in / matches anything after", "https://api.example.com/v1beta", "https://api.example.com/", "prefix", true},

		// Unchanged: an authority-position "*" does not reach the port.
		{"glob host star does not match a port", "https://api.github.com:8443/x", "api.github.com*/*", "glob", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := staticURLMatches(tc.url, tc.pattern, tc.matchType); got != tc.want {
				t.Errorf("staticURLMatches(%q, %q, %q) = %v, want %v", tc.url, tc.pattern, tc.matchType, got, tc.want)
			}
		})
	}
}

// TestStaticRuleInvalidPatterns checks patterns the parser rejects. They fail
// validation, and a stored rule that does not parse never matches.
func TestStaticRuleInvalidPatterns(t *testing.T) {
	cases := []struct {
		name      string
		pattern   string
		matchType string
	}{
		{"prefix without scheme", "api.example.com/", "prefix"},
		{"exact without scheme", "api.example.com/x", "exact"},
		{"empty match type without scheme", "api.example.com/", ""},
		{"userinfo", "https://user@api.example.com/", "prefix"},
		{"glob userinfo", "user@api.example.com/*", "glob"},
		{"no host", "https:///x", "prefix"},
		{"bad port", "https://api.example.com:44x3/", "prefix"},
		{"port out of range", "https://api.example.com:70000/", "prefix"},
		{"unterminated IPv6", "https://[::1/", "prefix"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := types.StaticRule{URLPattern: tc.pattern, MatchType: tc.matchType, Action: "deny"}
			if err := ValidateStaticRules([]types.StaticRule{rule}); err == nil {
				t.Errorf("ValidateStaticRules accepted %q", tc.pattern)
			}
			if matched, _ := MatchesStaticRules("GET", "https://api.example.com/x", []types.StaticRule{rule}); matched {
				t.Errorf("invalid pattern %q matched", tc.pattern)
			}
		})
	}
}

// TestStaticRuleIPv6 checks bracketed IPv6 literals in patterns and requests.
func TestStaticRuleIPv6(t *testing.T) {
	if !staticURLMatches("https://[2001:db8::1]/x", "https://[2001:db8::1]/", "prefix") {
		t.Error("IPv6 prefix rule did not match")
	}
	if !staticURLMatches("https://[2001:DB8::1]:443/x", "https://[2001:db8::1]:443/", "prefix") {
		t.Error("IPv6 prefix rule with default port did not match")
	}
	if staticURLMatches("https://[2001:db8::1]:8443/x", "https://[2001:db8::1]/", "prefix") {
		t.Error("IPv6 prefix rule matched a non-default port")
	}
}

// TestStaticRuleRequestWithoutHost checks that a request URL with no host,
// such as an origin-form target that never had its host filled in, matches
// no rule.
func TestStaticRuleRequestWithoutHost(t *testing.T) {
	req := readProxyRequest(t, "GET /admin HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
	rule := types.StaticRule{URLPattern: "*.example.com/*", MatchType: "glob", Action: "allow"}
	if staticRuleMatches(rule, req) {
		t.Error("rule matched a request URL with no host")
	}
}

func TestCleanPath(t *testing.T) {
	cases := map[string]string{
		"/":                  "/",
		"/a/b":               "/a/b",
		"/a/b/":              "/a/b/",
		"//a":                "/a",
		"/a//b":              "/a/b",
		"/./a":               "/a",
		"/a/.":               "/a/",
		"/a/..":              "/",
		"/a/../b":            "/b",
		"/../../a":           "/a",
		"/a/b/../../../c/":   "/c/",
		"/a/./b/../c":        "/a/c",
		"/a/...":             "/a/...",
		"/a/..b":             "/a/..b",
		"/repos/myorg/../..": "/",
	}
	for in, want := range cases {
		if got := cleanPath(in); got != want {
			t.Errorf("cleanPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func BenchmarkMatchStaticRules(b *testing.B) {
	var rules []types.StaticRule
	for i := 0; i < 10; i++ {
		rules = append(rules,
			types.StaticRule{URLPattern: "*.corp.test/repos/*", MatchType: "glob"},
			types.StaticRule{URLPattern: "https://api.corp.test/admin", MatchType: "prefix", Action: "deny"},
		)
	}
	req := readProxyRequest(&testing.T{}, "GET https://api.corp.test/repos/myorg/thing?x=1 HTTP/1.1\r\nHost: api.corp.test\r\n\r\n")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		matchStaticRules("GET", req.URL, rules)
	}
}

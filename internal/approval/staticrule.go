package approval

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/brexhq/CrabTrap/pkg/types"
)

// Static rules are parsed once into a compiledRule and matched against the
// fields of the already-parsed request URL (scheme, host, port, path). The
// request URL is never re-serialised and re-split as a string, so the host a
// rule sees is the host the proxy forwards to: a "?" or "#" in the request
// cannot move part of the query into the host, and spelling variants of the
// same host (case, a trailing dot, a zero-padded port) compare equal.

// compiledRule is the parsed form of a types.StaticRule URL pattern.
type compiledRule struct {
	matchType string         // "prefix" | "exact" | "glob"
	scheme    string         // lower case; "" for glob, which ignores the scheme
	host      string         // normalised literal host; used when hostRe is nil
	hostRe    *regexp.Regexp // glob hosts containing "*"
	port      int            // 0 = the default port of the request's scheme
	path      string         // path+query for prefix and exact, as written
	pathRe    *regexp.Regexp // glob path+query
}

// requestTarget is the normalised form of a request URL that rules match on.
type requestTarget struct {
	scheme string
	host   string
	port   int
	// raw is the path (plus query and fragment) decoded once. cleaned is
	// the same with dot segments resolved and repeated slashes collapsed.
	raw     string
	cleaned string
}

// normalizeMatchType maps the empty and unrecognised match types to
// "prefix", which is how they have always been matched.
func normalizeMatchType(matchType string) string {
	switch matchType {
	case "exact", "glob":
		return matchType
	default:
		return "prefix"
	}
}

// defaultPort returns the port a scheme implies when the URL names none,
// or 0 for schemes without a well-known default.
func defaultPort(scheme string) int {
	switch scheme {
	case "https", "wss":
		return 443
	case "http", "ws":
		return 80
	}
	return 0
}

// normalizeHost folds case (RFC 4343) and drops one trailing dot: a
// fully-qualified "example.com." reaches the same server as "example.com".
func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// parsePort parses a decimal port. Leading zeros are allowed ("0443" is
// port 443, as the dialer treats it), signs and other characters are not.
func parsePort(s string) (int, error) {
	if s == "" {
		return 0, errors.New("empty port")
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("port %q is not a number", s)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %q is out of range", s)
	}
	return n, nil
}

// decodeOnce percent-decodes s a single time. It does not decode
// recursively, so "%2561" becomes "%61", not "a". On a decode error s is
// returned unchanged.
func decodeOnce(s string) string {
	if d, err := url.PathUnescape(s); err == nil {
		return d
	}
	return s
}

// cleanPath resolves "." and ".." segments (RFC 3986, section 5.2.4) and
// collapses repeated slashes, keeping a trailing slash. p must start with
// "/". Upstream servers often apply some or all of these rewrites before
// routing, so "/x/../admin" and "//admin" can both reach "/admin".
func cleanPath(p string) string {
	segs := strings.Split(p, "/")[1:]
	out := make([]string, 0, len(segs))
	trailing := false
	for i, s := range segs {
		last := i == len(segs)-1
		switch s {
		case "", ".":
			trailing = last
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			trailing = last
		default:
			out = append(out, s)
			trailing = false
		}
	}
	res := "/" + strings.Join(out, "/")
	if trailing && len(out) > 0 {
		res += "/"
	}
	return res
}

// splitPatternHostPort splits a pattern authority into host and port,
// handling bracketed IPv6 literals.
func splitPatternHostPort(authority string) (host, port string, err error) {
	if strings.HasPrefix(authority, "[") {
		end := strings.Index(authority, "]")
		if end < 0 {
			return "", "", errors.New("unterminated IPv6 literal")
		}
		host, rest := authority[1:end], authority[end+1:]
		if rest == "" {
			return host, "", nil
		}
		if rest[0] != ':' {
			return "", "", errors.New("unexpected text after IPv6 literal")
		}
		return host, rest[1:], nil
	}
	if i := strings.LastIndex(authority, ":"); i >= 0 {
		return authority[:i], authority[i+1:], nil
	}
	return authority, "", nil
}

// compileRule parses a URL pattern into a compiledRule.
func compileRule(pattern, matchType string) (*compiledRule, error) {
	c := &compiledRule{matchType: normalizeMatchType(matchType)}

	rest := pattern
	patternScheme := ""
	if i := strings.Index(rest, "://"); i >= 0 {
		patternScheme = strings.ToLower(rest[:i])
		// Glob patterns match any scheme, as before; the scheme, if
		// written, only decides which port is its default below.
		if c.matchType != "glob" {
			c.scheme = patternScheme
		}
		rest = rest[i+len("://"):]
	} else if c.matchType != "glob" {
		return nil, errors.New("prefix and exact patterns must start with a scheme, such as https://")
	}

	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority, pathPart := rest[:end], rest[end:]
	if strings.Contains(authority, "@") {
		return nil, errors.New("pattern must not contain userinfo ('@')")
	}
	host, portStr, err := splitPatternHostPort(authority)
	if err != nil {
		return nil, err
	}
	host = normalizeHost(host)
	if host == "" {
		return nil, errors.New("pattern has no host")
	}
	// An empty port ("host:") is the default port (RFC 3986, section 3.2.3),
	// as it is for request URLs.
	if portStr != "" {
		if c.port, err = parsePort(portStr); err != nil {
			return nil, err
		}
		// A port that is the pattern scheme's own default is the same as
		// no port: it matches the default port of the request's scheme.
		// For a glob this keeps "https://host:443/*" matching
		// "http://host/x", as it did before patterns were parsed.
		if patternScheme != "" && c.port == defaultPort(patternScheme) {
			c.port = 0
		}
	}

	if c.matchType == "glob" && strings.Contains(host, "*") {
		if c.hostRe, err = globHostRegexp(host); err != nil {
			return nil, err
		}
	} else {
		c.host = host
	}

	// An empty path is "/" on the wire (RFC 9110, section 4.2.3).
	if pathPart == "" || pathPart[0] != '/' {
		pathPart = "/" + pathPart
	}
	if c.matchType == "glob" {
		if c.pathRe, err = globPathRegexp(pathPart); err != nil {
			return nil, err
		}
	} else {
		// Pattern literals are compared as written; only the request is
		// percent-decoded. Decoding the pattern too would change what a
		// stored rule such as "/%61dmin" means.
		c.path = pathPart
	}
	return c, nil
}

// globHostRegexp compiles a glob host. A leading "*." matches any number of
// subdomain labels, including none, so "*.example.com" also matches
// "example.com". Any other "*" matches within a single label. A "*." past
// the start compiles to a literal dot, so "api.*.com" matches no real host.
// ValidateStaticRules rejects all but the leading form; the rest is kept so
// that rules stored before that validation still match as they did.
//
// The regexp runs against a host the URL parser already split out, so it
// cannot see the path or query.
func globHostRegexp(host string) (*regexp.Regexp, error) {
	var sb strings.Builder
	sb.WriteString("^")
	if strings.HasPrefix(host, "*.") {
		sb.WriteString(`(?:[^.]+\.)*`)
		host = host[2:]
	}
	for i := 0; i < len(host); i++ {
		switch {
		case host[i] == '*' && i+1 < len(host) && host[i+1] == '.':
			sb.WriteString(`\.`)
			i++
		case host[i] == '*':
			sb.WriteString(`[^.]*`)
		default:
			sb.WriteString(regexp.QuoteMeta(host[i : i+1]))
		}
	}
	sb.WriteString("$")
	return regexp.Compile(sb.String())
}

// globPathRegexp compiles a glob path+query, where "*" matches any run of
// characters including "/" and newlines. The literal parts are compared as
// written, like prefix and exact patterns.
func globPathRegexp(pathPart string) (*regexp.Regexp, error) {
	parts := strings.Split(pathPart, "*")
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	// (?s) lets ".*" match a newline, so a decoded "%0A" in the request
	// cannot stop a rule from matching.
	return regexp.Compile(`(?s)^` + strings.Join(parts, ".*") + `$`)
}

// newRequestTarget normalises a request URL for matching. It returns false
// for a URL with no host or an unusable port, which no rule matches.
func newRequestTarget(u *url.URL) (requestTarget, bool) {
	if u == nil || u.Host == "" {
		return requestTarget{}, false
	}
	t := requestTarget{
		scheme: strings.ToLower(u.Scheme),
		host:   normalizeHost(u.Hostname()),
	}
	t.port = defaultPort(t.scheme)
	if p := u.Port(); p != "" {
		n, err := parsePort(p)
		if err != nil {
			return requestTarget{}, false
		}
		t.port = n
	}

	path := decodeOnce(u.EscapedPath())
	if path == "" || path[0] != '/' {
		path = "/" + path
	}
	suffix := ""
	if u.ForceQuery || u.RawQuery != "" {
		suffix = "?" + decodeOnce(u.RawQuery)
	}
	if u.Fragment != "" {
		suffix += "#" + decodeOnce(u.EscapedFragment())
	}
	t.raw = path + suffix
	t.cleaned = cleanPath(path) + suffix
	return t, true
}

// matches reports whether the rule matches t. Upstream servers differ in
// whether they resolve dot segments and repeated slashes, so the path is
// checked both as sent and cleaned: a deny rule matches if either form
// matches, and an allow rule only if both do.
func (c *compiledRule) matches(t *requestTarget, deny bool) bool {
	if c.scheme != "" && c.scheme != t.scheme {
		return false
	}
	if c.hostRe != nil {
		if !c.hostRe.MatchString(t.host) {
			return false
		}
	} else if c.host != t.host {
		return false
	}
	want := c.port
	if want == 0 {
		want = defaultPort(t.scheme)
	}
	if want != t.port {
		return false
	}

	if t.raw == t.cleaned {
		return c.matchPath(t.raw)
	}
	if deny {
		return c.matchPath(t.raw) || c.matchPath(t.cleaned)
	}
	return c.matchPath(t.raw) && c.matchPath(t.cleaned)
}

func (c *compiledRule) matchPath(p string) bool {
	switch c.matchType {
	case "exact":
		return p == c.path
	case "glob":
		return c.pathRe.MatchString(p)
	default:
		if !strings.HasPrefix(p, c.path) {
			return false
		}
		// A pattern ending in "/", "?" or "#" matches any continuation.
		// Otherwise the match has to end on a segment boundary, so a rule
		// for "/v1" matches "/v1" and "/v1/x" but not "/v1beta".
		switch c.path[len(c.path)-1] {
		case '/', '?', '#':
			return true
		}
		rem := p[len(c.path):]
		return rem == "" || rem[0] == '/' || rem[0] == '?' || rem[0] == '#'
	}
}

// matchStaticRules returns whether any rule matches the request, and if so
// the winning action ("allow" or "deny"). Deny takes priority over allow.
func matchStaticRules(method string, u *url.URL, rules []types.StaticRule) (matched bool, action string) {
	if len(rules) == 0 {
		return false, ""
	}
	t, ok := newRequestTarget(u)
	if !ok {
		return false, ""
	}
	var hasAllow, hasDeny bool
	for _, rule := range rules {
		if len(rule.Methods) > 0 {
			methodMatched := false
			for _, m := range rule.Methods {
				if strings.EqualFold(m, method) {
					methodMatched = true
					break
				}
			}
			if !methodMatched {
				continue
			}
		}
		c, err := cachedRule(rule.URLPattern, rule.MatchType)
		if err != nil {
			continue
		}
		deny := rule.Action == "deny"
		if c.matches(&t, deny) {
			if deny {
				hasDeny = true
			} else {
				hasAllow = true
			}
		}
	}
	if hasDeny {
		return true, "deny"
	}
	if hasAllow {
		return true, "allow"
	}
	return false, ""
}

// ruleCacheMaxSize is the maximum number of compiled rules to cache. The
// number of distinct patterns is small (set by admins), so 1024 is generous.
// When the cap is reached the whole cache is cleared; a miss only costs one
// compileRule call.
const ruleCacheMaxSize = 1024

type ruleCacheEntry struct {
	rule *compiledRule
	err  error
}

// ruleCache maps match type and pattern to the compiled rule. It is keyed by
// rule content, not policy ID, because draft policies can be edited in place.
var ruleCache = struct {
	sync.RWMutex
	m map[string]ruleCacheEntry
}{m: make(map[string]ruleCacheEntry)}

// cachedRule returns the compiled form of a pattern, compiling it on first use.
// A pattern that does not parse never matches.
func cachedRule(pattern, matchType string) (*compiledRule, error) {
	key := normalizeMatchType(matchType) + "\x00" + pattern

	ruleCache.RLock()
	e, ok := ruleCache.m[key]
	ruleCache.RUnlock()
	if ok {
		return e.rule, e.err
	}

	c, err := compileRule(pattern, matchType)

	ruleCache.Lock()
	defer ruleCache.Unlock()
	if existing, ok := ruleCache.m[key]; ok {
		return existing.rule, existing.err
	}
	if len(ruleCache.m) >= ruleCacheMaxSize {
		ruleCache.m = make(map[string]ruleCacheEntry)
	}
	ruleCache.m[key] = ruleCacheEntry{rule: c, err: err}
	return c, err
}

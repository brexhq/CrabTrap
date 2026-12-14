package approval

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/brexhq/CrabTrap/internal/judge"
	"github.com/brexhq/CrabTrap/pkg/types"
)

// contextKey is an unexported type for context keys in this package.
type contextKey string

// ContextKeyUserID is the context key used to pass the gateway user ID into CheckApproval.
const ContextKeyUserID contextKey = "user_id"

// ContextKeyLLMPolicy is the context key used to pass the per-user LLMPolicy into CheckApproval.
const ContextKeyLLMPolicy contextKey = "llm_policy"

// ContextKeyOriginalHeaders carries the request headers for the LLM judge evaluation.
const ContextKeyOriginalHeaders contextKey = "original_headers"

// ContextKeyOriginalBody carries the request body for the LLM judge evaluation.
const ContextKeyOriginalBody contextKey = "original_body"

// ContextKeyBufferedBody carries the raw request body bytes already buffered by
// the proxy. When present, CheckApproval must not read req.Body again because
// large uploads may still have an unread streaming tail attached to req.Body.
const ContextKeyBufferedBody contextKey = "buffered_body"

// DecisionObserver is notified about the final approval decision and the
// end-to-end pipeline latency. Implementations must be safe for concurrent
// use. The hook is optional: a nil observer disables recording. Kept as a
// small interface to avoid a dependency on internal/metrics from the approval
// package.
//
// Fires only on successful (non-error) returns from CheckApproval; malformed
// requests that error out before a decision is reached are excluded from both
// counter and histogram.
type DecisionObserver interface {
	OnApprovalDecision(outcome, mode string)
	OnApprovalLatency(mode, outcome string, d time.Duration)
}

// Manager orchestrates the approval decision flow
type Manager struct {
	judge        judge.Evaluator // nil if LLM mode disabled
	mode         string          // "llm" | "passthrough"
	fallbackMode string          // "deny" | "passthrough"

	observer DecisionObserver
}

// NewManager creates a new approval manager.
func NewManager() *Manager {
	return &Manager{
		mode: "llm",
	}
}

// SetMode configures the approval mode used by CheckApproval.
func (m *Manager) SetMode(mode string) {
	if mode == "" {
		mode = "llm"
	}
	m.mode = mode
}

// SetJudge configures the request evaluator (LLM judge, Jev cascade evaluator, etc.)
// and switches the manager to the given mode. A nil pointer (e.g. a nil
// *judge.LLMJudge) is treated as no judge, so requests use the fallback
// instead of panicking.
func (m *Manager) SetJudge(j judge.Evaluator, mode, fallbackMode string) {
	if j != nil {
		if v := reflect.ValueOf(j); v.Kind() == reflect.Pointer && v.IsNil() {
			j = nil
		}
	}
	m.judge = j
	m.SetMode(mode)
	m.fallbackMode = fallbackMode
}

// SetObserver attaches an optional observer that receives each decision. Must
// be called before the manager starts handling traffic; not intended for
// concurrent reconfiguration.
func (m *Manager) SetObserver(obs DecisionObserver) {
	m.observer = obs
}

// CheckApproval checks if a request should be allowed.
// In "llm" mode every request (including GET) is evaluated by the LLM judge; no caching.
// In "passthrough" mode every request is auto-approved.
func (m *Manager) CheckApproval(ctx context.Context, req *http.Request, requestID string, apiInfo *types.APIInfo) (types.ApprovalDecision, []byte, error) {
	start := time.Now()
	decision, body, err := m.checkApproval(ctx, req, requestID, apiInfo)
	if m.observer != nil && err == nil {
		outcome := string(decision.Decision)
		m.observer.OnApprovalDecision(outcome, m.mode)
		m.observer.OnApprovalLatency(m.mode, outcome, time.Since(start))
	}
	return decision, body, err
}

func (m *Manager) checkApproval(ctx context.Context, req *http.Request, requestID string, apiInfo *types.APIInfo) (types.ApprovalDecision, []byte, error) {
	if m.mode == "passthrough" {
		return types.ApprovalDecision{
			Decision:   types.DecisionAllow,
			ApprovedBy: "passthrough",
			Channel:    "passthrough",
			Reason:     "passthrough mode",
		}, nil, nil
	}
	if m.judge != nil {
		return m.checkApprovalLLM(ctx, req, requestID, apiInfo)
	}
	return types.ApprovalDecision{
		Decision:   types.DecisionDeny,
		ApprovedBy: "system",
		Channel:    "system",
		Reason:     "llm judge not configured",
	}, nil, nil
}

// checkApprovalLLM evaluates the request with the LLM judge.
func (m *Manager) checkApprovalLLM(ctx context.Context, req *http.Request, requestID string, apiInfo *types.APIInfo) (types.ApprovalDecision, []byte, error) {
	body, err := requestBodyForApproval(ctx, req)
	if err != nil {
		return types.ApprovalDecision{}, nil, err
	}

	// Retrieve LLM policy from context (set by the proxy handler per-user).
	policy, _ := ctx.Value(ContextKeyLLMPolicy).(*types.LLMPolicy)

	// Check static rules before invoking the judge. Deny takes priority over allow.
	if policy != nil && len(policy.StaticRules) > 0 {
		_, action := matchStaticRules(req.Method, req.URL, policy.StaticRules)
		if action == "deny" {
			return types.ApprovalDecision{
				Decision:    types.DecisionDeny,
				ApprovedBy:  "llm-static-rule",
				Channel:     "llm",
				Reason:      "matched static deny rule",
				LLMPolicyID: policy.ID,
			}, body, nil
		}
		if action == "allow" {
			return types.ApprovalDecision{
				Decision:    types.DecisionAllow,
				ApprovedBy:  "llm-static-rule",
				Channel:     "llm",
				Reason:      "matched static allow rule",
				LLMPolicyID: policy.ID,
			}, body, nil
		}
	}

	if policy == nil || policy.Prompt == "" {
		slog.Debug("LLM mode: no policy in context, using fallback", "request_id", requestID, "fallback", m.fallbackMode)
		return m.llmFallback(ctx, req, requestID, apiInfo, body)
	}

	// Use the original headers/body for LLM evaluation so proxy-internal mutations are not leaked to the judge.
	evalHeaders, _ := ctx.Value(ContextKeyOriginalHeaders).(http.Header)
	if evalHeaders == nil {
		evalHeaders = req.Header
	}
	evalBody, _ := ctx.Value(ContextKeyOriginalBody).([]byte)
	if evalBody == nil {
		evalBody = body
	}

	result, judgeErr := m.judge.Evaluate(ctx, req.Method, req.URL.String(), evalHeaders, string(evalBody), *policy)
	if judgeErr != nil {
		slog.Error("LLM judge error, using fallback", "request_id", requestID, "error", judgeErr, "fallback", m.fallbackMode)
		ad, b, err := m.llmFallback(ctx, req, requestID, apiInfo, body)
		ad.LLMPolicyID = policy.ID
		if result.Model != "" {
			ad.LLMResponse = judgeResultToLLMResponse(result, judgeErr)
		}
		return ad, b, err
	}

	llmResp := judgeResultToLLMResponse(result, nil)
	approvedBy := result.DecidedBy
	if approvedBy == "" {
		approvedBy = "llm"
	}
	switch result.Decision {
	case types.DecisionAllow:
		return types.ApprovalDecision{
			Decision:    types.DecisionAllow,
			ApprovedBy:  approvedBy,
			Channel:     "llm",
			Reason:      result.Reason,
			LLMPolicyID: policy.ID,
			LLMResponse: llmResp,
		}, body, nil
	case types.DecisionDeny:
		return types.ApprovalDecision{
			Decision:    types.DecisionDeny,
			ApprovedBy:  approvedBy,
			Channel:     "llm",
			Reason:      result.Reason,
			LLMPolicyID: policy.ID,
			LLMResponse: llmResp,
		}, body, nil
	default:
		slog.Warn("LLM judge returned unexpected decision, using fallback", "request_id", requestID, "decision", result.Decision, "fallback", m.fallbackMode)
		ad, b, err := m.llmFallback(ctx, req, requestID, apiInfo, body)
		ad.LLMPolicyID = policy.ID
		ad.LLMResponse = llmResp
		return ad, b, err
	}
}

// requestBodyForApproval returns request bytes for policy checks and for callers
// that need to replay the request upstream. If the proxy already buffered the
// request prefix, use that copy and leave req.Body untouched so large uploads
// can continue streaming after approval.
func requestBodyForApproval(ctx context.Context, req *http.Request) ([]byte, error) {
	if body, ok := ctx.Value(ContextKeyBufferedBody).([]byte); ok {
		return body, nil
	}

	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(req.Body)
		if err != nil {
			return nil, fmt.Errorf("failed to read request body: %w", err)
		}
		req.Body.Close()
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	return body, nil
}

// llmFallback handles the case where the LLM judge is unavailable or returns no valid decision.
func (m *Manager) llmFallback(ctx context.Context, req *http.Request, requestID string, apiInfo *types.APIInfo, body []byte) (types.ApprovalDecision, []byte, error) {
	if m.fallbackMode == "passthrough" {
		slog.Warn("SECURITY EVALUATION SKIPPED: LLM judge unavailable, request auto-approved via passthrough fallback", "request_id", requestID, "method", req.Method, "url", req.URL.String())
		return types.ApprovalDecision{
			Decision:   types.DecisionAllow,
			ApprovedBy: "llm-fallback",
			Channel:    "llm",
			Reason:     "llm judge unavailable, passthrough",
		}, body, nil
	}

	// Default: deny the request when the LLM judge is unavailable.
	return types.ApprovalDecision{
		Decision:   types.DecisionDeny,
		ApprovedBy: "llm-fallback",
		Channel:    "llm",
		Reason:     "llm judge unavailable",
	}, body, nil
}

// UsesLLM reports whether approvals are currently routed through the LLM judge.
func (m *Manager) UsesLLM() bool {
	return m.mode == "llm" && m.judge != nil
}

// UsesPassthrough reports whether approvals are bypassed by configuration.
func (m *Manager) UsesPassthrough() bool {
	return m.mode == "passthrough"
}

// MatchesStaticRules returns whether the given method+URL matches any static rule,
// and if so, the action of the winning rule ("allow" or "deny"). Deny takes priority.
// Used by the eval runner to mirror production static-rule behaviour. A URL
// that does not parse matches no rule.
func MatchesStaticRules(method, rawURL string, rules []types.StaticRule) (matched bool, action string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false, ""
	}
	return matchStaticRules(method, u, rules)
}

// ValidateStaticRules returns an error if any rule is invalid.
func ValidateStaticRules(rules []types.StaticRule) error {
	for i, rule := range rules {
		if rule.URLPattern == "" {
			return fmt.Errorf("rule %d: url_pattern must not be empty", i)
		}
		switch rule.MatchType {
		case "prefix", "exact", "glob", "":
			// ok — "" defaults to prefix
		default:
			return fmt.Errorf("rule %d: invalid match_type %q: must be prefix, exact, or glob", i, rule.MatchType)
		}
		if rule.MatchType == "glob" {
			// Strip the scheme before analysing the authority, matching how
			// compileRule reads a glob pattern.
			pattern := rule.URLPattern
			if idx := strings.Index(pattern, "://"); idx >= 0 {
				pattern = pattern[idx+3:]
			}

			// Reject glob patterns with unsafe wildcards in the authority portion.
			// Find the authority portion (before first '/', '?', or '#')
			authorityEnd := len(pattern)
			for pos, c := range pattern {
				if c == '/' || c == '?' || c == '#' {
					authorityEnd = pos
					break
				}
			}
			authority := pattern[:authorityEnd]

			// Check for wildcards in authority:
			// - "*." at position 0 is OK (multi-label subdomain form, e.g. "*.github.com/*")
			// - "*." at any other position is UNSAFE (e.g. "api.*.com/*" matches "api.github.com.evil.com")
			// - Bare "*" anywhere in authority is UNSAFE (e.g. "api.github.com*/*")
			for pos := 0; pos < len(authority); pos++ {
				if authority[pos] == '*' {
					if pos+1 < len(authority) && authority[pos+1] == '.' {
						// This is a "*." form. Only safe at position 0.
						if pos == 0 {
							continue // leading "*." is the safe subdomain wildcard
						}
						return fmt.Errorf("rule %d: glob pattern %q has '*.' at position %d in the authority; '*.' is only safe at the start (use '*.domain.com/*', not 'api.*.com/*')", i, rule.URLPattern, pos)
					}
					// Bare "*" (not followed by ".") in authority
					return fmt.Errorf("rule %d: glob pattern %q has a bare '*' at position %d in the authority that can cross host boundaries; use '*.domain.com/*' for subdomains or 'domain.com/*' for paths", i, rule.URLPattern, pos)
				}
			}
		}
		if _, err := compileRule(rule.URLPattern, rule.MatchType); err != nil {
			return fmt.Errorf("rule %d: invalid url_pattern %q: %w", i, rule.URLPattern, err)
		}
		switch rule.Action {
		case "allow", "deny", "":
			// ok — "" defaults to allow
		default:
			return fmt.Errorf("rule %d: invalid action %q: must be allow or deny", i, rule.Action)
		}
	}
	return nil
}

// judgeResultToLLMResponse converts a JudgeResult to a types.LLMResponse.
func judgeResultToLLMResponse(r judge.JudgeResult, err error) *types.LLMResponse {
	lr := &types.LLMResponse{
		Model:        r.Model,
		DurationMs:   r.DurationMs,
		InputTokens:  r.InputTokens,
		OutputTokens: r.OutputTokens,
		RawOutput:    r.RawOutput,
	}
	if err != nil {
		lr.Result = "error"
		if lr.RawOutput == "" {
			lr.RawOutput = err.Error()
		}
	} else {
		lr.Result = "success"
		lr.Decision = string(r.Decision)
		lr.Reason = r.Reason
	}
	return lr
}

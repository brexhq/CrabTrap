package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brexhq/CrabTrap/internal/approval"
	"github.com/brexhq/CrabTrap/internal/audit"
	"github.com/brexhq/CrabTrap/internal/judge"
	"github.com/brexhq/CrabTrap/internal/llm"
	"github.com/brexhq/CrabTrap/pkg/types"
)

// TestStaticAllowRuleUsesForwardedHost sends a plain HTTP proxy request whose
// absolute-form target puts a "?" between the real host and text that looks
// like an allowed host. The request is forwarded to the real host, so the
// static allow rule for the other host must not apply and the judge must
// decide. Before the matcher compared parsed URL fields, the rule matched and
// the judge was skipped.
func TestStaticAllowRuleUsesForwardedHost(t *testing.T) {
	var upstreamHits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	port := strings.TrimPrefix(backend.URL, "http://127.0.0.1:")

	var judgeCalls atomic.Int32
	mgr := approval.NewManager()
	mgr.SetJudge(judge.NewLLMJudge(&llm.TestAdapter{Fn: func(req llm.Request) (llm.Response, error) {
		judgeCalls.Add(1)
		return llm.Response{Text: `{"decision":"DENY","reason":"not allowed"}`}, nil
	}}), "llm", "deny")

	auditLogger, err := audit.NewLogger(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatalf("audit logger: %v", err)
	}
	defer auditLogger.Close()

	handler := NewHandler(nil, mgr, auditLogger, nil, nil, true)
	handler.allowedPrivateCIDRs = testLoopbackCIDRs()
	handler.initClient()

	policy := &types.LLMPolicy{
		ID:     "llmpol_forwarded_host",
		Prompt: "deny unless a static rule allows it",
		StaticRules: []types.StaticRule{
			// The host the attack names after the "?". "localhost" stands in
			// for an allowed host the attacker does not control.
			{URLPattern: "*.localhost:" + port + "/*", MatchType: "glob", Action: "allow"},
			// Positive control: allow /ok on the real host, so the forwarding
			// path is exercised without depending on how localhost resolves.
			{URLPattern: "http://127.0.0.1:" + port + "/ok", MatchType: "exact", Action: "allow"},
		},
	}
	ctx := context.WithValue(context.Background(), approval.ContextKeyLLMPolicy, policy)

	send := func(target string) *http.Response {
		t.Helper()
		raw := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: ignored\r\n\r\n", target)
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
		if err != nil {
			t.Fatalf("ReadRequest(%q): %v", target, err)
		}
		return handler.processRequest(req, "req_forwarded_host", time.Now(), ctx)
	}

	t.Run("allowed host is allowed by the rule", func(t *testing.T) {
		judgeCalls.Store(0)
		upstreamHits.Store(0)
		resp := send("http://127.0.0.1:" + port + "/ok")
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", resp.StatusCode)
		}
		if judgeCalls.Load() != 0 {
			t.Error("judge was called for a request the static rule allows")
		}
		if upstreamHits.Load() != 1 {
			t.Errorf("upstream hits = %d, want 1", upstreamHits.Load())
		}
	})

	t.Run("query posing as the host does not match", func(t *testing.T) {
		judgeCalls.Store(0)
		upstreamHits.Store(0)
		target := "http://127.0.0.1:" + port + "?x.localhost:" + port + "/"
		u, err := url.Parse(target)
		if err != nil || u.Hostname() != "127.0.0.1" {
			t.Fatalf("precondition: url.Parse(%q) host = %q, err = %v", target, u.Hostname(), err)
		}
		resp := send(target)
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if judgeCalls.Load() != 1 {
			t.Errorf("judge calls = %d, want 1: the static allow rule matched a request to 127.0.0.1", judgeCalls.Load())
		}
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("status = %d, want 403 from the judge's deny", resp.StatusCode)
		}
		if upstreamHits.Load() != 0 {
			t.Error("request reached upstream")
		}
	})
}

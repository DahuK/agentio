// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package securityprofile

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"istio.io/istio/pkg/test"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/extensionprovider"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/httpcallout"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/extensions/epe/pkg/testing/enginetest"
	"github.com/openkruise/agentio/pkg/features"
)

func TestScenario_HTTPCalloutPublicAPI(t *testing.T) {
	for _, tc := range []struct {
		kind      string
		requestID string
	}{
		{kind: "SecurityProfile", requestID: "caller-request-id"},
		{kind: "GlobalSecurityProfile"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			var mu sync.Mutex
			ids := make(map[httpcallout.Phase][]string)
			endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var inv httpcallout.Invocation
				if err := json.NewDecoder(r.Body).Decode(&inv); err != nil {
					t.Error(err)
					w.WriteHeader(400)
					return
				}
				phase := inv.Phase()
				mu.Lock()
				ids[phase] = append(ids[phase], r.Header.Get("X-Request-ID"))
				mu.Unlock()
				if phase == httpcallout.PhaseRequest {
					if inv.Request == nil || inv.Request.Body == nil ||
						!slices.Equal(*inv.Request.Body, []byte{0xff, 'b', 'c'}) ||
						!slices.Equal(inv.Request.Headers["x-id"], []string{"first", "", "123"}) ||
						len(inv.Request.Headers) != 1 {
						t.Errorf("request disclosure = %+v", inv.Request)
					}
					if _, err := fmt.Fprint(
						w,
						`{"action":"continue","request":{"headers":[{"operation":"set","name":"x-scanned","value":"yes"}]}}`,
					); err != nil {
						t.Error(err)
					}
				} else {
					if inv.Request != nil || inv.Response == nil || inv.Response.Body == nil ||
						string(*inv.Response.Body) != "12345" || inv.Response.Headers["set-cookie"] != nil ||
						!slices.Equal(inv.Response.Headers["www-authenticate"], []string{"Basic", "Bearer"}) {
						t.Errorf("response disclosure = %+v request=%+v", inv.Response, inv.Request)
					}
					if _, err := fmt.Fprint(
						w,
						`{"action":"continue","response":{"headers":[{"operation":"set","name":"x-scanned","value":"yes"}]}}`,
					); err != nil {
						t.Error(err)
					}
				}
			}))
			defer endpoint.Close()
			providers := &extensionprovider.Registry{}
			defer providers.Close()
			if err := providers.Apply(
				&configv1.AgentioConfig{
					ExtensionProviders: []*configv1.ExtensionProvider{
						{
							Name: "scanner",
							Provider: &configv1.ExtensionProvider_HttpCallout{
								HttpCallout: &configv1.HTTPCalloutProvider{Url: endpoint.URL},
							},
						},
					},
				},
				nil,
			); err != nil {
				t.Fatal(err)
			}
			h := New(t, Options{Providers: providers})
			namespace := ""
			if tc.kind == "SecurityProfile" {
				namespace = "  namespace: test-ns\n"
			}
			h.Fixture.ApplyYAML(fmt.Sprintf(`apiVersion: agents.kruise.io/v1alpha1
kind: %s
metadata:
  name: scanner
%sspec:
  selector: {}
  rules:
  - name: scan
    match: &scanMatch
    - domains: ["*"]
      headers:
      - {name: x-id, type: Exact, value: "123"}
    actions: &scanAction
      httpCallout:
        provider: {name: scanner}
        request:
          headers: {enabled: true, filter: {allowList: [x-id]}}
          body: {enabled: true, maxBytes: 3}
        response:
          headers: {enabled: true, filter: {denyList: [set-cookie]}}
          body: {enabled: true, maxBytes: 5}
  - name: scan-again
    match: *scanMatch
    actions: *scanAction
`, tc.kind, namespace))
			request := enginetest.NewRequest("POST", "api.example.com", "/").
				Workload("test-ns", "sandbox", nil).
				Header("X-Id", "first").
				Header("x-id", "").
				Header("x-id", "123").
				Header("authorization", "secret").
				Body([]byte{0xff, 'b', 'c'}).
				ResponseHeaders(200).
				ResponseHeader("set-cookie", "secret").
				ResponseHeader("www-authenticate", "Basic").
				ResponseHeader("WWW-Authenticate", "Bearer").
				ResponseBody([]byte("12345"))
			if tc.requestID != "" {
				request.RequestID(tc.requestID)
			}
			v := h.Run(t, request)
			v.RequireHeader(t, "x-scanned", "yes")
			v.RequireResponseHeader(t, "x-scanned", "yes")
			mu.Lock()
			defer mu.Unlock()
			requestIDs, responseIDs := ids[httpcallout.PhaseRequest], ids[httpcallout.PhaseResponse]
			if len(requestIDs) != 2 || len(responseIDs) != 2 {
				t.Fatalf("request IDs = %q, response IDs = %q, want two calls per phase", requestIDs, responseIDs)
			}
			id := requestIDs[0]
			if id == "" || requestIDs[1] != id || responseIDs[0] != id || responseIDs[1] != id {
				t.Errorf("request IDs = %q, response IDs = %q, want one shared ID", requestIDs, responseIDs)
			}
			if tc.requestID == "" {
				if _, err := uuid.Parse(id); err != nil {
					t.Errorf("X-Request-ID = %q, want a generated UUID", id)
				}
			} else if id != tc.requestID {
				t.Errorf("X-Request-ID = %q, want %q from the original request", id, tc.requestID)
			}
		})
	}
}

func TestScenario_HTTPCalloutMissingProviderFailureStrategy(t *testing.T) {
	for _, strategy := range []string{"Block", "Allow", "Ignore"} {
		t.Run(strategy, func(t *testing.T) {
			h := New(t, Options{})
			h.Fixture.ApplyYAML(fmt.Sprintf(`apiVersion: agents.kruise.io/v1alpha1
kind: SecurityProfile
metadata: {name: scanner, namespace: test-ns}
spec:
  selector: {}
  rules:
  - name: scan
    match:
    - domains: ["*"]
    actions:
      httpCallout:
        provider: {name: missing}
        request: {}
        failStrategy: %s
`, strategy))
			v := h.Run(t, enginetest.NewRequest("GET", "api.example.com", "/").Workload("test-ns", "sandbox", nil))
			entry := accessLogEntry(t, v)
			if strategy == "Block" {
				v.RequireBlocked(t, http.StatusInternalServerError)
				if entry.Outcome != "blocked" || !slices.Equal(entry.Reasons, []string{"filter_failed_closed"}) ||
					entry.ResponseCodeDetails != "epe_request_headers_failed_closed" {
					t.Fatalf("fail-closed audit = %+v", entry)
				}
			} else {
				v.RequireBypassed(t)
				if entry.Outcome != "bypassed" || !slices.Equal(entry.Reasons, []string{"filter_failed_open"}) ||
					entry.ResponseCodeDetails != "" {
					t.Fatalf("fail-open audit = %+v", entry)
				}
			}
		})
	}
}

// This test uses the public API and production registrations. The optional
// endpoint is the loopback OpenShell demo with synthetic sandbox bindings.
func TestOpenShellCalloutCompatibility(t *testing.T) {
	test.SetForTest(t, &features.SandboxMode, true)
	data, err := os.ReadFile("testdata/openshell/profile.yaml")
	if err != nil {
		t.Fatal(err)
	}
	profile := string(data)
	const weekly = "/team-a/weekly"
	const uid = "kruise:weekly"
	request := func(ns, label, sandbox, method, scheme, path string) *enginetest.RequestBuilder {
		s := subject.Subject{Workload: subject.Workload{
			Namespace: ns, Name: "reports", Labels: map[string]string{"openshell.ai/policy": label},
		}}
		if sandbox != "" {
			s.Sandbox = &subject.Sandbox{UID: sandbox}
		}
		return enginetest.NewRequest(method, "api.example.com", path).Scheme(scheme).Subject(s).
			Header("authorization", "synthetic").Header("x-team", "team-a").RequestID("reused-id")
	}
	t.Run("selection and missing provider", func(t *testing.T) {
		h := New(t, Options{})
		before := request("demo", "managed", uid, "GET", "https", weekly)
		h.Run(t, before).RequirePassthrough(t)
		h.Fixture.ApplyYAML(profile)
		h.Run(t, request("demo", "other", uid, "GET", "https", weekly)).RequirePassthrough(t)
		h.Run(t, request("other", "managed", uid, "GET", "https", weekly)).RequirePassthrough(t)
		h.Run(t, request("demo", "managed", uid, "GET", "https", weekly)).
			RequireBlocked(t, http.StatusInternalServerError)
	})
	provider := func(t *testing.T, handler http.Handler) *extensionprovider.Registry {
		t.Helper()
		endpoint := httptest.NewServer(handler)
		t.Cleanup(endpoint.Close)
		providers := &extensionprovider.Registry{}
		t.Cleanup(providers.Close)
		err := providers.Apply(&configv1.AgentioConfig{ExtensionProviders: []*configv1.ExtensionProvider{{
			Name: "openshell-rest",
			Provider: &configv1.ExtensionProvider_HttpCallout{HttpCallout: &configv1.HTTPCalloutProvider{
				Url: endpoint.URL, Timeout: "3s",
			}},
		}}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return providers
	}
	t.Run("provider failure is scoped", func(t *testing.T) {
		var calls atomic.Int32
		providers := provider(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		h := New(t, Options{Providers: providers})
		h.Fixture.ApplyYAML(profile)
		h.Run(t, request("demo", "managed", uid, "GET", "https", weekly)).
			RequireBlocked(t, http.StatusInternalServerError)
		if calls.Load() == 0 {
			t.Fatal("provider was not invoked")
		}
		before := calls.Load()
		h.Run(t, request("other", "managed", uid, "GET", "https", weekly)).RequirePassthrough(t)
		h.Run(t, request("demo", "other", uid, "GET", "https", weekly)).RequirePassthrough(t)
		if calls.Load() != before {
			t.Fatal("provider was invoked for an unselected workload")
		}
	})
	t.Run("OpenShell", func(t *testing.T) {
		endpoint := os.Getenv("AGENTIO_TEST_OPENSHELL")
		if endpoint == "" {
			t.Skip("run testdata/openshell/verify.sh to exercise the loopback adapter")
		}
		// An unmodified continue and an unselected request have the same
		// wire outcome. Count actual HTTP calls independently of the audit.
		var calls atomic.Int32
		target, err := url.Parse(endpoint)
		if err != nil || target.Scheme != "http" || target.Hostname() != "127.0.0.1" || target.Path != "/callout" {
			t.Fatal("expected a local OpenShell callout URL")
		}
		providers := provider(t, &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
			calls.Add(1)
			r.Out.URL = target
		}})
		h := New(t, Options{Providers: providers})
		h.Fixture.ApplyYAML(profile)
		for _, tc := range []struct {
			name, sandbox, method, scheme, path string
			allow                               bool
		}{
			{"weekly", uid, "GET", "https", weekly, true},
			{"monthly", uid, "GET", "https", "/team-a/monthly", false},
			{"other team", uid, "GET", "https", "/team-b/weekly", false},
			{"write", uid, "POST", "https", weekly, false},
			{"cleartext", uid, "GET", "http", weekly, false},
			{"query", uid, "GET", "https", weekly + "?page=1", false},
			{"other sandbox", "kruise:blocked", "GET", "https", weekly, false},
			{"unknown sandbox", "kruise:unknown", "GET", "https", weekly, false},
			{"no sandbox", "", "GET", "https", weekly, false},
			{"weekly after denial", uid, "GET", "https", weekly, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				before := calls.Load()
				v := h.Run(t, request("demo", "managed", tc.sandbox, tc.method, tc.scheme, tc.path))
				if tc.allow {
					v.RequirePassthrough(t)
				} else {
					v.RequireBlocked(t, http.StatusForbidden)
					v.RequireAction(t, "httpcallout")
				}
				if n := calls.Load() - before; n != 1 {
					t.Fatalf("callout count = %d, want 1", n)
				}
			})
		}
		// A continue decision must not terminate the remaining native rules.
		native, err := os.ReadFile("testdata/openshell/native.yaml")
		if err != nil {
			t.Fatal(err)
		}
		h.Fixture.ApplyYAML(string(native))
		before := calls.Load()
		v := h.Run(t, request("demo", "managed", uid, "GET", "https", weekly))
		v.RequireBlocked(t, http.StatusUnavailableForLegalReasons)
		if n := calls.Load() - before; n != 1 {
			t.Fatalf("callout count before native block = %d, want 1", n)
		}
	})
}

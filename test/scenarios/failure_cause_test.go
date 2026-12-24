package scenarios_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestFailureCause_ReachesNoAuditSink fails a store call and looks for its
// error in everything an embedder can receive an event through: the audit
// logger's records, read through their values and encoded, and the metrics.
func TestFailureCause_ReachesNoAuditSink(t *testing.T) {
	t.Parallel()

	registry := prometheus.NewRegistry()
	f := newServerErrorFixture(t, op.WithPrometheus(registry),
		op.WithFeature(feature.Revoke), op.WithAccessTokenFormat(op.AccessTokenFormatOpaque))
	f.faults.arm("opaque.find", errors.New(storeFaultText))
	resp := f.post(t, "/revoke", url.Values{"token": {"unknown-token"}}, nil)
	defer resp.Body.Close()

	if got := f.events.EventsByName(string(audit.EndpointServerError)); len(got) != 1 {
		t.Fatalf("%d %s events, want 1", len(got), audit.EndpointServerError)
	}
	for _, ev := range f.events.Events() {
		for _, attr := range ev.Attrs {
			requireNoCause(t, ev.Name, attr.Value)
		}
	}
	families, err := registry.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, family := range families {
		if strings.Contains(family.String(), storeFaultText) {
			t.Errorf("metric %s repeats the store's error", family.GetName())
		}
	}
}

// panicGrant is a custom grant whose handler panics with value.
type panicGrant struct {
	faultGrant

	value any
}

func (g *panicGrant) Handle(context.Context, op.CustomGrantRequest) (op.CustomGrantResponse, error) {
	panic(g.value)
}

// TestFailureCause_OfACustomGrantHandler returns each kind of error a handler
// can. The log names it once, unless the client was told all of it, and no
// event does. Of a panic the log names the type and the place, never the text.
func TestFailureCause_OfACustomGrantHandler(t *testing.T) {
	t.Parallel()

	fault := errors.New(storeFaultText)
	const refused = `{"error":"invalid_grant","error_description":"the supplied grant could not be honoured"}`
	for name, tc := range map[string]struct {
		handler op.CustomGrantHandler
		status  int
		body    string
		reason  string
		logged  string // what the one log line names; empty for no line
		level   string // of that line
	}{
		"plain error":       {&faultGrant{err: fault}, http.StatusBadRequest, refused, "handler_error", storeFaultText, "INFO"},
		"panic, an error":   {&panicGrant{value: fault}, http.StatusInternalServerError, `{"error":"server_error"}`, "panic", "of type *errors.errorString in ", "ERROR"},
		"panic, a text":     {&panicGrant{value: storeFaultText}, http.StatusInternalServerError, `{"error":"server_error"}`, "panic", "of type string in ", "ERROR"},
		"outage with cause": {&faultGrant{err: &op.Error{Code: "server_error", Cause: fault}}, http.StatusInternalServerError, `{"error":"server_error"}`, "handler_error", storeFaultText, "ERROR"},
		"refusal with cause": {
			&faultGrant{err: &op.Error{Code: "invalid_grant", Cause: fault}},
			http.StatusBadRequest, `{"error":"invalid_grant"}`, "handler_error", storeFaultText, "INFO",
		},
		"refusal": {
			&faultGrant{err: &op.Error{Code: "invalid_grant", Description: "expired"}},
			http.StatusBadRequest, `{"error":"invalid_grant","error_description":"expired"}`, "handler_error", "", "",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t, op.WithCustomGrant(tc.handler))
			f.requireAnswer(t, "/token", url.Values{"grant_type": {faultGrantType}}, tc.status, tc.body)
			requireOwnEvent(t, f.events, audit.CustomGrantFailed, tc.reason)
			requireNoFaultText(t, f.events)
			log := f.operational.String()
			want := 0
			if tc.logged != "" {
				want = 1
				if got := linesWith(log, tc.logged); got != want {
					t.Errorf("%d log lines name %q, want %d: %s", got, tc.logged, want, log)
				}
			}
			if got := linesWith(log, "event=custom_grant.failed"); got != want {
				t.Errorf("%d log lines of custom_grant.failed, want %d: %s", got, want, log)
			}
			if tc.logged != "" && !strings.Contains(log, "level="+tc.level) {
				t.Errorf("no line at %s: %s", tc.level, log)
			}
			if tc.logged != storeFaultText && strings.Contains(log, storeFaultText) {
				t.Errorf("the log quotes the handler's error: %s", log)
			}
		})
	}
}

// metadataFaultStore cannot read its metadata.
type metadataFaultStore struct{ *inmem.Store }

func (metadataFaultStore) Metadata() store.MetadataStore { return metadataFault{} }

type metadataFault struct{ store.MetadataStore }

func (metadataFault) Get(context.Context, string) (string, error) {
	return "", errors.New(storeFaultText)
}

// TestFailureCause_WhileNewRuns fails the store read op.New makes: the caller
// gets the error, and neither an event nor the log repeats it.
func TestFailureCause_WhileNewRuns(t *testing.T) {
	t.Parallel()

	events, operational := scenariokit.NewAuditCapture(), &lockedBuffer{}
	_, err := op.New(testkit.MinimalOptions(t, op.WithStore(metadataFaultStore{inmem.New()}),
		op.WithAuditLogger(events.Logger()), op.WithLogger(slog.New(slog.NewTextHandler(operational, nil))))...)
	if err == nil || !strings.Contains(err.Error(), storeFaultText) {
		t.Fatalf("op.New: err = %v, want the store's error", err)
	}
	requireNoFaultText(t, events)
	if strings.Contains(operational.String(), storeFaultText) {
		t.Errorf("the log repeats what op.New returned: %s", operational.String())
	}
}

func requireNoCause(t *testing.T, event string, value slog.Value) {
	t.Helper()
	value = value.Resolve()
	if value.Kind() == slog.KindGroup {
		for _, attr := range value.Group() {
			requireNoCause(t, event, attr.Value)
		}
		return
	}
	raw := value.Any()
	if err, ok := raw.(error); ok {
		t.Errorf("%s carries an error value: %v", event, err)
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		t.Errorf("%s: encode %#v: %v", event, raw, err)
	}
	for _, text := range []string{fmt.Sprintf("%#v %+v", raw, raw), string(encoded)} {
		if strings.Contains(text, storeFaultText) {
			t.Errorf("%s repeats the store's error: %s", event, text)
		}
	}
}

// TestFailureCause_OfARefusedKeyFetch encrypts to a client whose jwks_uri the
// deny-list refuses, twice: the second answer comes from the cache. The log
// names the refusal once, at the fetch, and both requests raise their event.
func TestFailureCause_OfARefusedKeyFetch(t *testing.T) {
	t.Parallel()

	f := newServerErrorFixture(t, op.WithEncryptionKeyset(op.EncryptionKeyset{scenariokit.NewOPEncryptionKey(t, "enc-1")}))
	client := f.client.Clone()
	client.JWKsURI = "https://127.0.0.1/jwks"
	client.IDTokenEncryptedResponseAlg, client.IDTokenEncryptedResponseEnc = "RSA-OAEP-256", "A256GCM"
	if err := f.tk.Store.UpdateClient(t.Context(), client); err != nil {
		t.Fatal(err)
	}
	const requests = 2
	for range requests {
		resp := f.post(t, "/token", f.codeForm(f.codeFlow(t, "openid")), nil)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", resp.StatusCode)
		}
	}
	if n := len(f.events.EventsByName(string(audit.EndpointServerError))); n != requests {
		t.Errorf("%d %s events, want %d", n, audit.EndpointServerError, requests)
	}
	if n := linesWith(f.operational.String(), "127.0.0.1"); n != 1 {
		t.Errorf("%d log lines name the refused fetch, want 1: %s", n, f.operational.String())
	}
}

// TestFailureCause_OfARefusedAuthorizeFetch points what /authorize fetches at
// an address the deny-list refuses, twice: the second answer comes from the
// cache. The log names the refusal once, at the fetch.
func TestFailureCause_OfARefusedAuthorizeFetch(t *testing.T) {
	t.Parallel()

	const denied = "https://127.0.0.1/denied"
	for name, tc := range map[string]struct {
		opt   op.Option
		query func(f *serverErrorFixture) url.Values
	}{
		"request_uri": {op.WithFeature(feature.JAR), func(f *serverErrorFixture) url.Values {
			client := f.client.Clone()
			client.RequestURIs = []string{denied}
			if err := f.tk.Store.UpdateClient(t.Context(), client); err != nil {
				t.Fatal(err)
			}
			return url.Values{"client_id": {client.ID}, "request_uri": {denied}}
		}},
		"client ID metadata document": {
			op.WithClientIDMetadataDocuments(op.ClientIDMetadataDocuments{}),
			func(*serverErrorFixture) url.Values { return url.Values{"client_id": {denied}} },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t, tc.opt)
			query := tc.query(f)
			query.Set("response_type", "code")
			query.Set("scope", "openid")
			query.Set("redirect_uri", f.client.RedirectURIs[0])
			for range 2 {
				resp := f.visit(t, f.browser(t), "/oidc/auth?"+query.Encode())
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusBadRequest {
					t.Fatalf("status = %d, want 400", resp.StatusCode)
				}
			}
			if n := linesWith(f.operational.String(), "127.0.0.1"); n != 1 {
				t.Errorf("%d log lines name the refused fetch, want 1: %s", n, f.operational.String())
			}
		})
	}
}

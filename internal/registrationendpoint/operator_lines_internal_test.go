package registrationendpoint

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/sector"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// flightClock panics on the goroutine of a shared fetch and nowhere else.
type flightClock struct{}

func (flightClock) Now() time.Time {
	if strings.Contains(string(debug.Stack()), "singleflight.(*Group).doCall") {
		panic("directory row 4711")
	}
	return time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
}

func registerWithSector(ctx context.Context, log *operatorLog, resolver *sector.Resolver, uri string) *httptest.ResponseRecorder {
	st := inmem.New()
	return postRegistration(ctx, Deps{
		Clients: st, RegistrationAccessTokens: st.RegistrationAccessTokens(), PairwiseEnabled: true,
		SectorResolver: resolver, Audit: log.emitter(),
	}, `{"redirect_uris":["https://rp.example.com/cb"],"token_endpoint_auth_method":"none",`+
		`"subject_type":"pairwise","sector_identifier_uri":"`+uri+`"}`)
}

// TestSectorFetchFailure_LevelNamesTheSide: the outage of the client's host is
// a warning and refuses the metadata, a panic inside the OP is its own error.
func TestSectorFetchFailure_LevelNamesTheSide(t *testing.T) {
	t.Parallel()

	down := newTLSSectorServer(t, http.StatusBadGateway, "")
	var log operatorLog
	w := registerWithSector(context.Background(), &log, newSectorTestResolver(down), down.URL)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400: %s", w.Code, w.Body)
	}
	lines := log.lines(t)
	if len(lines) != 1 || !strings.Contains(log.String(), down.URL) {
		t.Fatalf("lines = %v, want one that names the document", lines)
	}
	requireLine(t, lines[0], map[string]any{"level": "WARN", "endpoint": "registration", "failure_stage": "sector_identifier_fetch"})

	var panicked operatorLog
	w = registerWithSector(context.Background(), &panicked, sector.New(sector.WithClock(flightClock{})), "https://rp.example.com/sector.json")
	if w.Code != http.StatusInternalServerError || slices.Contains(panicked.events, auditDCRMetadataValidation) {
		t.Errorf("status = %d, events = %v; want 500 and no verdict on the metadata", w.Code, panicked.events)
	}
	lines = panicked.lines(t)
	if len(lines) != 1 || strings.Contains(panicked.String(), "4711") {
		t.Fatalf("lines = %v, want one without the panic text", lines)
	}
	requireLine(t, lines[0], map[string]any{"level": "ERROR", "endpoint": "registration", "failure_stage": "sector_identifier_fetch"})
}

// TestSectorFetchFailure_OfAMetadataDocumentNamesTheClient: the document's URL
// is the client, and no registration request says whose fetch failed.
func TestSectorFetchFailure_OfAMetadataDocumentNamesTheClient(t *testing.T) {
	t.Parallel()

	down := newTLSSectorServer(t, http.StatusBadGateway, "")
	var log operatorLog
	_, err := ValidateClientMetadataDocument(
		documentJSON(t, map[string]any{"subject_type": "pairwise", "sector_identifier_uri": down.URL}), testDocumentURL,
		MetadataDocumentOptions{
			PairwiseEnabled: true, SectorResolver: newSectorTestResolver(down),
			Logger: slog.New(slog.NewJSONHandler(&log.Buffer, nil)),
		},
	)
	if err == nil {
		t.Error("a document whose sector document is not served was accepted")
	}
	lines := log.lines(t)
	if len(lines) != 1 {
		t.Fatalf("lines = %v, want one", lines)
	}
	requireLine(t, lines[0], map[string]any{
		"level": "WARN", "client_id": testDocumentURL, "failure_stage": "sector_identifier_fetch",
	})
}

// TestSectorFetchFailure_OfACallerThatLeftIsSilent ends the registration while
// its document is being fetched.
func TestSectorFetchFailure_OfACallerThatLeftIsSilent(t *testing.T) {
	t.Parallel()

	ctx, leave := context.WithCancel(context.Background())
	over := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		leave()
		<-over
	}))
	t.Cleanup(srv.Close)
	defer close(over)
	defer leave()

	var log operatorLog
	registerWithSector(ctx, &log, newSectorTestResolver(srv), srv.URL)
	if ctx.Err() == nil {
		t.Fatal("no document was fetched")
	}
	if log.Len() != 0 {
		t.Errorf("a line for a caller that left: %s", log.String())
	}
}

var errStoreDown = errors.New("store down")

type failingTokenDelete struct {
	store.RegistrationAccessTokenStore
}

func (failingTokenDelete) Delete(context.Context, string) error { return errStoreDown }

type failingClientDelete struct{ store.ClientRegistry }

func (failingClientDelete) DeleteClient(context.Context, string) error { return errStoreDown }

func requireFaultLines(t *testing.T, log *operatorLog, want int) {
	t.Helper()
	lines := log.lines(t)
	if len(lines) != want {
		t.Fatalf("%d lines, want %d: %s", len(lines), want, log.String())
	}
	for _, line := range lines {
		requireLine(t, line, map[string]any{"level": "ERROR", "endpoint": "registration"})
		if id, _ := line["client_id"].(string); id == "" {
			t.Errorf("no client_id in %v", line)
		}
		if stage, _ := line["failure_stage"].(string); stage == "" {
			t.Errorf("no failure_stage in %v", line)
		}
	}
}

// TestCleanupFailure_NamesClientEndpointAndStage fails what runs after the
// outcome of a request is settled.
func TestCleanupFailure_NamesClientEndpointAndStage(t *testing.T) {
	t.Parallel()

	t.Run("deletion", func(t *testing.T) {
		t.Parallel()
		_, st := newHangupStore(t)
		var log operatorLog
		r := bearerRequest(http.MethodDelete, "/register/"+hangupClientID, "")
		r.Header.Set("Authorization", "Bearer "+hangupRAT)
		w := httptest.NewRecorder()
		Handler(Deps{
			Issuer: hangupIssuer, RegisterPath: "/register", Clients: st, Audit: log.emitter(),
			RegistrationAccessTokens: failingTokenDelete{st.RegistrationAccessTokens()},
			GrantSubjects:            st.Grants().(store.GrantSubjectLister),
			OnClientDeletedSnapshot:  func(context.Context, *store.Client, []string) error { return errStoreDown },
			OnClientDeleted:          func(context.Context, string) error { return errStoreDown },
		}).ServeHTTP(w, r)
		if w.Code != http.StatusNoContent {
			t.Errorf("status = %d, want 204: %s", w.Code, w.Body)
		}
		requireFaultLines(t, &log, 3)
	})
	t.Run("rollback of a registration", func(t *testing.T) {
		t.Parallel()
		st := inmem.New()
		var log operatorLog
		w := httptest.NewRecorder()
		Handler(Deps{
			Issuer: hangupIssuer, RegisterPath: "/register", Audit: log.emitter(),
			Clients: failingClientDelete{st}, RegistrationAccessTokens: failingTokenDelete{st.RegistrationAccessTokens()},
			InitialAccessTokens: fixedInitialToken{
				rec:          &store.InitialAccessToken{ID: "iat", ExpiresAt: time.Date(2126, 5, 3, 0, 0, 0, 0, time.UTC)},
				incrementErr: store.ErrNotFound,
			},
		}).ServeHTTP(w, bearerRequest(http.MethodPost, "/register",
			`{"redirect_uris":["https://rp.example.com/cb"],"token_endpoint_auth_method":"none"}`))
		if w.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401: %s", w.Code, w.Body)
		}
		requireFaultLines(t, &log, 2)
	})
}

// leavingStreams ends the caller's request during the read of the stream.
type leavingStreams struct {
	store.SSFStreamStore
	leave context.CancelFunc
}

func (s leavingStreams) GetByClient(ctx context.Context, _ string) (*store.SSFStream, error) {
	s.leave()
	return nil, ctx.Err()
}

// TestDelete_CallerLeftDuringTheStreamLookup: nothing was deleted and nothing
// failed.
func TestDelete_CallerLeftDuringTheStreamLookup(t *testing.T) {
	t.Parallel()

	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	_, st := newHangupStore(t)
	var log operatorLog
	r := bearerRequest(http.MethodDelete, "/register/"+hangupClientID, "").WithContext(ctx)
	r.Header.Set("Authorization", "Bearer "+hangupRAT)
	Handler(Deps{
		Issuer: hangupIssuer, RegisterPath: "/register", Clients: st, Audit: log.emitter(),
		RegistrationAccessTokens: st.RegistrationAccessTokens(), SSFStreams: leavingStreams{leave: leave},
	}).ServeHTTP(httptest.NewRecorder(), r)
	if log.Len() != 0 || len(log.events) != 0 {
		t.Errorf("a caller that left is reported: %v %s", log.events, log.String())
	}
	if _, err := st.GetClient(context.Background(), hangupClientID); err != nil {
		t.Errorf("GetClient: %v, want the client kept", err)
	}
}

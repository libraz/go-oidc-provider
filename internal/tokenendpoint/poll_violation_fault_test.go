package tokenendpoint_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/ciba"
	"github.com/libraz/go-oidc-provider/internal/devicecode"
	"github.com/libraz/go-oidc-provider/internal/tokenendpoint"
	"github.com/libraz/go-oidc-provider/op/store"
)

// violationFault runs before each write of the poll-abuse policy; an error it
// returns stands in for the outcome of the write.
type violationFault func(write string) error

type violationDeviceCodes struct {
	store.DeviceCodeStore
	fault violationFault
}

func (s violationDeviceCodes) IncrementPollViolation(ctx context.Context, id string) (uint8, error) {
	if err := s.fault("increment"); err != nil {
		return 0, err
	}
	return s.DeviceCodeStore.IncrementPollViolation(ctx, id)
}

func (s violationDeviceCodes) Deny(ctx context.Context, id, reason string) error {
	if err := s.fault("deny"); err != nil {
		return err
	}
	return s.DeviceCodeStore.Deny(ctx, id, reason)
}

type violationCIBARequests struct {
	store.CIBARequestStore
	fault violationFault
}

func (s violationCIBARequests) IncrementPollViolation(ctx context.Context, id string) (uint8, error) {
	if err := s.fault("increment"); err != nil {
		return 0, err
	}
	return s.CIBARequestStore.IncrementPollViolation(ctx, id)
}

func (s violationCIBARequests) Deny(ctx context.Context, id, reason string) error {
	if err := s.fault("deny"); err != nil {
		return err
	}
	return s.CIBARequestStore.Deny(ctx, id, reason)
}

// TestPollViolation_StoreFaultIsLogged fails the writes that lock an abused
// record. The poll answers slow_down either way, so the log is the only sign
// that the lockout does not work. ErrConflict and ErrNotFound stay quiet: the
// record was decided or removed meanwhile, and nothing is left to lock.
func TestPollViolation_StoreFaultIsLogged(t *testing.T) {
	t.Parallel()

	const id = "poll-violation-record"
	down := errors.New("connection refused")
	grants := map[string]func(t *testing.T, fault violationFault, maxed bool) (tokenendpoint.Deps, *store.Client, url.Values, string){
		"device_code": func(t *testing.T, fault violationFault, maxed bool) (tokenendpoint.Deps, *store.Client, url.Values, string) {
			t.Helper()
			f := newDeviceCodeFixture(t)
			f.seedDeviceCode(t, &store.DeviceCode{ID: id, UserCode: "POLL-FALT", Scope: []string{"openid"}})
			codes := f.store.DeviceCodes()
			for i := 1; maxed && i < int(devicecode.MaxPollViolations); i++ {
				if _, err := codes.IncrementPollViolation(t.Context(), id); err != nil {
					t.Fatalf("IncrementPollViolation: %v", err)
				}
			}
			if err := codes.RecordPoll(t.Context(), id, f.clock.now.Add(-time.Millisecond), devicecode.DefaultInterval); err != nil {
				t.Fatalf("RecordPoll: %v", err)
			}
			f.deps.DeviceCodes = violationDeviceCodes{codes, fault}
			return f.deps, f.client, url.Values{"grant_type": {devCodeGrantURN}, "device_code": {id}}, f.secret
		},
		"ciba": func(t *testing.T, fault violationFault, maxed bool) (tokenendpoint.Deps, *store.Client, url.Values, string) {
			t.Helper()
			f := newCIBAFixture(t)
			f.seedCIBARequest(t, &store.CIBARequest{ID: id, Scope: []string{"openid"}})
			requests := f.store.CIBARequests()
			for i := 1; maxed && i < int(ciba.MaxPollViolations); i++ {
				if _, err := requests.IncrementPollViolation(t.Context(), id); err != nil {
					t.Fatalf("IncrementPollViolation: %v", err)
				}
			}
			if err := requests.RecordPoll(t.Context(), id, f.clock.now.Add(-time.Millisecond), ciba.DefaultInterval); err != nil {
				t.Fatalf("RecordPoll: %v", err)
			}
			f.deps.CIBARequests = violationCIBARequests{requests, fault}
			return f.deps, f.client, url.Values{"grant_type": {cibaGrantURN}, "auth_req_id": {id}}, f.secret
		},
	}
	messages := map[string]string{
		"increment": "a poll violation could not be counted",
		"deny":      "a poll-abuse lockout could not be stored",
	}
	for grant, build := range grants {
		for write, message := range messages {
			for name, tc := range map[string]struct {
				err   error
				left  bool // the caller gives up during the write
				lines int
			}{
				"store fault":          {err: down, lines: 1},
				"decided meanwhile":    {err: fmt.Errorf("update: %w", store.ErrConflict)},
				"removed meanwhile":    {err: fmt.Errorf("update: %w", store.ErrNotFound)},
				"caller left":          {err: context.Canceled, left: true},
				"cancelled by backend": {err: context.Canceled, lines: 1},
			} {
				t.Run(grant+"/"+write+"/"+name, func(t *testing.T) {
					t.Parallel()

					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					calls := 0
					deps, client, form, secret := build(t, func(call string) error {
						if call != write {
							return nil
						}
						calls++
						if tc.left {
							cancel()
						}
						return tc.err
					}, write == "deny")
					var log bytes.Buffer
					events := &recordingEmitter{}
					deps.Audit = audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), events)

					req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/token", strings.NewReader(form.Encode()))
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					req.SetBasicAuth(client.ID, secret)
					rec := httptest.NewRecorder()
					tokenendpoint.Handler(deps).ServeHTTP(rec, req)

					if got := cibaDecodeError(t, rec.Body.Bytes()); rec.Code != http.StatusBadRequest || got != "slow_down" {
						t.Fatalf("answer = %d %q, want 400 slow_down", rec.Code, got)
					}
					if calls != 1 {
						t.Fatalf("%s ran %d times, want 1", write, calls)
					}
					for _, lockout := range []string{devicecode.AuditPollAbuseLockout, ciba.AuditPollAbuseLockout} {
						if n := len(eventsNamed(events.events, lockout)); n != 0 {
							t.Errorf("%d %s events for a lockout that was not stored", n, lockout)
						}
					}
					out := log.String()
					if got := strings.Count(out, "\n"); got != tc.lines {
						t.Fatalf("%d log lines, want %d: %s", got, tc.lines, out)
					}
					if tc.lines == 0 {
						return
					}
					for _, want := range []string{"level=ERROR", message, "client_id=" + client.ID, "endpoint=token", "failure_stage=poll_evaluate", tc.err.Error()} {
						if !strings.Contains(out, want) {
							t.Errorf("log = %q, want %q in it", out, want)
						}
					}
				})
			}
		}
	}
}

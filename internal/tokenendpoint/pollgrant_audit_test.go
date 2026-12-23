package tokenendpoint_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/ciba"
	"github.com/libraz/go-oidc-provider/internal/devicecode"
	"github.com/libraz/go-oidc-provider/op/store"
)

const cibaGrantURN = "urn:openid:params:grant-type:ciba"

// eventsNamed returns the recorded events carrying name.
func eventsNamed(events []audit.Event, name string) []audit.Event {
	var out []audit.Event
	for _, ev := range events {
		if ev.Name == name {
			out = append(out, ev)
		}
	}
	return out
}

// assertSlowDownAudit checks that a slow_down poll raised both the
// rejection event and the ladder event with the interval the client
// actually observed.
func assertSlowDownAudit(t *testing.T, events []audit.Event, rejected, slowDown string) {
	t.Helper()
	rej := eventsNamed(events, rejected)
	if len(rej) != 1 || rej[0].Extras["reason"] != "slow_down" {
		t.Errorf("%s events = %+v, want one with reason slow_down", rejected, rej)
	}
	slow := eventsNamed(events, slowDown)
	if len(slow) != 1 {
		t.Fatalf("%s emitted %d times, want 1", slowDown, len(slow))
	}
	for key, want := range map[string]string{
		"observed_interval":  "2s",
		"effective_interval": "5s",
		"next_interval":      "10s",
	} {
		if got := slow[0].Extras[key]; got != want {
			t.Errorf("extras.%s = %v, want %s", key, got, want)
		}
	}
}

func TestHandleDeviceCode_SlowDownAudit(t *testing.T) {
	t.Parallel()
	f := newDeviceCodeFixture(t)
	const code = "device-code-slow-down-audit"
	f.seedDeviceCode(t, &store.DeviceCode{ID: code, UserCode: "SLOW-DOWN", Scope: []string{"openid"}})
	if err := f.store.DeviceCodes().RecordPoll(context.Background(), code, f.clock.now.Add(-2*time.Second), devicecode.DefaultInterval); err != nil {
		t.Fatalf("RecordPoll: %v", err)
	}
	emitter := &deviceCodeRecordingEmitter{}
	f.deps.Audit = emitter

	rec := f.post(t, url.Values{"grant_type": {devCodeGrantURN}, "device_code": {code}})
	if got := deviceCodeDecodeError(t, rec.Body.Bytes()); got != "slow_down" {
		t.Fatalf("error = %q, want slow_down", got)
	}
	assertSlowDownAudit(t, emitter.events, devicecode.AuditTokenRejected, devicecode.AuditTokenSlowDown)
}

func TestHandleCIBA_SlowDownAudit(t *testing.T) {
	t.Parallel()
	f := newCIBAFixture(t)
	f.seedCIBARequest(t, &store.CIBARequest{
		ID:           "auth-req-slow-down-audit",
		Scope:        []string{"openid"},
		Interval:     ciba.DefaultInterval,
		LastPolledAt: ptrTime(f.clock.now.Add(-2 * time.Second)),
	})
	emitter := &recordingEmitter{}
	f.deps.Audit = emitter

	rec := f.post(t, url.Values{"grant_type": {cibaGrantURN}, "auth_req_id": {"auth-req-slow-down-audit"}})
	if got := cibaDecodeError(t, rec.Body.Bytes()); got != "slow_down" {
		t.Fatalf("error = %q, want slow_down", got)
	}
	assertSlowDownAudit(t, emitter.events, ciba.AuditTokenRejected, ciba.AuditTokenSlowDown)
}

// racingDeviceCodeStore redeems the record between the handler's lookup
// and its Consume, the interleaving a concurrent winning poll produces.
type racingDeviceCodeStore struct{ store.DeviceCodeStore }

func (s racingDeviceCodeStore) Consume(ctx context.Context, id string) (*store.DeviceCode, error) {
	if _, err := s.DeviceCodeStore.Consume(ctx, id); err != nil {
		return nil, err
	}
	return s.DeviceCodeStore.Consume(ctx, id)
}

// racingCIBAStore is [racingDeviceCodeStore] for CIBA requests.
type racingCIBAStore struct{ store.CIBARequestStore }

func (s racingCIBAStore) Consume(ctx context.Context, id string) (*store.CIBARequest, error) {
	if _, err := s.CIBARequestStore.Consume(ctx, id); err != nil {
		return nil, err
	}
	return s.CIBARequestStore.Consume(ctx, id)
}

func TestHandleDeviceCode_LostConsumeRaceIsAudited(t *testing.T) {
	t.Parallel()
	f := newDeviceCodeFixture(t)
	const code = "device-code-race-audit"
	f.seedDeviceCode(t, &store.DeviceCode{ID: code, UserCode: "RACE-CODE", Scope: []string{"openid"}})
	seedSubject(t, f.store, "user-42")
	if err := f.store.DeviceCodes().Approve(context.Background(), code, "user-42", f.clock.now); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	f.deps.DeviceCodes = racingDeviceCodeStore{f.store.DeviceCodes()}
	emitter := &deviceCodeRecordingEmitter{}
	f.deps.Audit = emitter

	rec := f.post(t, url.Values{"grant_type": {devCodeGrantURN}, "device_code": {code}})
	if got := deviceCodeDecodeError(t, rec.Body.Bytes()); got != "expired_token" {
		t.Fatalf("error = %q, want expired_token", got)
	}
	rej := eventsNamed(emitter.events, devicecode.AuditTokenRejected)
	if len(rej) != 1 || rej[0].Extras["reason"] != "expired_token" {
		t.Errorf("rejected events = %+v, want one with reason expired_token", rej)
	}
}

func TestHandleCIBA_LostConsumeRaceIsAudited(t *testing.T) {
	t.Parallel()
	f := newCIBAFixture(t)
	const id = "auth-req-race-audit"
	f.seedCIBARequest(t, &store.CIBARequest{ID: id, Scope: []string{"openid"}})
	seedSubject(t, f.store, "user-42")
	if err := f.store.CIBARequests().Approve(context.Background(), id, "user-42", "", f.clock.now); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	f.deps.CIBARequests = racingCIBAStore{f.store.CIBARequests()}
	emitter := &recordingEmitter{}
	f.deps.Audit = emitter

	rec := f.post(t, url.Values{"grant_type": {cibaGrantURN}, "auth_req_id": {id}})
	if got := cibaDecodeError(t, rec.Body.Bytes()); got != "invalid_grant" {
		t.Fatalf("error = %q, want invalid_grant", got)
	}
	rej := eventsNamed(emitter.events, ciba.AuditTokenRejected)
	if len(rej) != 1 || rej[0].Extras["reason"] != "invalid_grant" {
		t.Errorf("rejected events = %+v, want one with reason invalid_grant", rej)
	}
}

func TestHandleDeviceCode_IssuedAuditNamesClientAndSubject(t *testing.T) {
	t.Parallel()
	f := newDeviceCodeFixture(t)
	const code = "device-code-issued-audit"
	f.seedDeviceCode(t, &store.DeviceCode{ID: code, UserCode: "ISSU-CODE", Scope: []string{"openid"}})
	seedSubject(t, f.store, "user-42")
	if err := f.store.DeviceCodes().Approve(context.Background(), code, "user-42", f.clock.now); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	emitter := &deviceCodeRecordingEmitter{}
	f.deps.Audit = emitter

	rec := f.post(t, url.Values{"grant_type": {devCodeGrantURN}, "device_code": {code}})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	issued := eventsNamed(emitter.events, devicecode.AuditTokenIssued)
	if len(issued) != 1 {
		t.Fatalf("issued events = %d, want 1", len(issued))
	}
	if got := issued[0].Extras["client_id"]; got != f.client.ID {
		t.Errorf("extras.client_id = %v, want %s", got, f.client.ID)
	}
	if got := issued[0].Extras["subject"]; got != "user-42" {
		t.Errorf("extras.subject = %v, want user-42", got)
	}
}

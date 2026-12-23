package tokenendpoint_test

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/ciba"
	"github.com/libraz/go-oidc-provider/internal/devicecode"
	"github.com/libraz/go-oidc-provider/op/store"
)

// assertOneLockout requires exactly one lockout event carrying the strike
// count that tripped it.
func assertOneLockout(t *testing.T, events []audit.Event, name, clientID string, maxStrikes int) {
	t.Helper()
	got := eventsNamed(events, name)
	if len(got) != 1 {
		t.Fatalf("%s events = %d, want 1", name, len(got))
	}
	ev := got[0]
	if ev.Level != audit.LevelWarn || ev.ClientID != clientID {
		t.Errorf("level = %v, client = %q; want warn, %q", ev.Level, ev.ClientID, clientID)
	}
	if ev.Extras["strikes"] != maxStrikes || ev.Extras["max_strikes"] != maxStrikes {
		t.Errorf("extras = %v, want strikes and max_strikes %d", ev.Extras, maxStrikes)
	}
}

// TestHandleDeviceCode_PollAbuseLockoutIsAudited pins that the poll that
// denies the record says so, and that polls of the locked record do not
// repeat it.
func TestHandleDeviceCode_PollAbuseLockoutIsAudited(t *testing.T) {
	t.Parallel()
	f := newDeviceCodeFixture(t)
	const code = "device-code-poll-abuse"
	f.seedDeviceCode(t, &store.DeviceCode{ID: code, UserCode: "POLL-ABUS", Scope: []string{"openid"}})
	emitter := &deviceCodeRecordingEmitter{}
	f.deps.Audit = emitter

	form := url.Values{"grant_type": {devCodeGrantURN}, "device_code": {code}}
	poll := func() string {
		t.Helper()
		if err := f.store.DeviceCodes().RecordPoll(context.Background(), code, f.clock.now.Add(-time.Millisecond), devicecode.DefaultInterval); err != nil {
			t.Fatalf("RecordPoll: %v", err)
		}
		return deviceCodeDecodeError(t, f.post(t, form).Body.Bytes())
	}
	for i := range int(devicecode.MaxPollViolations) {
		if n := len(eventsNamed(emitter.events, devicecode.AuditPollAbuseLockout)); n != 0 {
			t.Fatalf("lockout reported after %d strikes", i)
		}
		if got := poll(); got != "slow_down" {
			t.Fatalf("poll %d: error = %q, want slow_down", i, got)
		}
	}
	if got := deviceCodeDecodeError(t, f.post(t, form).Body.Bytes()); got != "access_denied" {
		t.Fatalf("locked record: error = %q, want access_denied", got)
	}
	assertOneLockout(t, emitter.events, devicecode.AuditPollAbuseLockout, f.client.ID, int(devicecode.MaxPollViolations))
}

// TestHandleCIBA_PollAbuseLockoutIsAudited is the CIBA counterpart, with
// the threshold overridden so the event reports the one in force.
func TestHandleCIBA_PollAbuseLockoutIsAudited(t *testing.T) {
	t.Parallel()
	f := newCIBAFixture(t)
	const id = "auth-req-poll-abuse-audit"
	const maxStrikes = 2
	f.deps.CIBAMaxPollViolations = maxStrikes
	f.seedCIBARequest(t, &store.CIBARequest{ID: id, Scope: []string{"openid"}, Interval: ciba.DefaultInterval})
	emitter := &recordingEmitter{}
	f.deps.Audit = emitter

	for i := range maxStrikes {
		if err := f.store.CIBARequests().RecordPoll(context.Background(), id, f.clock.now.Add(-time.Millisecond), ciba.DefaultInterval); err != nil {
			t.Fatalf("RecordPoll: %v", err)
		}
		rec := f.post(t, url.Values{"grant_type": {cibaGrantURN}, "auth_req_id": {id}})
		if got := cibaDecodeError(t, rec.Body.Bytes()); got != "slow_down" {
			t.Fatalf("poll %d: error = %q, want slow_down", i, got)
		}
	}
	assertOneLockout(t, emitter.events, ciba.AuditPollAbuseLockout, f.client.ID, maxStrikes)
}

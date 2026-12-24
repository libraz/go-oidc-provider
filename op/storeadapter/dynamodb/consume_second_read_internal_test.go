package oidcdynamo

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"github.com/libraz/go-oidc-provider/op/store"
)

// movedOnAPI answers the first read with one item and every later read with
// another. It takes no write.
type movedOnAPI struct {
	API
	first, later item
	reads        int
}

func (a *movedOnAPI) GetItem(
	context.Context, *dynamodb.GetItemInput, ...func(*dynamodb.Options),
) (*dynamodb.GetItemOutput, error) {
	if a.reads++; a.reads == 1 {
		return &dynamodb.GetItemOutput{Item: a.first}, nil
	}
	return &dynamodb.GetItemOutput{Item: a.later}, nil
}

// TestConsume_NamesWhatEndedTheApproval: a record that left the approved
// state between the two reads of Consume is reported consumed only if it was
// redeemed, and as a conflict if it was denied or revoked.
func TestConsume_NamesWhatEndedTheApproval(t *testing.T) {
	t.Parallel()
	const id = "poll-id"
	expires := time.Now().Add(time.Hour)
	must := func(i item, err error) item {
		t.Helper()
		if err != nil {
			t.Fatalf("item: %v", err)
		}
		return i
	}
	device := func(st store.DeviceCodeStatus) item {
		rec := &store.DeviceCode{ID: id, UserCode: "ABCDEFGH", Status: st, ExpiresAt: expires}
		return must(deviceCodeItemFrom(rec, digestKey(id), rec.UserCode))
	}
	ciba := func(st store.CIBARequestStatus) item {
		return must(cibaItem(&store.CIBARequest{ID: id, Subject: "sub", Status: st, ExpiresAt: expires}, digestKey(id)))
	}
	consumeDevice := func(s *Store) error {
		_, err := s.DeviceCodes().Consume(t.Context(), id)
		return err
	}
	consumeCIBA := func(s *Store) error {
		_, err := s.CIBARequests().Consume(t.Context(), id)
		return err
	}
	for name, tc := range map[string]struct {
		first, later item
		consume      func(*Store) error
		want         error
	}{
		"device code revoked":   {device(store.DeviceCodeStatusApproved), device(store.DeviceCodeStatusDenied), consumeDevice, store.ErrConflict},
		"device code redeemed":  {device(store.DeviceCodeStatusApproved), device(store.DeviceCodeStatusConsumed), consumeDevice, store.ErrAlreadyConsumed},
		"CIBA request denied":   {ciba(store.CIBARequestStatusApproved), ciba(store.CIBARequestStatusDenied), consumeCIBA, store.ErrConflict},
		"CIBA request redeemed": {ciba(store.CIBARequestStatusApproved), ciba(store.CIBARequestStatusConsumed), consumeCIBA, store.ErrAlreadyConsumed},
	} {
		s, err := New(&movedOnAPI{first: tc.first, later: tc.later})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := tc.consume(s); !errors.Is(err, tc.want) {
			t.Errorf("%s: Consume = %v, want %v", name, err, tc.want)
		}
	}
}

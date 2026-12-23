package oidcdynamo

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"github.com/libraz/go-oidc-provider/op/store"
)

// purgeFaultAPI holds at most one stream and fails the next queue read
// while fault is set.
type purgeFaultAPI struct {
	API
	stream  item
	fault   error
	queries int
}

func (a *purgeFaultAPI) GetItem(
	context.Context, *dynamodb.GetItemInput, ...func(*dynamodb.Options),
) (*dynamodb.GetItemOutput, error) {
	return &dynamodb.GetItemOutput{Item: a.stream}, nil
}

func (a *purgeFaultAPI) Query(
	context.Context, *dynamodb.QueryInput, ...func(*dynamodb.Options),
) (*dynamodb.QueryOutput, error) {
	a.queries++
	if err := a.fault; err != nil {
		a.fault = nil
		return nil, err
	}
	return &dynamodb.QueryOutput{}, nil
}

func (a *purgeFaultAPI) TransactWriteItems(
	context.Context, *dynamodb.TransactWriteItemsInput, ...func(*dynamodb.Options),
) (*dynamodb.TransactWriteItemsOutput, error) {
	a.stream = nil
	return &dynamodb.TransactWriteItemsOutput{}, nil
}

func newPurgeFaultStreams(t *testing.T, stream item) (*ssfStreamStore, *purgeFaultAPI) {
	t.Helper()
	api := &purgeFaultAPI{stream: stream, fault: errors.New("throttled")}
	s, err := New(api)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return &ssfStreamStore{parent: s}, api
}

// TestSSFStreamDelete_FailedPurgeLeavesTheStreamToRetry pins that the
// stream stays readable until its queue is empty: a caller that looks the
// stream up before deleting it could not otherwise finish the job.
func TestSSFStreamDelete_FailedPurgeLeavesTheStreamToRetry(t *testing.T) {
	t.Parallel()
	streams, api := newPurgeFaultStreams(t, newItem(ssfStreamKey("s")).set(attrClientID, "c"))
	if err := streams.Delete(t.Context(), "s"); err == nil {
		t.Fatal("Delete with a failing purge: want the fault, got nil")
	}
	if api.stream == nil {
		t.Fatal("the stream was removed although its queue was not emptied")
	}
	if err := streams.Delete(t.Context(), "s"); err != nil {
		t.Fatalf("retried Delete: %v", err)
	}
	if api.stream != nil {
		t.Fatal("the retry left the stream")
	}
}

// TestSSFStreamDelete_EmptiesTheQueueOfARemovedStream pins the retry of a
// Delete whose purge failed after the stream was gone.
func TestSSFStreamDelete_EmptiesTheQueueOfARemovedStream(t *testing.T) {
	t.Parallel()
	streams, api := newPurgeFaultStreams(t, nil)
	if err := streams.Delete(t.Context(), "s"); err == nil || errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Delete with a failing purge = %v, want the fault", err)
	}
	if err := streams.Delete(t.Context(), "s"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Delete of a removed stream = %v, want ErrNotFound", err)
	}
	if api.queries != 2 {
		t.Fatalf("queue reads = %d, want one per Delete", api.queries)
	}
}

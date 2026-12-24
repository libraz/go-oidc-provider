//go:build testcontainers

package oidcdynamo_test

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsdynamodb "github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcdynamo "github.com/libraz/go-oidc-provider/op/storeadapter/dynamodb"
)

// afterStreamReadAPI runs change once, after the next read of an SSF stream.
type afterStreamReadAPI struct {
	oidcdynamo.API
	change *atomic.Pointer[func()]
}

func (a afterStreamReadAPI) GetItem(
	ctx context.Context,
	in *awsdynamodb.GetItemInput,
	opts ...func(*awsdynamodb.Options),
) (*awsdynamodb.GetItemOutput, error) {
	out, err := a.API.GetItem(ctx, in, opts...)
	if strings.HasSuffix(aws.ToString(in.TableName), "_ssf_streams") {
		if change := a.change.Swap(nil); change != nil {
			(*change)()
		}
	}
	return out, err
}

func versionStream(updated time.Time, endpoint string) *store.SSFStream {
	return &store.SSFStream{
		ID: "version-stream", ClientID: "version-client", Status: store.SSFStreamEnabled,
		Delivery:  store.SSFDelivery{Method: store.SSFDeliveryPush, EndpointURL: endpoint},
		CreatedAt: contract.Reference, UpdatedAt: updated,
	}
}

// TestSSF_StreamCreatedAgainIsNotOverwritten: a swap that read a stream must
// not replace the one created under the same ID after a delete.
func TestSSF_StreamCreatedAgainIsNotOverwritten(t *testing.T) {
	t.Parallel()

	var change atomic.Pointer[func()]
	s, _ := newWrappedStore(t, "verssf_", func(api oidcdynamo.API) oidcdynamo.API {
		return afterStreamReadAPI{API: api, change: &change}
	})
	ctx := t.Context()
	streams := s.SSFStreams()
	swapper, ok := streams.(store.SSFStreamStoreCAS)
	if !ok {
		t.Fatal("the stream store offers no CompareAndSwap")
	}
	first := versionStream(contract.Reference, "https://first.example.com/events")
	if err := streams.Create(ctx, first); err != nil {
		t.Fatalf("Create: %v", err)
	}
	fired := false
	again := func() {
		fired = true
		if err := streams.Delete(ctx, first.ID); err != nil {
			t.Errorf("Delete: %v", err)
		}
		if err := streams.Create(ctx, versionStream(contract.Reference.Add(time.Minute), "https://second.example.com/events")); err != nil {
			t.Errorf("second Create: %v", err)
		}
	}
	change.Store(&again)

	next := versionStream(contract.Reference.Add(2*time.Minute), "https://stale.example.com/events")
	if err := swapper.CompareAndSwap(ctx, first, next, nil); !errors.Is(err, store.ErrConflict) {
		t.Errorf("CompareAndSwap = %v, want ErrConflict", err)
	}
	if !fired {
		t.Fatal("the stream was not replaced between the read and the write")
	}
	got, err := streams.Get(ctx, first.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Delivery.EndpointURL != "https://second.example.com/events" {
		t.Errorf("endpoint = %q, want the second stream's", got.Delivery.EndpointURL)
	}
}

// TestSSF_StoredStreamCountsKeepCounting: a stream whose version was counted
// from zero is still updated, one version at a time.
func TestSSF_StoredStreamCountsKeepCounting(t *testing.T) {
	t.Parallel()

	s, client := newWrappedStore(t, "verssfold_", nil)
	ctx := t.Context()
	st := versionStream(contract.Reference, "https://first.example.com/events")
	if err := s.SSFStreams().Create(ctx, st); err != nil {
		t.Fatalf("Create: %v", err)
	}
	table := tableName(t, s, "_ssf_streams")
	found := itemsWithVersion(t, client, table, st.ID)
	if len(found) != 1 {
		t.Fatalf("%d stream items, want 1", len(found))
	}
	pk, _ := found[0]["pk"].(*types.AttributeValueMemberS)
	for _, stored := range []int64{0, 1, 7} {
		setVersion(t, client, table, pk.Value, stored)
		if err := s.SSFStreams().Update(ctx, st, nil); err != nil {
			t.Fatalf("Update at version %d: %v", stored, err)
		}
		if got := readVersion(t, client, table, pk.Value); got != stored+1 {
			t.Errorf("version after %d = %d", stored, got)
		}
	}
}

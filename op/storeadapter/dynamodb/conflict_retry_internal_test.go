package oidcdynamo

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/libraz/go-oidc-provider/op/store"
)

// contendedAPI refuses the first conflicts writes the way the service does
// while a transaction holds the item. DynamoDB Local serialises requests
// and never produces these refusals itself.
type contendedAPI struct {
	API
	conflicts int
	calls     int
}

func (a *contendedAPI) refuse() bool {
	a.calls++
	return a.calls <= a.conflicts
}

func (a *contendedAPI) UpdateItem(
	context.Context, *dynamodb.UpdateItemInput, ...func(*dynamodb.Options),
) (*dynamodb.UpdateItemOutput, error) {
	if a.refuse() {
		return nil, &types.TransactionConflictException{}
	}
	return &dynamodb.UpdateItemOutput{}, nil
}

func (a *contendedAPI) TransactWriteItems(
	context.Context, *dynamodb.TransactWriteItemsInput, ...func(*dynamodb.Options),
) (*dynamodb.TransactWriteItemsOutput, error) {
	if a.refuse() {
		return nil, &types.TransactionCanceledException{CancellationReasons: []types.CancellationReason{
			{Code: aws.String("None")}, {Code: aws.String("TransactionConflict")},
		}}
	}
	return &dynamodb.TransactWriteItemsOutput{}, nil
}

func newContendedStore(t *testing.T, conflicts int) (*Store, *contendedAPI) {
	t.Helper()
	api := &contendedAPI{conflicts: conflicts}
	s, err := New(api)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s, api
}

func commitOne(t *testing.T, s *Store) error {
	t.Helper()
	b := newTxBuffer(s)
	if err := b.put(s.names.grants, "g", newItem("g")); err != nil {
		t.Fatalf("put: %v", err)
	}
	return b.commit(t.Context())
}

func TestTransactionConflict_WritesAreReissued(t *testing.T) {
	t.Parallel()

	t.Run("cascade update", func(t *testing.T) {
		t.Parallel()
		s, api := newContendedStore(t, 2)
		if _, err := s.refreshesImpl.revokeOne(t.Context(), "pk", "", s.now()); err != nil {
			t.Fatalf("revokeOne stopped at a transaction in progress: %v", err)
		}
		if api.calls != 3 {
			t.Fatalf("calls = %d, want 3", api.calls)
		}
	})

	t.Run("commit", func(t *testing.T) {
		t.Parallel()
		s, api := newContendedStore(t, 2)
		if err := commitOne(t, s); err != nil {
			t.Fatalf("commit: %v", err)
		}
		if api.calls != 3 {
			t.Fatalf("calls = %d, want 3", api.calls)
		}
	})
}

func TestTransactionConflict_ExhaustedCommitReportsErrConflict(t *testing.T) {
	t.Parallel()

	s, api := newContendedStore(t, conflictAttempts+1)
	if err := commitOne(t, s); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("commit = %v, want ErrConflict", err)
	}
	if api.calls != conflictAttempts {
		t.Fatalf("calls = %d, want %d", api.calls, conflictAttempts)
	}
}

func TestTransactionConflict_StopsWithTheContext(t *testing.T) {
	t.Parallel()

	s, api := newContendedStore(t, conflictAttempts)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.refreshesImpl.revokeOne(ctx, "pk", "", s.now()); !errors.Is(err, context.Canceled) {
		t.Fatalf("revokeOne = %v, want the caller's context.Canceled", err)
	}
	if api.calls != 1 {
		t.Fatalf("calls = %d, want 1", api.calls)
	}
}

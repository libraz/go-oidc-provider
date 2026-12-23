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

var errThrottled = errors.New("throttled")

// failingRereadAPI refuses every conditional write and fails the read
// after the first reads, the one that would tell why.
type failingRereadAPI struct {
	API
	item  item
	reads int
}

func (a *failingRereadAPI) TransactWriteItems(
	context.Context, *dynamodb.TransactWriteItemsInput, ...func(*dynamodb.Options),
) (*dynamodb.TransactWriteItemsOutput, error) {
	return nil, &types.TransactionCanceledException{CancellationReasons: []types.CancellationReason{
		{Code: aws.String(conditionalCheckFailed)},
	}}
}

func (a *failingRereadAPI) GetItem(
	context.Context, *dynamodb.GetItemInput, ...func(*dynamodb.Options),
) (*dynamodb.GetItemOutput, error) {
	if a.reads == 0 {
		return nil, errThrottled
	}
	a.reads--
	return &dynamodb.GetItemOutput{Item: a.item}, nil
}

func wantThrottled(t *testing.T, op string, err error) {
	t.Helper()
	if !errors.Is(err, errThrottled) || errors.Is(err, store.ErrConflict) ||
		errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrAlreadyConsumed) {
		t.Fatalf("%s = %v, want the fault of the read", op, err)
	}
}

// TestIncrementUses_ReportsAFailedReread pins that a store fault is not
// reported as a token that has no uses left.
func TestIncrementUses_ReportsAFailedReread(t *testing.T) {
	t.Parallel()
	s, err := New(&failingRereadAPI{item: newItem("iat").setN(attrUses, 0).setN(attrMaxUses, 1), reads: 1})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = s.InitialAccessTokens().IncrementUses(t.Context(), "iat")
	wantThrottled(t, "IncrementUses", err)
}

// TestTOTPAccept_ReportsAFailedReread pins that a store fault is not
// reported as a replayed code.
func TestTOTPAccept_ReportsAFailedReread(t *testing.T) {
	t.Parallel()
	rec := &store.TOTPRecord{Subject: "sub", SecretCiphertext: []byte("sealed"), LastAcceptedStep: 1, Version: 1}
	stored, err := totpItem(rec)
	if err != nil {
		t.Fatalf("totpItem: %v", err)
	}
	s, err := New(&failingRereadAPI{item: stored, reads: 1})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	next := *rec
	next.LastAcceptedStep = 2
	wantThrottled(t, "Accept", s.TOTPs().Accept(t.Context(), &next))
}

// TestConsumeApproved_ReportsAFailedReread pins that a lost claim followed
// by a failed read is neither a replay nor a pending request.
func TestConsumeApproved_ReportsAFailedReread(t *testing.T) {
	t.Parallel()
	finds := 0
	_, err := consumeApproved(
		func() (*int, error) {
			if finds++; finds > 1 {
				return nil, errThrottled
			}
			approved := 1
			return &approved, nil
		},
		func(status *int) int { return *status },
		1, 2,
		func() error { return store.ErrConflict },
	)
	wantThrottled(t, "consumeApproved", err)
}

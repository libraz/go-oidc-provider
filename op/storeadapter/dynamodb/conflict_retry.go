package oidcdynamo

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// conflictAttempts and conflictBackoff bound how long a write waits out a
// transaction in progress on the same item. The delay doubles per attempt.
const (
	conflictAttempts = 5
	conflictBackoff  = 10 * time.Millisecond
)

// conflictRetryAPI re-issues a write DynamoDB refused because another
// transaction held the item. Such a write was never evaluated: its
// condition neither held nor failed, so it says nothing about the record,
// and the SDK's own retryer does not cover it. Re-issuing it is safe for
// the same reason, and turns the refusal into the condition's real answer.
type conflictRetryAPI struct{ API }

func (a conflictRetryAPI) PutItem(
	ctx context.Context, in *dynamodb.PutItemInput, opts ...func(*dynamodb.Options),
) (*dynamodb.PutItemOutput, error) {
	return retryConflict(ctx, func() (*dynamodb.PutItemOutput, error) { return a.API.PutItem(ctx, in, opts...) })
}

func (a conflictRetryAPI) UpdateItem(
	ctx context.Context, in *dynamodb.UpdateItemInput, opts ...func(*dynamodb.Options),
) (*dynamodb.UpdateItemOutput, error) {
	return retryConflict(ctx, func() (*dynamodb.UpdateItemOutput, error) { return a.API.UpdateItem(ctx, in, opts...) })
}

func (a conflictRetryAPI) DeleteItem(
	ctx context.Context, in *dynamodb.DeleteItemInput, opts ...func(*dynamodb.Options),
) (*dynamodb.DeleteItemOutput, error) {
	return retryConflict(ctx, func() (*dynamodb.DeleteItemOutput, error) { return a.API.DeleteItem(ctx, in, opts...) })
}

func (a conflictRetryAPI) TransactWriteItems(
	ctx context.Context, in *dynamodb.TransactWriteItemsInput, opts ...func(*dynamodb.Options),
) (*dynamodb.TransactWriteItemsOutput, error) {
	return retryConflict(ctx, func() (*dynamodb.TransactWriteItemsOutput, error) {
		return a.API.TransactWriteItems(ctx, in, opts...)
	})
}

// retryConflict runs write until it is evaluated, the attempts run out, or
// ctx ends. It returns the last refusal in the second case and the error of
// ctx in the third: a caller that gave up is not told of a lost race.
func retryConflict[T any](ctx context.Context, write func() (T, error)) (T, error) {
	delay := conflictBackoff
	for attempt := 1; ; attempt++ {
		out, err := write()
		if !isTransactionConflict(err) || attempt >= conflictAttempts {
			return out, err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return out, ctx.Err()
		case <-timer.C:
		}
		delay *= 2
	}
}

// isTransactionConflict reports whether a write was refused because a
// transaction in progress held one of its items. A cancellation that also
// carries a failed condition is that condition's answer, not a conflict.
func isTransactionConflict(err error) bool {
	var conflict *types.TransactionConflictException
	if errors.As(err, &conflict) {
		return true
	}
	codes := transactionCancellationCodes(err)
	return slices.Contains(codes, transactionConflict) && !slices.Contains(codes, conditionalCheckFailed)
}

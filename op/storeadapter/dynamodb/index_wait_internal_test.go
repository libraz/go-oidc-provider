package oidcdynamo

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// backfillingAPI reports an index as creating until ready.
type backfillingAPI struct {
	API
	index string
	ready time.Time
}

func (a *backfillingAPI) DescribeTable(
	context.Context, *dynamodb.DescribeTableInput, ...func(*dynamodb.Options),
) (*dynamodb.DescribeTableOutput, error) {
	status := types.IndexStatusCreating
	if !time.Now().Before(a.ready) {
		status = types.IndexStatusActive
	}
	return &dynamodb.DescribeTableOutput{Table: &types.TableDescription{
		GlobalSecondaryIndexes: []types.GlobalSecondaryIndexDescription{{
			IndexName: aws.String(a.index), IndexStatus: status,
		}},
	}}, nil
}

// TestWaitForIndex_OutlastsABackfillOfMinutes pins that the wait covers a
// backfill as long as the service takes for one.
func TestWaitForIndex_OutlastsABackfillOfMinutes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := &Store{api: &backfillingAPI{index: indexByClient, ready: time.Now().Add(15 * time.Minute)}}
		if err := s.waitForIndex(t.Context(), "table", indexByClient); err != nil {
			t.Fatalf("waitForIndex: %v", err)
		}
	})
}

// TestWaitForIndex_ReportsTheStatusItGaveUpOn pins that a wait cut short
// says how long it lasted and what state the index was in.
func TestWaitForIndex_ReportsTheStatusItGaveUpOn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute+time.Millisecond)
		defer cancel()
		s := &Store{api: &backfillingAPI{index: indexByClient, ready: time.Now().Add(time.Hour)}}
		err := s.waitForIndex(ctx, "table", indexByClient)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waitForIndex = %v, want the deadline", err)
		}
		if msg := err.Error(); !strings.Contains(msg, `is "CREATING" after 5m0s`) {
			t.Fatalf("waitForIndex = %q, want the last status and the time waited", msg)
		}
	})
}

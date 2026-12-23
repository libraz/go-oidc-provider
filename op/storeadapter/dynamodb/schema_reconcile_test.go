//go:build testcontainers

package oidcdynamo_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsdynamodb "github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/libraz/go-oidc-provider/op/store"
	oidcdynamo "github.com/libraz/go-oidc-provider/op/storeadapter/dynamodb"
)

// TestCreateTables_AddsIndexesMissingFromAnExistingTable pins the
// upgrade path. A deployment that provisioned its tables through
// [Store.CreateTables] before the access-token registry gained its
// client index has a table DynamoDB reports as present and healthy;
// CreateTables used to return early on it, leaving the client-deletion
// cascade to fail its query at the moment it was needed rather than at
// provisioning time.
//
// The test builds every table from its current definition, that one
// without the index, and asserts CreateTables converges it.
//
// They are built without TTL: dynamodb-local 3.3.2 has ten job threads, three
// always busy and one more per table with TTL, so seven can leave none for an index.
func TestCreateTables_AddsIndexesMissingFromAnExistingTable(t *testing.T) {
	t.Parallel()

	client := newEmulatorClient(t)
	ctx := t.Context()
	clock := &fixedClock{now: time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)}

	const prefix = "reconcile_"
	table := prefix + "access_tokens"

	s, err := oidcdynamo.New(client,
		oidcdynamo.WithTablePrefix(prefix),
		oidcdynamo.WithClock(clock),
	)
	if err != nil {
		t.Fatalf("oidcdynamo.New: %v", err)
	}
	for _, def := range s.TableDefinitions() {
		if def.Name == table {
			def.GlobalSecondaryIndexes = slices.DeleteFunc(def.GlobalSecondaryIndexes, func(i types.GlobalSecondaryIndex) bool {
				return aws.ToString(i.IndexName) == "by_client"
			})
			def.AttributeDefinitions = slices.DeleteFunc(def.AttributeDefinitions, func(a types.AttributeDefinition) bool {
				return aws.ToString(a.AttributeName) == "client_id"
			})
		}
		if _, err := client.CreateTable(ctx, &awsdynamodb.CreateTableInput{
			TableName:              aws.String(def.Name),
			KeySchema:              def.KeySchema,
			AttributeDefinitions:   def.AttributeDefinitions,
			GlobalSecondaryIndexes: def.GlobalSecondaryIndexes,
			LocalSecondaryIndexes:  def.LocalSecondaryIndexes,
			BillingMode:            types.BillingModePayPerRequest,
		}); err != nil {
			t.Fatalf("create %s as before the upgrade: %v", def.Name, err)
		}
	}
	// Bounded so that an index that never activates fails here, with the
	// status it was left in, and not at the suite's own timeout.
	createCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if err := s.CreateTables(createCtx); err != nil {
		t.Fatalf("CreateTables over an existing table: %v", err)
	}

	described, err := client.DescribeTable(ctx, &awsdynamodb.DescribeTableInput{
		TableName: aws.String(table),
	})
	if err != nil {
		t.Fatalf("DescribeTable: %v", err)
	}
	indexes := make([]string, 0, len(described.Table.GlobalSecondaryIndexes))
	for _, idx := range described.Table.GlobalSecondaryIndexes {
		indexes = append(indexes, aws.ToString(idx.IndexName))
	}
	if !slices.Contains(indexes, "by_client") {
		t.Fatalf("existing table still carries %v; the client index was not added", indexes)
	}

	// The index is only worth anything if the cascade can drive it, so
	// exercise the query rather than trusting the schema report.
	registry := s.AccessTokens()
	rec := store.AccessTokenRecord{
		JTI:       "reconcile-jti",
		GrantID:   "reconcile-grant",
		Subject:   "sub",
		ClientID:  "reconcile-client",
		IssuedAt:  clock.now,
		ExpiresAt: clock.now.Add(time.Hour),
	}
	if err := registry.Register(ctx, rec); err != nil {
		t.Fatalf("Register: %v", err)
	}
	revoke, ok := registry.(store.RevokeByClient)
	if !ok {
		t.Fatalf("%T does not implement store.RevokeByClient", registry)
	}
	if err := revoke.RevokeByClient(ctx, rec.ClientID); err != nil {
		t.Fatalf("RevokeByClient over the reconciled table: %v", err)
	}
	got, err := registry.Find(ctx, rec.JTI)
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if got != nil && !got.Revoked {
		t.Fatalf("record %+v survived the cascade on the reconciled table", got)
	}
}

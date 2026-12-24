//go:build testcontainers

package oidcdynamo_test

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsdynamodb "github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcdynamo "github.com/libraz/go-oidc-provider/op/storeadapter/dynamodb"
)

func versionGrant(id string, scope ...string) *store.Grant {
	return &store.Grant{
		ID: id, Subject: "version-subject", ClientID: "version-client", Scope: scope,
		CreatedAt: contract.Reference, UpdatedAt: contract.Reference,
	}
}

func beginTx(t *testing.T, s *oidcdynamo.Store) store.Tx {
	t.Helper()
	tx, err := s.BeginTx(t.Context())
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

// saveGrantInTx saves g in a transaction that first looks for a grant of
// its pair, as an authorization does.
func saveGrantInTx(t *testing.T, s *oidcdynamo.Store, g *store.Grant) {
	t.Helper()
	tx := beginTx(t, s)
	if _, err := tx.Grants().FindBySubjectClient(t.Context(), g.Subject, g.ClientID); err != nil && !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FindBySubjectClient: %v", err)
	}
	if err := tx.Grants().Save(t.Context(), g); err != nil {
		t.Fatalf("Save in a transaction: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
}

func saveGrantOutsideTx(t *testing.T, s *oidcdynamo.Store, g *store.Grant) {
	t.Helper()
	if err := s.Grants().Save(t.Context(), g); err != nil {
		t.Fatalf("Save outside a transaction: %v", err)
	}
}

// TestTx_GrantDeletedAndSavedAgainIsNotOverwritten: a transaction that read a
// grant must not replace the one saved under the same ID after a delete. The
// second grant is a consent the user has cleared; losing it restores the old.
func TestTx_GrantDeletedAndSavedAgainIsNotOverwritten(t *testing.T) {
	t.Parallel()

	saves := map[string]func(*testing.T, *oidcdynamo.Store, *store.Grant){
		"outside": saveGrantOutsideTx,
		"intx":    saveGrantInTx,
	}
	for first, saveFirst := range saves {
		for second, saveSecond := range saves {
			t.Run(first+"_then_"+second, func(t *testing.T) {
				t.Parallel()
				s := newIsolatedStore(t, "ver"+first+second+"_")
				ctx := t.Context()
				const id = "grant-saved-again"
				saveFirst(t, s, versionGrant(id, "openid", "profile"))

				tx := beginTx(t, s)
				held, err := tx.Grants().Find(ctx, id)
				if err != nil {
					t.Fatalf("Find: %v", err)
				}
				if err := s.Grants().Delete(ctx, id); err != nil {
					t.Fatalf("Delete: %v", err)
				}
				saveSecond(t, s, versionGrant(id))

				if err := tx.Grants().Save(ctx, held); err != nil {
					t.Fatalf("Save of the grant read before the delete: %v", err)
				}
				if err := tx.Commit(); !errors.Is(err, store.ErrConflict) {
					t.Errorf("Commit = %v, want ErrConflict", err)
				}
				got, err := s.Grants().Find(ctx, id)
				if err != nil {
					t.Fatalf("Find after the commit: %v", err)
				}
				if len(got.Scope) != 0 {
					t.Errorf("scope = %v, want the cleared consent", got.Scope)
				}
			})
		}
	}
}

// itemsWithVersion returns the items of a table that carry a version and whose
// key contains part.
func itemsWithVersion(t *testing.T, client *awsdynamodb.Client, table, part string) []map[string]types.AttributeValue {
	t.Helper()
	out, err := client.Scan(t.Context(), &awsdynamodb.ScanInput{TableName: aws.String(table), ConsistentRead: aws.Bool(true)})
	if err != nil {
		t.Fatalf("scan %s: %v", table, err)
	}
	return slices.DeleteFunc(out.Items, func(i map[string]types.AttributeValue) bool {
		pk, _ := i["pk"].(*types.AttributeValueMemberS)
		return i["record_version"] == nil || pk == nil || !strings.Contains(pk.Value, part)
	})
}

// dropItem removes the one item [itemsWithVersion] finds, as DynamoDB's TTL does.
func dropItem(t *testing.T, client *awsdynamodb.Client, table, part string) {
	t.Helper()
	found := itemsWithVersion(t, client, table, part)
	if len(found) != 1 {
		t.Fatalf("%s holds %d items matching %q, want 1", table, len(found), part)
	}
	k := map[string]types.AttributeValue{"pk": found[0]["pk"]}
	if sort := found[0]["sk"]; sort != nil {
		k["sk"] = sort
	}
	if _, err := client.DeleteItem(t.Context(), &awsdynamodb.DeleteItemInput{TableName: aws.String(table), Key: k}); err != nil {
		t.Fatalf("delete from %s: %v", table, err)
	}
}

func versionRoot(id string) *store.RefreshToken {
	return &store.RefreshToken{
		ID: id, Subject: "version-subject", ClientID: "version-client", GrantID: "version-roots",
		ExpiresAt: contract.Reference.Add(time.Hour),
	}
}

// TestTx_RootListCreatedAgainIsNotOverwritten: the list a cascade enumerates
// by keeps a root another writer put into it after the TTL removed the first.
func TestTx_RootListCreatedAgainIsNotOverwritten(t *testing.T) {
	t.Parallel()

	inTx := func(ctx context.Context, s *oidcdynamo.Store, r *store.RefreshToken) error {
		tx, err := s.BeginTx(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		if err := tx.RefreshTokens().Save(ctx, r); err != nil {
			return err
		}
		return tx.Commit()
	}
	outside := func(ctx context.Context, s *oidcdynamo.Store, r *store.RefreshToken) error {
		return s.RefreshTokens().Save(ctx, r)
	}
	for name, save := range map[string]func(context.Context, *oidcdynamo.Store, *store.RefreshToken) error{
		"outside": outside, "intx": inTx,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, client := newWrappedStore(t, "verroots"+name+"_", nil)
			ctx := t.Context()
			if err := save(ctx, s, versionRoot("root-first")); err != nil {
				t.Fatalf("first root: %v", err)
			}
			tx := beginTx(t, s)
			if err := tx.RefreshTokens().Save(ctx, versionRoot("root-staged")); err != nil {
				t.Fatalf("staged root: %v", err)
			}
			dropItem(t, client, tableName(t, s, "_refresh_tokens"), "grant-roots#")
			if err := save(ctx, s, versionRoot("root-second")); err != nil {
				t.Fatalf("second root: %v", err)
			}
			if err := tx.Commit(); !errors.Is(err, store.ErrConflict) {
				t.Errorf("Commit = %v, want ErrConflict", err)
			}
		})
	}
}

// TestTx_PairMarkerCreatedAgainFailsTheOlderTransaction: a first grant is
// refused when another one for the pair landed after the marker it saw was
// removed by the TTL.
func TestTx_PairMarkerCreatedAgainFailsTheOlderTransaction(t *testing.T) {
	t.Parallel()

	s, client := newWrappedStore(t, "vermarker_", nil)
	ctx := t.Context()
	saveGrantInTx(t, s, versionGrant("grant-gone", "openid"))
	if err := s.Grants().Delete(ctx, "grant-gone"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	tx := beginTx(t, s)
	if _, err := tx.Grants().FindBySubjectClient(ctx, "version-subject", "version-client"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FindBySubjectClient = %v, want ErrNotFound", err)
	}
	dropItem(t, client, tableName(t, s, "_cascade_links"), "#first_grant#")
	saveGrantInTx(t, s, versionGrant("grant-other", "openid"))

	if err := tx.Grants().Save(ctx, versionGrant("grant-late", "openid")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := tx.Commit(); !errors.Is(err, store.ErrConflict) {
		t.Errorf("Commit = %v, want ErrConflict", err)
	}
}

// TestGrants_StoredCountsKeepCounting: a row whose version was counted from
// one goes on from there, on both write paths, and still refuses a
// transaction that read it before another write.
func TestGrants_StoredCountsKeepCounting(t *testing.T) {
	t.Parallel()

	s, client := newWrappedStore(t, "vercounts_", nil)
	table := tableName(t, s, "_grants")
	for _, stored := range []int64{1, 2, 41} {
		id := "grant-counted-" + strconv.FormatInt(stored, 10)
		saveGrantOutsideTx(t, s, versionGrant(id, "openid"))
		setVersion(t, client, table, id, stored)

		saveGrantOutsideTx(t, s, versionGrant(id, "openid", "profile"))
		if got := readVersion(t, client, table, id); got != stored+1 {
			t.Errorf("after a save outside a transaction: version = %d, want %d", got, stored+1)
		}
		saveGrantInTx(t, s, versionGrant(id, "openid", "email"))
		if got := readVersion(t, client, table, id); got != stored+2 {
			t.Errorf("after a save in a transaction: version = %d, want %d", got, stored+2)
		}

		tx := beginTx(t, s)
		held, err := tx.Grants().Find(t.Context(), id)
		if err != nil {
			t.Fatalf("Find: %v", err)
		}
		saveGrantOutsideTx(t, s, versionGrant(id))
		if err := tx.Grants().Save(t.Context(), held); err != nil {
			t.Fatalf("Save: %v", err)
		}
		if err := tx.Commit(); !errors.Is(err, store.ErrConflict) {
			t.Errorf("version %d: Commit after another save = %v, want ErrConflict", stored, err)
		}
	}
}

func setVersion(t *testing.T, client *awsdynamodb.Client, table, id string, version int64) {
	t.Helper()
	_, err := client.UpdateItem(t.Context(), &awsdynamodb.UpdateItemInput{
		TableName:                aws.String(table),
		Key:                      map[string]types.AttributeValue{"pk": &types.AttributeValueMemberS{Value: id}},
		UpdateExpression:         aws.String("SET #v = :v"),
		ExpressionAttributeNames: map[string]string{"#v": "record_version"},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":v": &types.AttributeValueMemberN{Value: strconv.FormatInt(version, 10)},
		},
	})
	if err != nil {
		t.Fatalf("set version: %v", err)
	}
}

func readVersion(t *testing.T, client *awsdynamodb.Client, table, id string) int64 {
	t.Helper()
	found := itemsWithVersion(t, client, table, id)
	if len(found) == 0 {
		t.Fatalf("no item %q", id)
	}
	for _, i := range found {
		if pk, _ := i["pk"].(*types.AttributeValueMemberS); pk.Value != id {
			continue
		}
		n, _ := i["record_version"].(*types.AttributeValueMemberN)
		v, err := strconv.ParseInt(n.Value, 10, 64)
		if err != nil {
			t.Fatalf("version of %q: %v", id, err)
		}
		return v
	}
	t.Fatalf("no item %q", id)
	return 0
}

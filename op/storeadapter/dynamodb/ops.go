package oidcdynamo

import (
	"context"
	"errors"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/op/store"
)

// item accumulates the attributes of a single DynamoDB item. The
// builder exists so every substore writes its projected attributes and
// its document through one shape, which keeps the item layout uniform
// across 22 tables.
type item map[string]types.AttributeValue

// newItem starts an item keyed by pk.
func newItem(pk string) item {
	return item{attrPK: avS(pk)}
}

// newCompositeItem starts an item keyed by (pk, sort).
func newCompositeItem(pk, sortAttr string, sortValue types.AttributeValue) item {
	return item{attrPK: avS(pk), sortAttr: sortValue}
}

// set projects an attribute. An empty string value is skipped: DynamoDB
// rejects an empty string as an index key, and an absent attribute is
// how "no value" is represented throughout the adapter.
func (i item) set(name, value string) item {
	if value != "" {
		i[name] = avS(value)
	}
	return i
}

func (i item) setN(name string, value int64) item {
	i[name] = avN(value)
	return i
}

func (i item) setBool(name string, value bool) item {
	i[name] = avBool(value)
	return i
}

func (i item) setTime(name string, value time.Time) item {
	i[name] = avTime(value)
	return i
}

// expires projects the record's expiry twice: once at nanosecond
// precision for the adapter's own comparisons, once as the unix-seconds
// TTL attribute DynamoDB reclaims storage from.
func (i item) expires(at time.Time) item {
	i[attrExpiresAt] = avTime(at)
	if ttl, ok := avTTL(at); ok {
		i[attrTTL] = ttl
	}
	return i
}

// doc attaches the JSON-encoded record.
func (i item) doc(v any) (item, error) {
	encoded, err := marshalDoc(v)
	if err != nil {
		return nil, err
	}
	i[attrDoc] = encoded
	return i, nil
}

// swapDoc attaches the JSON-encoded record of a kind whose writes compare the
// stored document, see [marshalSwapDoc].
func (i item) swapDoc(v any) (item, error) {
	encoded, err := marshalSwapDoc(v)
	if err != nil {
		return nil, err
	}
	i[attrDoc] = encoded
	return i, nil
}

func key(pk string) map[string]types.AttributeValue {
	return map[string]types.AttributeValue{attrPK: avS(pk)}
}

// maxPartitionKeyBytes is DynamoDB's limit for a partition key value. A
// request that names a longer one is refused by the service, so the lookups
// and deletes below answer that nothing is stored under it.
const maxPartitionKeyBytes = 2048

// maxSortKeyBytes is DynamoDB's limit for a sort key value.
const maxSortKeyBytes = 1024

// get reads one item by primary key. The read is strongly consistent:
// every caller is making a security decision on the result, and an
// eventually consistent read can return an authorization code that was
// already redeemed.
func (s *Store) get(ctx context.Context, table, pk string) (item, error) {
	if len(pk) > maxPartitionKeyBytes {
		return nil, store.ErrNotFound
	}
	return s.getKey(ctx, table, key(pk))
}

// getKey is [Store.get] for a table whose key has a sort part too.
func (s *Store) getKey(ctx context.Context, table string, k map[string]types.AttributeValue) (item, error) {
	out, err := s.api.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      aws.String(table),
		Key:            k,
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return nil, err
	}
	if out.Item == nil {
		return nil, store.ErrNotFound
	}
	return out.Item, nil
}

// getVia reads through the transaction buffer when one is open, so the
// read observes the transaction's own staged writes, and straight from
// the table otherwise.
func (s *Store) getVia(ctx context.Context, tx *txBuffer, table, pk string) (item, error) {
	if tx != nil {
		return tx.get(ctx, table, pk)
	}
	return s.get(ctx, table, pk)
}

// getLive reads one item and reports [store.ErrNotFound] when its
// expiry has passed. DynamoDB's TTL deletion is asynchronous and
// documented as taking up to 48 hours, so expiry has to be enforced
// here rather than trusted to the table's TTL configuration.
func (s *Store) getLive(ctx context.Context, table, pk string) (item, error) {
	found, err := s.get(ctx, table, pk)
	if err != nil {
		return nil, err
	}
	if s.expired(found) {
		return nil, store.ErrNotFound
	}
	return found, nil
}

func (s *Store) expired(found item) bool {
	return s.isExpired(readTime(found, attrExpiresAt))
}

// overwrite replaces whatever the key holds. It is the adapter's only
// write that asserts nothing, so it is confined to records whose holder
// is not itself a decision: a metadata value, a directory entry, a
// session its own owner rewrites.
//
// A write that decides who holds a key — a replay marker, an identifier
// claim, a state transition — states that decision as a condition
// instead. Reading a record, judging it, and overwriting it lets two
// callers reach the same judgement and both succeed, which is exactly
// the outcome a single-use guarantee exists to prevent.
func (s *Store) overwrite(ctx context.Context, table string, i item) error {
	_, err := s.api.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: aws.String(table),
		Item:      i,
	})
	return err
}

// A record whose expiry has passed no longer identifies anything
// redeemable, and DynamoDB reclaims it asynchronously — documented as
// taking up to 48 hours — so a fresh record has to be able to take its
// key rather than wait for the row to disappear. The free-key guard
// states that as one condition: nothing is stored under the key, or what
// is stored has already expired. A record with no expiry at all holds
// its key indefinitely.
const freeKeyCondition = "attribute_not_exists(#pk) OR (" + hasExpiryCondition + " AND #expires <= :now)"

// hasExpiryCondition holds for an item that carries an expiry (a zero
// expiry means the item never expires); liveExpiryCondition holds for an
// item that has none or whose expiry has not yet passed. Both use the
// aliases from [expiryNames] and [Store.expiryValues].
const (
	hasExpiryCondition  = "#expires <> :never"
	liveExpiryCondition = "(#expires = :never OR #expires > :now)"
)

// absentKeyCondition and presentKeyCondition guard a write on whether the
// primary key is unused or already stored, with the key attribute named
// directly rather than through a #pk alias.
const (
	absentKeyCondition  = "attribute_not_exists(" + attrPK + ")"
	presentKeyCondition = "attribute_exists(" + attrPK + ")"
)

// expiryNames returns the #pk and #expires aliases, plus extra.
func expiryNames(extra map[string]string) map[string]string {
	names := map[string]string{"#pk": attrPK, "#expires": attrExpiresAt}
	maps.Copy(names, extra)
	return names
}

// expiryValues returns the :never and :now placeholders, plus extra.
func (s *Store) expiryValues(extra map[string]types.AttributeValue) map[string]types.AttributeValue {
	values := map[string]types.AttributeValue{":never": avN(0), ":now": avTime(s.now())}
	maps.Copy(values, extra)
	return values
}

// writeIf commits one conditional write and reports whether its condition
// held. It is the only way the adapter issues a write whose refusal is an
// answer about the record: consumed, taken, moved.
//
// The write is a one-action transaction for its idempotency token. The SDK
// sends a write again when the response was lost, and a plain conditional
// write would then be refused by its own first attempt. The transaction
// costs twice the write units of the plain write.
//
// A write that never got past another transaction on the item is an error:
// it says nothing about the record. [Store.swapIf] is the variant for a
// caller that re-reads anyway.
func (s *Store) writeIf(ctx context.Context, write types.TransactWriteItem) (bool, error) {
	_, err := s.api.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: []types.TransactWriteItem{write},
	})
	if isTransactionCanceledByCondition(err) {
		return false, nil
	}
	return err == nil, err
}

// swapIf is [Store.writeIf] for a compare-and-swap, which treats an item
// another transaction kept busy like one that transaction changed.
func (s *Store) swapIf(ctx context.Context, write types.TransactWriteItem) (bool, error) {
	swapped, err := s.writeIf(ctx, write)
	if isTransactionConflict(err) {
		return false, nil
	}
	return swapped, err
}

// asTransactUpdate renders a conditional update as a transaction action.
func asTransactUpdate(in *dynamodb.UpdateItemInput) types.TransactWriteItem {
	return types.TransactWriteItem{Update: &types.Update{
		TableName:                 in.TableName,
		Key:                       in.Key,
		UpdateExpression:          in.UpdateExpression,
		ConditionExpression:       in.ConditionExpression,
		ExpressionAttributeNames:  in.ExpressionAttributeNames,
		ExpressionAttributeValues: in.ExpressionAttributeValues,
	}}
}

// putIfKeyFree writes an item onto a key nothing live holds, reporting
// whether the write landed. See [freeKeyCondition]. Judging the stored
// record and replacing it are one conditional write, so no competing caller
// comes between them.
func (s *Store) putIfKeyFree(ctx context.Context, table string, i item) (bool, error) {
	return s.writeIf(ctx, types.TransactWriteItem{Put: &types.Put{
		TableName:                 aws.String(table),
		Item:                      i,
		ConditionExpression:       aws.String(freeKeyCondition),
		ExpressionAttributeNames:  expiryNames(nil),
		ExpressionAttributeValues: s.expiryValues(nil),
	}})
}

// putIfAbsent writes an item only when its primary key is unused,
// reporting whether the write landed.
func (s *Store) putIfAbsent(ctx context.Context, table string, i item) (bool, error) {
	return s.writeIf(ctx, types.TransactWriteItem{Put: &types.Put{
		TableName:           aws.String(table),
		Item:                i,
		ConditionExpression: aws.String(absentKeyCondition),
	}})
}

// updateFromItem renders entry as an UpdateItem that SETs every
// attribute it carries except the primary key and the ones named in
// preserve. The caller attaches the condition its read justified to the
// returned input.
//
// It exists for records that hold an atomically incremented counter
// beside their document: a PutItem replaces the whole item and would
// drop every increment that landed since the record was read. An
// attribute absent from entry is left as it is stored rather than
// removed, which holds because a record's projected attribute set is
// fixed by its writer and no transition clears one.
func updateFromItem(table string, entry item, preserve ...string) *dynamodb.UpdateItemInput {
	attrs := slices.Sorted(maps.Keys(entry))
	names := make(map[string]string, len(attrs))
	values := make(map[string]types.AttributeValue, len(attrs))
	clauses := make([]string, 0, len(attrs))
	for i, attr := range attrs {
		if attr == attrPK || slices.Contains(preserve, attr) {
			continue
		}
		alias, placeholder := "#u"+formatInt(int64(i)), ":u"+formatInt(int64(i))
		names[alias] = attr
		values[placeholder] = entry[attr]
		clauses = append(clauses, alias+" = "+placeholder)
	}
	return &dynamodb.UpdateItemInput{
		TableName:                 aws.String(table),
		Key:                       key(readS(entry, attrPK)),
		UpdateExpression:          aws.String("SET " + strings.Join(clauses, ", ")),
		ExpressionAttributeNames:  names,
		ExpressionAttributeValues: values,
	}
}

// putBumpingVersion writes every attribute entry carries and advances
// the record's version in the same call, creating the item when its key
// is unused.
//
// The version is what a transaction's read-amend-write conditions on
// (see [txBuffer.putVersioned]). Letting the service do the increment is
// what keeps this path free of a read-modify-write of its own: a version
// read beforehand and written back could hand a stale value to a
// transaction that is about to commit against it.
func (s *Store) putBumpingVersion(ctx context.Context, table string, entry item, attr string) error {
	seed, err := versionSeed()
	if err != nil {
		return err
	}
	in := updateFromItem(table, entry, attr)
	in.UpdateExpression = aws.String(*in.UpdateExpression + ", #version = if_not_exists(#version, :seed) + :one")
	in.ExpressionAttributeNames["#version"] = attr
	in.ExpressionAttributeValues[":seed"] = avN(seed)
	in.ExpressionAttributeValues[":one"] = avN(1)
	_, err = s.api.UpdateItem(ctx, in)
	return err
}

// nextVersion returns the version that follows the one found carries.
func nextVersion(found item, attr string) (int64, error) {
	if found[attr] != nil {
		return readN(found, attr) + 1, nil
	}
	seed, err := versionSeed()
	return seed + 1, err
}

// versionSeed is where the versions of a new item start. It is random
// because a count from one repeats when an item is deleted and created
// again, and a transaction that read the first would then replace the
// second. It stays below 2^62, so increments cannot reach the int64 limit.
func versionSeed() (int64, error) {
	token, err := keys.RandomInt63Except(0)
	return token >> 1, err
}

// maxCounter8 is the ceiling of the saturating counters the store
// interfaces expose as uint8 (user-code strikes, poll violations). The
// SQL adapter's update carries the same guard, so a counter that has
// run away reports the ceiling on every backend instead of wrapping.
const maxCounter8 = math.MaxUint8

// counter8 reads a saturating counter projected beside a record's
// document. The projected attribute is authoritative: the counter is
// incremented in place, so the copy inside the document may lag it.
func counter8(from item, attr string) uint8 {
	switch n := readN(from, attr); {
	case n <= 0:
		return 0
	case n >= maxCounter8:
		return maxCounter8
	default:
		// The cases above bound n to (0, maxCounter8).
		return uint8(n)
	}
}

// incrementCounter bumps a saturating counter projected beside a
// record's document and returns the new value.
//
// The increment is one conditional update rather than a
// read-modify-write. These counters exist to detect parallel guessing,
// and N concurrent increments that each read the same value before
// writing it back would be recorded as one — the lockout they arm would
// then never trigger against the very access pattern it defends.
//
// The guard also enforces liveness, so a missing or expired record
// reports [store.ErrNotFound]. A counter already at [maxCounter8] stays
// there and reports the ceiling rather than an error.
func (s *Store) incrementCounter(ctx context.Context, op, table, pk, attr string) (uint8, error) {
	out, err := s.api.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        aws.String(table),
		Key:              key(pk),
		UpdateExpression: aws.String("ADD #counter :one"),
		ConditionExpression: aws.String(
			"attribute_exists(#pk) AND " + liveExpiryCondition + " " +
				"AND (attribute_not_exists(#counter) OR #counter < :max)",
		),
		ExpressionAttributeNames: expiryNames(map[string]string{"#counter": attr}),
		ExpressionAttributeValues: s.expiryValues(map[string]types.AttributeValue{
			":one": avN(1),
			":max": avN(maxCounter8),
		}),
		ReturnValues: types.ReturnValueUpdatedNew,
	})
	if err != nil {
		if isConditionalCheckFailed(err) {
			return s.rejectedCounter(ctx, op, table, pk, attr)
		}
		return 0, wrapErr(op, err)
	}
	return counter8(out.Attributes, attr), nil
}

// rejectedCounter resolves an increment the guard turned away. Two
// situations reach it and only one is an error: a record that is gone
// or expired reports [store.ErrNotFound], while a counter already at
// the ceiling reports the ceiling.
func (s *Store) rejectedCounter(ctx context.Context, op, table, pk, attr string) (uint8, error) {
	found, err := s.getLive(ctx, table, pk)
	if err != nil {
		return 0, wrapErr(op, err)
	}
	return counter8(found, attr), nil
}

// rejectedConsume resolves a single-use consume whose guard turned the
// write away, re-reading the record through reread. The guard fails for
// two reasons that owe the caller different answers: the record is gone
// — reclaimed by TTL or deleted since it was read — which reports
// [store.ErrNotFound], or another caller stamped it first, which reports
// [store.ErrAlreadyConsumed] with the record as it now stands.
func rejectedConsume[T any](ctx context.Context, reread func(context.Context) (T, error)) (T, error) {
	rec, err := reread(ctx)
	if err != nil {
		var zero T
		return zero, err
	}
	return rec, store.ErrAlreadyConsumed
}

// consumeApproved redeems a record exactly once. find reads the live
// record and claim performs the status-guarded write that moves it from
// approved to consumed; the guarded write is the single-use guarantee,
// so a racer that lost it reports the record consumed rather than a
// generic conflict.
func consumeApproved[T any, S comparable](
	find func() (*T, error),
	statusOf func(*T) S,
	approved, consumed S,
	claim func() error,
) (*T, error) {
	rec, err := find()
	if err != nil {
		return nil, err
	}
	switch statusOf(rec) {
	case consumed:
		return nil, store.ErrAlreadyConsumed
	case approved:
	default:
		return nil, store.ErrConflict
	}
	if err := claim(); err != nil {
		if errors.Is(err, store.ErrConflict) {
			cur, err := find()
			if err != nil {
				return nil, err
			}
			if statusOf(cur) == consumed {
				return nil, store.ErrAlreadyConsumed
			}
		}
		return nil, err
	}
	return rec, nil
}

// overlayPoll sets a record's poll observations from their projected
// attributes. A poll writes only those, so the copy in the document lags
// them; an item no poll has touched carries neither.
func overlayPoll(found item, lastPolledAt **time.Time, interval *time.Duration) {
	if _, polled := found[attrLastPolledAt]; !polled {
		return
	}
	when := readTime(found, attrLastPolledAt)
	*lastPolledAt = &when
	*interval = time.Duration(readN(found, attrPollInterval))
}

// recordPollAttempts bounds how often a poll observation re-reads a record
// whose status or interval changed before the observation was written.
const recordPollAttempts = 16

// recordPoll stamps a poll on the record's poll attributes and nothing
// else, so it cannot undo a transition that lands beside it. read returns
// the record's current status and interval.
//
// The interval only escalates: accepting a smaller value would let a client
// that polled too fast re-arm the gate it tripped.
func (s *Store) recordPoll(
	ctx context.Context,
	op, table, pk string,
	when time.Time,
	nextInterval time.Duration,
	read func() (status int64, interval time.Duration, err error),
) error {
	for range recordPollAttempts {
		status, interval, err := read()
		if err != nil {
			return err
		}
		_, err = s.api.UpdateItem(ctx, &dynamodb.UpdateItemInput{
			TableName:        aws.String(table),
			Key:              key(pk),
			UpdateExpression: aws.String("SET #polled = :when, #interval = :interval"),
			ConditionExpression: aws.String("attribute_exists(#pk) AND #status = :status" +
				" AND (attribute_not_exists(#interval) OR #interval <= :interval)"),
			ExpressionAttributeNames: map[string]string{
				"#pk":       attrPK,
				"#status":   attrStatus,
				"#polled":   attrLastPolledAt,
				"#interval": attrPollInterval,
			},
			ExpressionAttributeValues: map[string]types.AttributeValue{
				":status":   avN(status),
				":when":     avTime(when),
				":interval": avN(int64(max(interval, nextInterval))),
			},
		})
		if err == nil {
			return nil
		}
		if !isConditionalCheckFailed(err) {
			return wrapErr(op, err)
		}
	}
	return store.ErrConflict
}

// deleteKey removes one item and reports whether it existed. ALL_OLD
// return values are what make the distinction possible; DeleteItem is
// otherwise idempotent and silent.
func (s *Store) deleteKey(ctx context.Context, table, pk string) (bool, error) {
	old, err := s.deleteReturningOld(ctx, table, pk)
	return old != nil, err
}

// deleteReturningOld removes one item and returns what it held, or nil
// when there was nothing to remove.
func (s *Store) deleteReturningOld(ctx context.Context, table, pk string) (map[string]types.AttributeValue, error) {
	if len(pk) > maxPartitionKeyBytes {
		return nil, nil //nolint:nilnil // documented: nil when nothing was removed
	}
	out, err := s.api.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName:    aws.String(table),
		Key:          key(pk),
		ReturnValues: types.ReturnValueAllOld,
	})
	if err != nil {
		return nil, err
	}
	return out.Attributes, nil
}

// deleteLiveKey removes one item and reports whether what it removed
// was live. DynamoDB reclaims a TTL-expired item asynchronously —
// documented as taking up to 48 hours — so "the item was there" and
// "the item was redeemable" are different answers, and a substore whose
// Delete owes the caller [store.ErrNotFound] for an expired record
// needs the second one. ALL_OLD gives it in the same round trip the
// delete already costs; the item is reclaimed either way.
func (s *Store) deleteLiveKey(ctx context.Context, table, pk string) (bool, error) {
	old, err := s.deleteReturningOld(ctx, table, pk)
	if err != nil || old == nil {
		return false, err
	}
	return !s.expired(old), nil
}

// collectPages drives the LastEvaluatedKey pagination loop shared by
// every enumeration. fetch reads the page that starts after start (nil
// for the first) and returns its items and the key to continue from; an
// empty key ends the walk. A positive limit stops it once that many
// items are held and returns exactly limit of them.
func collectPages(
	limit int32,
	fetch func(start map[string]types.AttributeValue) ([]map[string]types.AttributeValue, map[string]types.AttributeValue, error),
) ([]item, error) {
	var (
		out   []item
		start map[string]types.AttributeValue
	)
	for {
		items, next, err := fetch(start)
		if err != nil {
			return nil, err
		}
		for _, raw := range items {
			out = append(out, raw)
		}
		if limit > 0 && len(out) >= int(limit) {
			return out[:limit], nil
		}
		if len(next) == 0 {
			return out, nil
		}
		start = next
	}
}

// queryPages runs in as a paginated Query, filling in ExclusiveStartKey
// page by page, and collects the items as [collectPages] does.
func (s *Store) queryPages(ctx context.Context, limit int32, in dynamodb.QueryInput) ([]item, error) {
	return collectPages(limit, func(start map[string]types.AttributeValue) ([]map[string]types.AttributeValue, map[string]types.AttributeValue, error) {
		in.ExclusiveStartKey = start
		page, err := s.api.Query(ctx, &in)
		if err != nil {
			return nil, nil, err
		}
		return page.Items, page.LastEvaluatedKey, nil
	})
}

// scanPages is [Store.queryPages] for a Scan.
func (s *Store) scanPages(ctx context.Context, limit int32, in dynamodb.ScanInput) ([]item, error) {
	return collectPages(limit, func(start map[string]types.AttributeValue) ([]map[string]types.AttributeValue, map[string]types.AttributeValue, error) {
		in.ExclusiveStartKey = start
		page, err := s.api.Scan(ctx, &in)
		if err != nil {
			return nil, nil, err
		}
		return page.Items, page.LastEvaluatedKey, nil
	})
}

// queryIndex enumerates every item whose indexed attribute equals
// value. Index reads cannot be strongly consistent, so callers that act
// on an individual result re-read it by primary key first, and a caller
// that must not miss a recent write pairs it with a consistent read.
func (s *Store) queryIndex(ctx context.Context, table, index, attr, value string) ([]item, error) {
	if len(value) > maxPartitionKeyBytes {
		return nil, nil
	}
	return s.queryPages(ctx, 0, dynamodb.QueryInput{
		TableName:                 aws.String(table),
		IndexName:                 aws.String(index),
		KeyConditionExpression:    aws.String("#a = :v"),
		ExpressionAttributeNames:  map[string]string{"#a": attr},
		ExpressionAttributeValues: map[string]types.AttributeValue{":v": avS(value)},
	})
}

// queryPartition enumerates every item sharing a partition key, in sort
// order. It backs the composite-key tables (recovery-code slots).
func (s *Store) queryPartition(ctx context.Context, table, pk string) ([]item, error) {
	if len(pk) > maxPartitionKeyBytes {
		return nil, nil
	}
	return s.queryPages(ctx, 0, dynamodb.QueryInput{
		TableName:                 aws.String(table),
		KeyConditionExpression:    aws.String("#k = :v"),
		ExpressionAttributeNames:  map[string]string{"#k": attrPK},
		ExpressionAttributeValues: map[string]types.AttributeValue{":v": avS(pk)},
		ConsistentRead:            aws.Bool(true),
	})
}

// scanAll walks an entire table. It is used only where the store
// contract asks a question that has no key — HasAny and the static
// client reconciliation — and never on a request path.
func (s *Store) scanAll(ctx context.Context, table string, limit int32) ([]item, error) {
	in := dynamodb.ScanInput{TableName: aws.String(table)}
	if limit > 0 {
		in.Limit = aws.Int32(limit)
	}
	return s.scanPages(ctx, limit, in)
}

// scanMatching returns every item whose attr equals value, projected to
// its key, through a strongly consistent Scan of the whole table. It
// serves the one enumeration that must see every committed item and has
// no bounded key to read — the refresh cascade of client deletion — and
// never a request path.
func (s *Store) scanMatching(ctx context.Context, table, attr, value string) ([]item, error) {
	return s.scanPages(ctx, 0, dynamodb.ScanInput{
		TableName:                 aws.String(table),
		FilterExpression:          aws.String("#a = :v"),
		ProjectionExpression:      aws.String("#pk"),
		ExpressionAttributeNames:  map[string]string{"#a": attr, "#pk": attrPK},
		ExpressionAttributeValues: map[string]types.AttributeValue{":v": avS(value)},
		ConsistentRead:            aws.Bool(true),
	})
}

// stampConsumedInput builds the update that sets consumed_at on pk only
// while it is still zero, so a later consume or revocation never
// overwrites the instant an earlier one recorded.
func stampConsumedInput(table, pk string, now time.Time) *dynamodb.UpdateItemInput {
	return &dynamodb.UpdateItemInput{
		TableName:           aws.String(table),
		Key:                 key(pk),
		UpdateExpression:    aws.String("SET #consumed = :now"),
		ConditionExpression: aws.String("attribute_exists(#pk) AND #consumed = :zero"),
		ExpressionAttributeNames: map[string]string{
			"#pk":       attrPK,
			"#consumed": attrConsumedAt,
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":now":  avTime(now),
			":zero": avN(0),
		},
	}
}

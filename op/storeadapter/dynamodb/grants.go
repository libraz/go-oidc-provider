package oidcdynamo

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/libraz/go-oidc-provider/op/store"
)

// grantStore holds the standing authorization a subject has given a
// client. Grants never expire on their own — they are revoked — so the
// table carries no TTL.
//
// The record carries a version because a grant is the one substore
// record the OP amends rather than replaces: a repeat authorization adds
// scopes, authorization details, and a fresh authentication context to
// whatever the grant already held. Every write advances the version, and
// a write staged inside a transaction asserts the version it amended is
// still the stored one, so two authorizations completing at once cannot
// end with one silently dropping the other's additions.
type grantStore struct {
	parent *Store
	tx     *txBuffer
}

func (s *grantStore) Save(ctx context.Context, g *store.Grant) error {
	if err := s.tx.assertOpen(); err != nil {
		return err
	}
	if g == nil {
		return errors.New("oidcdynamo: nil grant")
	}
	entry, err := grantItem(g)
	if err != nil {
		return err
	}
	links := grantLinks(s.parent.names.grants, entry)
	if s.tx != nil {
		if err := s.claimPair(ctx, g); err != nil {
			return err
		}
		if err := s.tx.stageLinks(links); err != nil {
			return err
		}
		return s.tx.putVersioned(ctx, s.parent.names.grants, g.ID, entry, attrRecordVersion)
	}
	if err := s.parent.putLinks(ctx, links); err != nil {
		return wrapErr("grants.Save", err)
	}
	if err := s.parent.putBumpingVersion(
		ctx, s.parent.names.grants, entry, attrRecordVersion,
	); err != nil {
		return wrapErr("grants.Save", err)
	}
	return nil
}

func (s *grantStore) Find(ctx context.Context, id string) (*store.Grant, error) {
	found, err := s.read(ctx, id)
	if err != nil {
		return nil, wrapErr("grants.Find", err)
	}
	return decodeGrant(found)
}

func (s *grantStore) read(ctx context.Context, pk string) (item, error) {
	return s.parent.getVia(ctx, s.tx, s.parent.names.grants, pk)
}

// assertTxOpen refuses a call made through a handle whose transaction
// has already settled.
//
// The lookups below list their candidates through the parent store and
// add the staged ones, so the buffer's own guard never runs for the
// listing. Their per-candidate re-reads are guarded, which means a settled
// handle can no longer produce a grant — but without this it would still
// answer "none" with a nil error, and a caller cannot tell that from a
// subject who has granted nothing. Keeping the two distinguishable after
// the handle settles is what [store.Tx] asks for; the alternative is a
// leaked handle that reads as an empty account.
func (s *grantStore) assertTxOpen() error {
	return s.tx.assertOpen()
}

// FindBySubjectClient resolves the grant a (subject, client) pair
// holds. The composite attribute exists so this is one index lookup
// rather than a subject-wide enumeration filtered in memory.
//
// A backend that retains superseded grants can hold several rows for the
// pair, and the newest is the one the consent gate has to see:
// [store.GrantStore.FindBySubjectClient] requires it, and returning any
// other means a repeat authorization skips the prompt on a narrower
// grant, or amends a superseded record instead of the live one. An index
// scan has no order to rely on, so the newest is chosen here rather than
// taken from whichever item the pages happened to yield first.
//
// The candidates come from the ordered links as well as the index. A grant
// the index does not show yet would otherwise read as no grant at all, and
// the repeat authorization would create a second record for the pair.
//
// When a transaction finds none, it notes the pair's marker and looks again:
// [grantStore.claimPair] lets the commit fail if another grant came after that.
func (s *grantStore) FindBySubjectClient(ctx context.Context, subject, clientID string) (*store.Grant, error) {
	if err := s.assertTxOpen(); err != nil {
		return nil, err
	}
	g, err := s.findNewest(ctx, subject, clientID)
	if s.tx == nil || !errors.Is(err, store.ErrNotFound) {
		return g, err
	}
	if _, err := s.tx.observeLink(ctx, s.pairMarker(subject, clientID), pairMarkerSort); err != nil {
		return nil, wrapErr("grants.FindBySubjectClient", err)
	}
	return s.findNewest(ctx, subject, clientID)
}

// pairMarkerSort is the sort key of a pair's marker.
const pairMarkerSort = "first"

// pairMarkerTTL is how long a marker outlives the transaction that wrote it.
// One that is gone reads as unused, which fails a commit that saw it.
const pairMarkerTTL = 24 * time.Hour

// pairMarker names the item of the links table that the first grants of one
// (subject, client) pair compete for. Nothing enumerates its partition.
func (s *grantStore) pairMarker(subject, clientID string) string {
	return linkPK(s.parent.names.grants, "first_grant", digestKey(subjectClientKey(subject, clientID)))
}

// claimPair writes the marker of g's pair with g when this transaction found no
// grant for the pair, on condition that the marker is as it was then. There is
// no other item that two first authorizations have in common.
func (s *grantStore) claimPair(ctx context.Context, g *store.Grant) error {
	marker := s.pairMarker(g.Subject, g.ClientID)
	if !s.tx.observedLink(marker, pairMarkerSort) {
		return nil
	}
	found, err := s.tx.observe(ctx, s.parent.names.grants, g.ID)
	if err != nil || found != nil {
		return err
	}
	base, err := s.tx.observeLink(ctx, marker, pairMarkerSort)
	if err != nil {
		return err
	}
	version, err := nextVersion(base, attrRecordVersion)
	if err != nil {
		return err
	}
	next := newCompositeItem(marker, attrLinkSort, avS(pairMarkerSort)).
		setN(attrRecordVersion, version).
		setN(attrTTL, s.parent.clock.Now().Add(pairMarkerTTL).Unix())
	op := &txOp{kind: txPutIfAbsent, table: s.parent.names.cascadeLinks, pk: linkBufferPK(marker, pairMarkerSort), item: next}
	if base != nil {
		op.kind = txPutIfMatch
		op.assertObserved(base, []string{attrRecordVersion})
	}
	return s.tx.record(op)
}

// findNewest is one look for the newest grant of the pair.
func (s *grantStore) findNewest(ctx context.Context, subject, clientID string) (*store.Grant, error) {
	keys, err := s.pairCandidates(ctx, subject, clientID)
	if err != nil {
		return nil, wrapErr("grants.FindBySubjectClient", err)
	}
	var newest *store.Grant
	for _, id := range keys {
		g, ok, err := s.resolveCandidate(ctx, id, subject, clientID)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if newest == nil || g.UpdatedAt.After(newest.UpdatedAt) || g.UpdatedAt.Equal(newest.UpdatedAt) && g.ID > newest.ID {
			newest = g
		}
	}
	if newest == nil {
		return nil, store.ErrNotFound
	}
	return newest, nil
}

// candidates lists the keys of the grants whose attr equals value: every
// committed one, and the ones this transaction has staged. A key may name
// a grant that has since moved or gone, so callers re-read each.
func (s *grantStore) candidates(ctx context.Context, index, attr, value string) ([]string, error) {
	table := s.parent.names.grants
	keys, err := s.parent.enumerateCommitted(ctx, table, index, attr, value)
	if err != nil {
		return nil, err
	}
	return uniqueKeys(keys, itemKeys(s.tx.stagedMatching(table, attr, value))), nil
}

// pairCandidates is [grantStore.candidates] for a (subject, client) pair,
// which the ordered links hold as one prefix of the subject's partition.
func (s *grantStore) pairCandidates(ctx context.Context, subject, clientID string) ([]string, error) {
	table, pair := s.parent.names.grants, subjectClientKey(subject, clientID)
	linked, err := s.parent.queryPages(ctx, 0, dynamodb.QueryInput{
		TableName:                aws.String(s.parent.names.cascadeLinks),
		KeyConditionExpression:   aws.String("#k = :v AND begins_with(#sort, :client)"),
		ExpressionAttributeNames: map[string]string{"#k": attrPK, "#sort": attrLinkSort},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":v":      avS(orderedLinkPK(table, attrSubject, attrClientID, subject)),
			":client": avS(clientID + linkSeparator),
		},
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return nil, err
	}
	members := make([]string, 0, len(linked))
	for _, link := range linked {
		members = append(members, orderedLinkMember(link))
	}
	indexed, err := s.parent.queryIndex(ctx, table, indexByClient, attrSubjectClient, pair)
	if err != nil {
		return nil, err
	}
	return uniqueKeys(members, itemKeys(indexed), itemKeys(s.tx.stagedMatching(table, attrSubjectClient, pair))), nil
}

// resolveCandidate re-reads one candidate by primary key and reports
// whether it really belongs to the pair: a consent decision must be made
// against the item itself.
func (s *grantStore) resolveCandidate(
	ctx context.Context,
	id, subject, clientID string,
) (*store.Grant, bool, error) {
	g, err := s.Find(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if g.Subject != subject || g.ClientID != clientID {
		return nil, false, nil
	}
	return g, true, nil
}

func (s *grantStore) ListBySubject(ctx context.Context, subject string) ([]*store.Grant, error) {
	if err := s.assertTxOpen(); err != nil {
		return nil, err
	}
	keys, err := s.candidates(ctx, indexBySubjectClient, attrSubject, subject)
	if err != nil {
		return nil, wrapErr("grants.ListBySubject", err)
	}
	out := make([]*store.Grant, 0, len(keys))
	for _, id := range keys {
		g, err := s.Find(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if g.Subject != subject {
			continue
		}
		out = append(out, g)
	}
	return out, nil
}

// RevokeByClient implements [store.RevokeByClient]. The dynamic
// registration cascade calls it after a client is deleted.
//
// A grant is the record of a consent given to one client, and it carries
// no revoked flag, so the cascade removes the row outright — the same
// shape the in-memory and SQL adapters take, and what "subsequent
// lookups treat the records as absent" means for this substore. Without
// it the rows would outlive the client indefinitely: the grants table is
// the one table with no TTL.
//
// The index leg of the enumeration reads by_client_subject rather than
// by_client. The latter is keyed on the composite (subject, client)
// attribute that serves [grantStore.FindBySubjectClient] and cannot be
// queried on the client alone. Each candidate is re-read by primary key
// before it is removed, because a stale index match would otherwise
// delete a row that no longer belongs to this client.
func (s *grantStore) RevokeByClient(ctx context.Context, clientID string) error {
	if err := s.assertTxOpen(); err != nil {
		return err
	}
	if clientID == "" {
		return nil
	}
	keys, err := s.candidates(ctx, indexByClientSubject, attrClientID, clientID)
	if err != nil {
		return wrapErr("grants.RevokeByClient", err)
	}
	for _, id := range keys {
		g, err := s.Find(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if g.ClientID != clientID {
			continue
		}
		if err := s.Delete(ctx, id); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	return nil
}

func (s *grantStore) Delete(ctx context.Context, id string) error {
	table := s.parent.names.grants
	if s.tx != nil {
		found, err := s.tx.get(ctx, table, id)
		if err != nil {
			return wrapErr("grants.Delete", err)
		}
		if err := s.tx.stageDropLinks(grantLinks(table, found)); err != nil {
			return err
		}
		return s.tx.delete(table, id)
	}
	old, err := s.parent.deleteReturningOld(ctx, table, id)
	if err != nil {
		return wrapErr("grants.Delete", err)
	}
	if old == nil {
		return store.ErrNotFound
	}
	if err := s.parent.dropLinks(ctx, grantLinks(table, old)); err != nil {
		return wrapErr("grants.Delete", err)
	}
	return nil
}

// HasAny reports whether any grant exists at all. The OP asks this once
// at startup to decide whether a fresh deployment can adopt a subject
// mode, so a one-item scan is the right cost.
func (s *grantStore) HasAny(ctx context.Context) (bool, error) {
	if err := s.assertTxOpen(); err != nil {
		return false, err
	}
	table := s.parent.names.grants
	puts, deletes := s.tx.stagedCounts(table)
	if puts > 0 {
		return true, nil
	}
	// One row more than the transaction deletes is enough to find one it
	// does not.
	found, err := s.parent.scanAll(ctx, table, int32(deletes+1)) //nolint:gosec // bounded by maxTransactionItems.
	if err != nil {
		return false, wrapErr("grants.HasAny", err)
	}
	for _, id := range itemKeys(found) {
		_, err := s.read(ctx, id)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return false, wrapErr("grants.HasAny", err)
		}
	}
	return false, nil
}

// ListClientIDsBySubject implements [store.GrantClientLister]. The
// ordered links and the by_subject_client GSI both order a subject's
// grants by client id, so each query asks DynamoDB for at most limit+1
// rows and the cursor — the last
// client id returned — becomes a sort-key bound the service applies rather
// than a filter applied after the fact. A subject that has accumulated
// years of client registrations therefore costs one bounded query per page
// instead of a full enumeration, which is the resource bound the method
// exists for. Repeat grants for one client are adjacent in that order and
// collapse after the strongly-consistent re-read; when a page is filled
// from several index pages, each individual query stays bounded.
func (s *grantStore) ListClientIDsBySubject(
	ctx context.Context,
	subject, cursor string,
	limit int,
) (store.GrantClientPage, error) {
	if err := s.assertTxOpen(); err != nil {
		return store.GrantClientPage{}, err
	}
	if limit <= 0 {
		return store.GrantClientPage{}, errors.New("oidcdynamo: grant client page limit must be positive")
	}
	ids, next, err := s.listGrantSortValues(ctx, grantListing{
		op:          "grants.ListClientIDsBySubject",
		index:       indexBySubjectClient,
		partAttr:    attrSubject,
		sortAttr:    attrClientID,
		partition:   subject,
		partitionOf: func(g *store.Grant) string { return g.Subject },
		sortOf:      func(g *store.Grant) string { return g.ClientID },
	}, cursor, limit)
	if err != nil {
		return store.GrantClientPage{}, err
	}
	return store.GrantClientPage{ClientIDs: ids, NextCursor: next}, nil
}

// ListSubjectsByClient implements [store.GrantSubjectLister]. The ordered
// links and the dedicated GSI both order a client's grants by subject, so
// each query asks DynamoDB for at most limit+1 rows. Duplicate grants for one subject are collapsed
// after the strongly-consistent re-read; when a page is filled from several
// GSI pages, each individual query remains bounded and the cursor remains a
// subject key rather than leaking grant IDs.
func (s *grantStore) ListSubjectsByClient(
	ctx context.Context,
	clientID, cursor string,
	limit int,
) (store.GrantSubjectPage, error) {
	if err := s.assertTxOpen(); err != nil {
		return store.GrantSubjectPage{}, err
	}
	if limit <= 0 {
		return store.GrantSubjectPage{}, errors.New("oidcdynamo: grant subject page limit must be positive")
	}
	subjects, next, err := s.listGrantSortValues(ctx, grantListing{
		op:          "grants.ListSubjectsByClient",
		index:       indexByClientSubject,
		partAttr:    attrClientID,
		sortAttr:    attrSubject,
		partition:   clientID,
		partitionOf: func(g *store.Grant) string { return g.ClientID },
		sortOf:      func(g *store.Grant) string { return g.Subject },
	}, cursor, limit)
	if err != nil {
		return store.GrantSubjectPage{}, err
	}
	return store.GrantSubjectPage{Subjects: subjects, NextCursor: next}, nil
}

// grantListing describes one direction of the grant enumerations: the
// ordered links and the index partitioned on one attribute and sorted on
// another, and how to read both back off a re-read grant.
type grantListing struct {
	op          string
	index       string
	partAttr    string
	sortAttr    string
	partition   string
	partitionOf func(*store.Grant) string
	sortOf      func(*store.Grant) string
}

// listGrantSortValues pages the distinct sort values of the grants in
// one partition of l, in ascending order after cursor. It returns at most
// limit values and the cursor of the next page, empty on the last.
//
// Three ordered sources are merged: the links, read consistently; the
// index, which reaches grants written before the links existed; and the
// grants this transaction has staged. Each source is complete up to its
// own last value, so the merged page is complete up to its limit.
func (s *grantStore) listGrantSortValues(
	ctx context.Context,
	l grantListing,
	cursor string,
	limit int,
) ([]string, string, error) {
	values, err := s.pageGrantValues(ctx, l, s.linkPageQuery(l, cursor), orderedLinkMember, cursor, limit)
	if err != nil {
		return nil, "", err
	}
	indexed, err := s.pageGrantValues(ctx, l, s.indexPageQuery(l, cursor), itemKey, cursor, limit)
	if err != nil {
		return nil, "", err
	}
	values = append(values, indexed...)
	for _, staged := range s.tx.stagedMatching(s.parent.names.grants, l.partAttr, l.partition) {
		if value := readS(staged, l.sortAttr); value > cursor {
			values = append(values, value)
		}
	}
	slices.Sort(values)
	values = slices.Compact(values)
	if len(values) > limit {
		return values[:limit], values[limit-1], nil
	}
	return values, "", nil
}

// linkPageQuery reads l's partition of the ordered links after cursor.
func (s *grantStore) linkPageQuery(l grantListing, cursor string) dynamodb.QueryInput {
	partition := orderedLinkPK(s.parent.names.grants, l.partAttr, l.sortAttr, l.partition)
	in := partitionPageQuery(s.parent.names.cascadeLinks, attrPK, partition)
	in.ConsistentRead = aws.Bool(true)
	if cursor != "" {
		// The first sort key past every link of the cursor's own value.
		bindPageCursor(&in, attrLinkSort, ">=", cursor+afterLinkSeparator)
	}
	return in
}

// indexPageQuery reads l's partition of the index after cursor.
func (s *grantStore) indexPageQuery(l grantListing, cursor string) dynamodb.QueryInput {
	in := partitionPageQuery(s.parent.names.grants, l.partAttr, l.partition)
	in.IndexName = aws.String(l.index)
	if cursor != "" {
		bindPageCursor(&in, l.sortAttr, ">", cursor)
	}
	return in
}

func partitionPageQuery(table, attr, value string) dynamodb.QueryInput {
	return dynamodb.QueryInput{
		TableName:                 aws.String(table),
		KeyConditionExpression:    aws.String("#part = :part"),
		ExpressionAttributeNames:  map[string]string{"#part": attr},
		ExpressionAttributeValues: map[string]types.AttributeValue{":part": avS(value)},
	}
}

func bindPageCursor(in *dynamodb.QueryInput, sortAttr, comparison, bound string) {
	in.KeyConditionExpression = aws.String("#part = :part AND #sort " + comparison + " :cursor")
	in.ExpressionAttributeNames["#sort"] = sortAttr
	in.ExpressionAttributeValues[":cursor"] = avS(bound)
}

// pageGrantValues runs in page by page and collects up to limit+1 distinct
// sort values after cursor, each confirmed by a primary-key read of the
// grant memberOf names.
func (s *grantStore) pageGrantValues(
	ctx context.Context,
	l grantListing,
	in dynamodb.QueryInput,
	memberOf func(item) string,
	cursor string,
	limit int,
) ([]string, error) {
	in.Limit = aws.Int32(int32(limit + 1)) //nolint:gosec // limit is bounded by the caller's int and DynamoDB accepts int32 pages.
	values := make([]string, 0, limit+1)
	for {
		page, err := s.parent.api.Query(ctx, &in)
		if err != nil {
			return nil, wrapErr(l.op, err)
		}
		values, err = s.appendGrantValues(ctx, l, page.Items, memberOf, cursor, limit, values)
		if err != nil {
			return nil, err
		}
		if len(values) > limit || len(page.LastEvaluatedKey) == 0 {
			return values, nil
		}
		in.ExclusiveStartKey = page.LastEvaluatedKey
	}
}

// appendGrantValues adds the confirmed sort values of one page to values,
// skipping those already there, and stops at limit+1.
func (s *grantStore) appendGrantValues(
	ctx context.Context,
	l grantListing,
	page []map[string]types.AttributeValue,
	memberOf func(item) string,
	cursor string,
	limit int,
	values []string,
) ([]string, error) {
	for _, match := range page {
		value, err := s.confirmSortValue(ctx, l, memberOf(match))
		if err != nil {
			return nil, err
		}
		if value <= cursor || slices.Contains(values, value) {
			continue
		}
		values = append(values, value)
		if len(values) > limit {
			break
		}
	}
	return values, nil
}

// confirmSortValue re-reads one listed grant and returns its sort value,
// or "" when the grant is gone or no longer in l's partition.
func (s *grantStore) confirmSortValue(ctx context.Context, l grantListing, id string) (string, error) {
	if id == "" {
		return "", nil
	}
	g, err := s.Find(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if l.partitionOf(g) != l.partition {
		return "", nil
	}
	return l.sortOf(g), nil
}

// grantLinks renders the links a grant is enumerated through: by subject
// and by client, and each of the two ordered by the other.
func grantLinks(table string, entry item) []item {
	return append(
		linkItems(table, entry, attrSubject, attrClientID),
		orderedLinkItems(table, entry, attrSubject, attrClientID)...,
	)
}

func grantItem(g *store.Grant) (item, error) {
	// The client id is the sort key of by_subject_client, and DynamoDB
	// does not index an item whose key attribute is absent. A grant with
	// no client would be readable by id and invisible to every
	// subject-wide enumeration, so it is refused at the write instead.
	if g.ClientID == "" {
		return nil, errors.New("oidcdynamo: grant missing ClientID")
	}
	entry, err := newItem(g.ID).doc(g)
	if err != nil {
		return nil, err
	}
	entry.set(attrSubject, g.Subject)
	entry.set(attrClientID, g.ClientID)
	entry.set(attrSubjectClient, subjectClientKey(g.Subject, g.ClientID))
	return entry, nil
}

// subjectClientKey builds the composite index value. The separator is a
// NUL byte so it cannot occur inside either component and two different
// pairs can never collide onto one key.
func subjectClientKey(subject, clientID string) string {
	if subject == "" && clientID == "" {
		return ""
	}
	return subject + "\x00" + clientID
}

func decodeGrant(found item) (*store.Grant, error) {
	var g store.Grant
	if err := unmarshalDoc(found, &g); err != nil {
		return nil, err
	}
	return &g, nil
}

var (
	_ store.GrantStore         = (*grantStore)(nil)
	_ store.GrantClientLister  = (*grantStore)(nil)
	_ store.GrantSubjectLister = (*grantStore)(nil)
	_ store.RevokeByClient     = (*grantStore)(nil)
)

package oidcdynamo

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/libraz/go-oidc-provider/op/store"
)

// oneItemAPI keeps the last item written and returns it on every read, so
// a client's round trip through its item can be checked without a table.
type oneItemAPI struct {
	API
	item map[string]types.AttributeValue
}

func (a *oneItemAPI) GetItem(
	context.Context, *dynamodb.GetItemInput, ...func(*dynamodb.Options),
) (*dynamodb.GetItemOutput, error) {
	return &dynamodb.GetItemOutput{Item: a.item}, nil
}

func (a *oneItemAPI) PutItem(
	_ context.Context, in *dynamodb.PutItemInput, _ ...func(*dynamodb.Options),
) (*dynamodb.PutItemOutput, error) {
	a.item = in.Item
	return &dynamodb.PutItemOutput{}, nil
}

func (a *oneItemAPI) TransactWriteItems(
	_ context.Context, in *dynamodb.TransactWriteItemsInput, _ ...func(*dynamodb.Options),
) (*dynamodb.TransactWriteItemsOutput, error) {
	a.item = in.TransactItems[0].Put.Item
	return &dynamodb.TransactWriteItemsOutput{}, nil
}

const formattedJWKS = "{\n  \"keys\": [ {\"kid\": \"a&b\"} ]\n}\n"

func newOneItemClients(t *testing.T) (*clientStore, *oneItemAPI) {
	t.Helper()
	api := &oneItemAPI{}
	s, err := New(api)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return &clientStore{parent: s}, api
}

func TestReconcileStaticClients_AcceptsAnUnchangedFormattedJWKS(t *testing.T) {
	t.Parallel()

	clients, _ := newOneItemClients(t)
	for start := range 2 {
		declared := &store.Client{ID: "c", JWKs: []byte(formattedJWKS), Source: store.ClientSourceStatic}
		if err := clients.ReconcileStaticClients(t.Context(), []*store.Client{declared}); err != nil {
			t.Fatalf("start %d: %v", start+1, err)
		}
	}
}

// An item without the exact key set holds only the document's copy, written
// with HTML escaping by v1.5 and without it since.
func TestReconcileStaticClients_ItemWithoutExactJWKS(t *testing.T) {
	t.Parallel()
	for name, encode := range map[string]func(any) (types.AttributeValue, error){
		"escaped": marshalSwapDoc, "not escaped": marshalDoc,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			reconcileWithoutExactJWKS(t, encode)
		})
	}
}

func reconcileWithoutExactJWKS(t *testing.T, encode func(any) (types.AttributeValue, error)) {
	t.Helper()
	clients, api := newOneItemClients(t)
	stored := &store.Client{ID: "c", JWKs: []byte(formattedJWKS), Source: store.ClientSourceStatic}
	if err := clients.RegisterClient(t.Context(), stored); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	delete(api.item, attrJWKS)
	doc, err := encode(stored)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	api.item[attrDoc] = doc
	if err := clients.ReconcileStaticClients(t.Context(), []*store.Client{stored}); err != nil {
		t.Fatalf("unchanged client against the document copy: %v", err)
	}
	changed := *stored
	changed.JWKs = []byte(`{"keys":[]}`)
	if err := clients.ReconcileStaticClients(t.Context(), []*store.Client{&changed}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("changed key set against the document copy: want ErrConflict, got %v", err)
	}
	if err := clients.UpdateClient(t.Context(), stored); err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	got, err := clients.GetClient(t.Context(), "c")
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if string(got.JWKs) != formattedJWKS {
		t.Fatalf("JWKs after an update = %q, want the exact bytes", got.JWKs)
	}
}

func TestRegisterClient_AcceptsAnEmptyJWKS(t *testing.T) {
	t.Parallel()

	clients, _ := newOneItemClients(t)
	if err := clients.RegisterClient(t.Context(), &store.Client{ID: "c", JWKs: []byte{}}); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	got, err := clients.GetClient(t.Context(), "c")
	if err != nil || got.JWKs != nil {
		t.Fatalf("GetClient = %+v, %v; want no JWKs", got, err)
	}
}

// TestClientItem_RoundTripsEveryField fills each field of the record, so a
// field whose encoding is not faithful is found by name.
func TestClientItem_RoundTripsEveryField(t *testing.T) {
	t.Parallel()

	clients, _ := newOneItemClients(t)
	want := &store.Client{}
	fill(t, reflect.ValueOf(want).Elem())
	want.JWKs = []byte(formattedJWKS)
	if err := clients.RegisterClient(t.Context(), want); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	got, err := clients.GetClient(t.Context(), want.ID)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if diff := store.StaticClientDifferences(got, want); len(diff) > 0 {
		t.Fatalf("fields changed by a round trip: %v", diff)
	}
}

func fill(t *testing.T, v reflect.Value) {
	t.Helper()
	for i := range v.NumField() {
		f, name := v.Field(i), v.Type().Field(i).Name
		switch f.Kind() {
		case reflect.String:
			f.SetString("<" + name + "&>")
		case reflect.Bool:
			f.SetBool(true)
		case reflect.Int, reflect.Int64:
			f.SetInt(7)
		case reflect.Slice:
			if f.Type().Elem().Kind() == reflect.String {
				f.Set(reflect.ValueOf([]string{"z&", "a<"}).Convert(f.Type()))
			}
		case reflect.Pointer:
			f.Set(reflect.New(f.Type().Elem()))
		case reflect.Struct:
			if f.Type() == reflect.TypeFor[time.Time]() {
				f.Set(reflect.ValueOf(time.Unix(1_700_000_000, 0).UTC()))
			}
		default: // Left zero, which the check below reports.
		}
		if f.IsZero() && name != "JWKs" {
			t.Fatalf("no sample value for store.Client.%s (%s)", name, f.Type())
		}
	}
}

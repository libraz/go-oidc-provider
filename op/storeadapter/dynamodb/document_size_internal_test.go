package oidcdynamo

import (
	"bytes"
	"encoding/json"
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/libraz/go-oidc-provider/op/store"
)

// maxItemBytes is the DynamoDB item limit, 400 KB.
const maxItemBytes = 400 << 10

// itemBytes is the size DynamoDB counts for an item of string, number and
// binary attributes: the UTF-8 length of every name plus its value.
func itemBytes(tb testing.TB, entry item) int {
	tb.Helper()
	n := 0
	for name, value := range entry {
		n += len(name)
		switch v := value.(type) {
		case *types.AttributeValueMemberS:
			n += len(v.Value)
		case *types.AttributeValueMemberB:
			n += len(v.Value)
		case *types.AttributeValueMemberN:
			n += 21
		case *types.AttributeValueMemberBOOL, *types.AttributeValueMemberNULL:
			n++
		default:
			tb.Fatalf("attribute %s has type %T", name, value)
		}
	}
	return n
}

// A grant that keeps 256 KiB of authorization_details fits one item whatever
// the details hold, next to the longest claims request and scope list the
// 64 KiB request limit admits.
func TestGrantItem_LargestAuthorizationDetailsFit(t *testing.T) {
	t.Parallel()
	const detailsBytes, requestBytes = 256 << 10, 64 << 10
	filled := func(value string, elements int) []map[string]any {
		out := make([]map[string]any, elements)
		for i := range out {
			out[i] = map[string]any{"type": "t", "v": value}
		}
		return out
	}
	fill := func(unit string, unitJSON, elements int) []map[string]any {
		per := detailsBytes/elements - len(`{"type":"t","v":""},`)
		return filled(strings.Repeat(unit, per/unitJSON), elements)
	}
	for name, details := range map[string][]map[string]any{
		"angle brackets":      fill("<", 1, 16),
		"ampersands":          fill("&", 1, 16),
		"quotes":              fill(`"`, 2, 16),
		"control characters":  fill("\x01", 6, 16),
		"multi-byte":          fill("認", 3, 16),
		"many small elements": fill("<", 1, 8192),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			entry, err := grantItem(&store.Grant{
				ID: strings.Repeat("g", 43), Subject: strings.Repeat("s", 255), ClientID: strings.Repeat("c", 255),
				Scope:                strings.Split(strings.Repeat("s ", requestBytes/4), " "),
				Claims:               map[string]any{"userinfo": strings.Repeat("<", requestBytes/2)},
				AuthorizationDetails: details,
			})
			if err != nil {
				t.Fatalf("grantItem: %v", err)
			}
			got := itemBytes(t, entry)
			t.Logf("item %d bytes, margin %d", got, maxItemBytes-got)
			if got > maxItemBytes {
				t.Errorf("item is %d bytes, over the limit of %d", got, maxItemBytes)
			}
		})
	}
}

// The MFA writes compare the stored document with a fresh encoding, so a row
// has to keep the bytes the releases before this one wrote for it.
func TestMFAItems_KeepTheEscapedEncoding(t *testing.T) {
	t.Parallel()
	const subject = "a&b"
	totp, err := totpItem(&store.TOTPRecord{Subject: subject, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	otp, err := emailOTPItem(&store.EmailOTPRecord{Subject: subject, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	passkey, err := passkeyItem(&store.PasskeyRecord{Subject: subject, CredentialID: []byte("id")})
	if err != nil {
		t.Fatal(err)
	}
	for name, entry := range map[string]item{"totp": totp, "email OTP": otp, "passkey": passkey} {
		if doc := readBytes(entry, attrDoc); !bytes.Contains(doc, []byte(`"a\u0026b"`)) {
			t.Errorf("%s document = %s, want the subject HTML-escaped", name, doc)
		}
	}
}

// A node running v1.5 and one running v1.6 share the grants table: a document
// with the HTML escapes v1.5 writes and one without them are the same grant.
// Both releases decode with the same unmarshalDoc.
func TestGrantItem_DecodesInEitherEncoding(t *testing.T) {
	t.Parallel()
	const text = "a<b>&c\u2028\"認"
	grant := &store.Grant{
		ID: "grant", Subject: text, ClientID: "client", Scope: []string{"openid"},
		Claims:               map[string]any{"userinfo": map[string]any{text: text}},
		AuthorizationDetails: []map[string]any{{"type": "t", "v": text}},
	}
	current, err := grantItem(grant)
	if err != nil {
		t.Fatal(err)
	}
	escaped, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(escaped, readBytes(current, attrDoc)) {
		t.Fatal("both encodings are the same bytes, so the test compares nothing")
	}
	previous := maps.Clone(current)
	previous[attrDoc] = &types.AttributeValueMemberB{Value: escaped}

	for name, entry := range map[string]item{"v1.5 item": previous, "v1.6 item": current} {
		got, err := decodeGrant(entry)
		if err != nil {
			t.Fatalf("%s: decodeGrant: %v", name, err)
		}
		if !reflect.DeepEqual(got, grant) {
			t.Errorf("%s = %+v, want %+v", name, got, grant)
		}
	}
}

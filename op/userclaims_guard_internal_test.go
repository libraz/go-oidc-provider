package op

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

func TestClaimValueIs(t *testing.T) {
	t.Parallel()

	type label string
	type postal struct {
		Locality string `json:"locality"`
	}
	str := "x"
	cases := []struct {
		name string
		kind claimKind
		v    any
		want bool
	}{
		{"string", claimString, "a", true},
		{"named string", claimString, label("a"), true},
		{"pointer to string", claimString, &str, true},
		{"int as string", claimString, 1, false},
		{"nil as string", claimString, nil, false},
		{"bool", claimBool, true, true},
		{"TINYINT as bool", claimBool, int64(1), false},
		{"string as bool", claimBool, "false", false},
		{"int64 number", claimNumber, int64(1), true},
		{"float number", claimNumber, 1.5, true},
		{"json.Number", claimNumber, json.Number("12"), true},
		{"time.Time as number", claimNumber, time.Unix(0, 0), false},
		{"string as number", claimNumber, "12", false},
		{"map object", claimObject, map[string]any{"locality": "x"}, true},
		{"string map object", claimObject, map[string]string{"locality": "x"}, true},
		{"struct object", claimObject, postal{Locality: "x"}, true},
		{"time.Time as object", claimObject, time.Unix(0, 0), false},
		{"string as object", claimObject, "1 Main St", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := claimValueIs(tc.kind, tc.v); got != tc.want {
				t.Fatalf("claimValueIs(%v, %#v) = %v, want %v", tc.kind, tc.v, got, tc.want)
			}
		})
	}
}

// TestClaimTypeGuard_DropsAndWarnsOnce pins that a mistyped standard claim
// is left out, that custom and well-typed claims pass, that the backing
// map is not mutated, and that the warning fires once per claim name.
func TestClaimTypeGuard_DropsAndWarnsOnce(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	backend := inmem.New()
	claims := map[string]any{
		"email":          "a@example.com",
		"email_verified": int64(0),
		"tenant":         int64(7),
	}
	backend.PutUser(ctx, &store.User{Subject: "u1", Claims: claims})

	var buf bytes.Buffer
	g := newClaimTypeGuard(backend.Users(), slog.New(slog.NewTextHandler(&buf, nil)))
	for range 2 {
		u, err := g.FindBySubject(ctx, "u1")
		if err != nil {
			t.Fatalf("FindBySubject: %v", err)
		}
		if _, ok := u.Claims["email_verified"]; ok {
			t.Fatalf("mistyped email_verified released: %v", u.Claims)
		}
		if u.Claims["email"] != "a@example.com" || u.Claims["tenant"] != int64(7) {
			t.Fatalf("well-typed or custom claim lost: %v", u.Claims)
		}
	}
	if _, ok := claims["email_verified"]; !ok {
		t.Fatal("guard mutated the store's claim map")
	}
	out := buf.String()
	if got := strings.Count(out, "level=WARN"); got != 1 {
		t.Fatalf("WARN lines = %d, want 1; got:\n%s", got, out)
	}
	if !strings.Contains(out, "claim=email_verified") || !strings.Contains(out, "go_type=int64") {
		t.Fatalf("warning does not name the claim and type; got:\n%s", out)
	}
}

// failingClaim is a claim that panics or fails when it is encoded.
type failingClaim struct{ err error }

func (c failingClaim) MarshalJSON() ([]byte, error) {
	if c.err == nil {
		panic("no value")
	}
	return nil, c.err
}

// TestClaimTypeGuard_DropsUnusableJSON pins that a claim is left out when it
// has no JSON or one that is not Unicode text, and that the others stay.
func TestClaimTypeGuard_DropsUnusableJSON(t *testing.T) {
	t.Parallel()

	loop := []any{nil}
	loop[0] = loop
	for name, tc := range map[string]struct {
		v    any
		kept bool
	}{
		"raw JSON":                       {json.RawMessage(`{"a":"\u65e5"}`), true},
		"raw JSON, surrogate pair":       {json.RawMessage(`"\ud83d\ude00"`), true},
		"raw JSON, not UTF-8":            {json.RawMessage("\"\xff\""), false},
		"raw JSON, half a pair":          {json.RawMessage(`"\ud800"`), false},
		"raw JSON, half a pair, nested":  {map[string]any{"a": []any{json.RawMessage(`"\udc00"`)}}, false},
		"raw JSON, not UTF-8, as a name": {json.RawMessage("{\"\xff\":1}"), false},
		"string, not UTF-8":              {"a\xff", true},
		"list with a string, not UTF-8":  {[]string{"a\xff"}, true},
		"raw JSON, broken":               {json.RawMessage(`{bad`), false},
		"channel":                        {make(chan int), false},
		"NaN":                            {math.NaN(), false},
		"number that is none":            {json.Number("1x"), false},
		"list that contains itself":      {loop, false},
		"marshaler that fails":           {failingClaim{err: errors.New("no key")}, false},
		"marshaler that panics":          {failingClaim{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var buf bytes.Buffer
			users := claimSource{"email": "a@example.com", "tenant": tc.v}
			g := newClaimTypeGuard(users, slog.New(slog.NewTextHandler(&buf, nil)))
			u, err := g.FindBySubject(context.Background(), "u1")
			if err != nil {
				t.Fatalf("FindBySubject: %v", err)
			}
			if _, kept := u.Claims["tenant"]; kept != tc.kept || u.Claims["email"] == nil {
				t.Errorf("claims = %v, want tenant kept: %t", u.Claims, tc.kept)
			}
			out := buf.String()
			if warned := strings.Contains(out, "claim=tenant") && strings.Contains(out, "error="); warned == tc.kept {
				t.Errorf("warned = %t, want %t: %s", warned, !tc.kept, out)
			}
		})
	}
}

// TestClaimTypeGuard_WarningDoesNotQuoteTheValue pins that the log names a claim
// left out and the type that failed, but nothing the value or its MarshalJSON
// says.
func TestClaimTypeGuard_WarningDoesNotQuoteTheValue(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		v    any
		want string
	}{
		"number":            {json.Number("090-1234-5678"), "json.Number"},
		"raw JSON":          {json.RawMessage(`090-1234-5678`), "cannot be encoded"},
		"marshaler's error": {failingClaim{err: errors.New("no record of 090-1234-5678")}, "op.failingClaim"},
		"net.IP":            {net.IP("090-1234-5678"), "net.IP"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var buf bytes.Buffer
			users := claimSource{"address": map[string]any{"phone": tc.v}}
			g := newClaimTypeGuard(users, slog.New(slog.NewTextHandler(&buf, nil)))
			if _, err := g.FindBySubject(t.Context(), "u1"); err != nil {
				t.Fatalf("FindBySubject: %v", err)
			}
			if out := buf.String(); !strings.Contains(out, "claim=address") || !strings.Contains(out, tc.want) ||
				strings.Contains(out, "1234") || strings.Contains(out, "3039302d") {
				t.Errorf("warning = %s, want the claim and %q without the value", out, tc.want)
			}
		})
	}
}

// claimSource answers every subject with the same claims.
type claimSource map[string]any

func (c claimSource) FindBySubject(_ context.Context, sub string) (*store.User, error) {
	return &store.User{Subject: sub, Claims: c}, nil
}

func TestClaimTypeGuard_PassesNotFound(t *testing.T) {
	t.Parallel()

	g := newClaimTypeGuard(inmem.New().Users(), nil)
	if _, err := g.FindBySubject(context.Background(), "missing"); err == nil {
		t.Fatal("FindBySubject found a subject that does not exist")
	}
}

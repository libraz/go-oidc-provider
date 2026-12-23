package authorizationdetails_test

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/op/store"
)

func amountOf(v any) []map[string]any {
	return []map[string]any{{"type": "payment", "amount": v}}
}

func respell(number string) string {
	n, _ := authorizationdetails.Canonical(amountOf(json.Number(number)))[0]["amount"].(json.Number)
	return n.String()
}

func TestCanonical_Spelling(t *testing.T) {
	t.Parallel()
	for sent, want := range map[string]string{
		"0": "0", "-0": "0", "0.0e5": "0", "7": "7", "-5": "-5",
		"10.50": "10.5", "1e2": "100", "1000": "1000", "1." + strings.Repeat("0", 5000): "1", "123.45E+1": "1234.5",
		"9223372036854775807": "9223372036854775807", "-9223372036854775808": "-9223372036854775808",
		"100000000000000000000": "100000000000000000000", "1000000000000000000000": "1e+21",
		"0.000001": "0.000001", "0.0000001": "1e-7", "-0.00000015": "-1.5e-7",
		"1e300": "1e+300", "1" + strings.Repeat("0", 300): "1e+300", "5e-324": "5e-324", "1.7976931348623157e308": "1.7976931348623157e+308",
		"1e99999999999": "1e99999999999", // left as it is
	} {
		if got := respell(sent); got != want {
			t.Errorf("%.40s: got %s, want %s", sent, got, want)
		}
	}
}

func TestCanonical_CopiesTheElements(t *testing.T) {
	t.Parallel()
	if authorizationdetails.Canonical(nil) != nil {
		t.Error("nil did not stay nil")
	}
	in := amountOf(map[string]any{"lines": []any{10.5, json.Number("1e2"), "1e2", nil, true}})
	raw, err := json.Marshal(authorizationdetails.Canonical(in))
	if want := `[{"amount":{"lines":[10.5,100,"1e2",null,true]},"type":"payment"}]`; err != nil || string(raw) != want {
		t.Errorf("got %s, %v; want %s", raw, err, want)
	}
	raw, err = json.Marshal(in)
	if want := `[{"amount":{"lines":[10.5,1e2,"1e2",null,true]},"type":"payment"}]`; err != nil || string(raw) != want {
		t.Errorf("the input changed to %s, %v", raw, err)
	}
}

// The canonical spelling keeps the exact value, is its own canonical spelling
// and is the same element to a Set.
func FuzzCanonical(f *testing.F) {
	for _, seed := range []string{"10.50", "1e2", "-0", "5e-324", "1e300", "9223372036854775807", "0.0000001", "-12.3400E-3"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, sent string) {
		if !json.Valid([]byte(sent)) || strings.Trim(sent, "0123456789+-.eE") != "" || sent == "" {
			t.Skip()
		}
		got := respell(sent)
		if again := respell(got); again != got {
			t.Errorf("%s: %s then %s", sent, got, again)
		}
		if !authorizationdetails.NewSet(amountOf(json.Number(sent))).Has(amountOf(json.Number(got))[0]) {
			t.Errorf("%s and %s are different elements", sent, got)
		}
		if _, exponent, _ := strings.Cut(strings.ToLower(sent), "e"); len(exponent) > 4 {
			return // too large for big.Rat
		}
		a, okA := new(big.Rat).SetString(sent)
		b, okB := new(big.Rat).SetString(got)
		if !okA || !okB || a.Cmp(b) != 0 {
			t.Errorf("%s became %s, another value", sent, got)
		}
	})
}

// The validator reads what the client sent; the result is canonical.
func TestCheck_ReturnsCanonicalNumbers(t *testing.T) {
	t.Parallel()
	var seen any
	registry := map[string]authorizationdetails.Validator{
		"payment": func(_ context.Context, el map[string]any, _ *store.Client) error {
			seen = el["amount"]
			return nil
		},
	}
	got, err := authorizationdetails.Check(t.Context(), `[{"type":"payment","amount":10.50}]`, nil, registry)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if seen != json.Number("10.50") || got[0]["amount"] != json.Number("10.5") {
		t.Errorf("validator saw %v, result holds %v; want 10.50 and 10.5", seen, got[0]["amount"])
	}
}

// A request counts as its numbers are written without exponents, so what one
// request may add to a grant does not depend on the store.
func TestCheck_CountsNumbersWithoutExponents(t *testing.T) {
	t.Parallel()
	registry := map[string]authorizationdetails.Validator{
		"payment": func(context.Context, map[string]any, *store.Client) error { return nil },
	}
	for _, tc := range []struct {
		number string
		count  int
		want   error
	}{
		{"5e-324", 49, nil}, // 326 characters each
		{"5e-324", 51, authorizationdetails.ErrTooLarge},
		{"1e300", 54, nil}, // 301 characters each
		{"1e300", 55, authorizationdetails.ErrTooLarge},
		{"7", 8000, nil},
		{`"<&>"`, 2700, nil}, // counted as sent
	} {
		raw := `[{"type":"payment","v":[` + strings.TrimSuffix(strings.Repeat(tc.number+",", tc.count), ",") + `]}]`
		if _, err := authorizationdetails.Check(t.Context(), raw, nil, registry); !errors.Is(err, tc.want) {
			t.Errorf("%d times %s: err = %v, want %v", tc.count, tc.number, err, tc.want)
		}
	}
}

// Every spelling a store may return counts the same.
func TestWithinGrantLimit_CountsEverySpellingAlike(t *testing.T) {
	t.Parallel()
	for _, spellings := range [][]string{
		{"5e-324", "0." + strings.Repeat("0", 323) + "5"},
		{"1e300", "1e+300", "1" + strings.Repeat("0", 300)},
		{"10.5", "10.50", "1.05e1"},
	} {
		// limit is how many of the number one grant takes.
		limit := func(number string) int {
			return sort.Search(authorizationdetails.MaxGrantBytes, func(n int) bool {
				return !authorizationdetails.WithinGrantLimit(amountOf(slices.Repeat([]any{json.Number(number)}, n)), 0)
			})
		}
		want := limit(spellings[0])
		for _, s := range spellings[1:] {
			if got := limit(s); got != want {
				t.Errorf("%.12s: %d fit, %d of %s", s, got, want, spellings[0])
			}
		}
	}
}

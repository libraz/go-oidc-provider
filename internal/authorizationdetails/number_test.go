package authorizationdetails_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/op/store"
)

// Check admits the numbers every shipped store returns unchanged.
func TestCheck_Numbers(t *testing.T) {
	t.Parallel()
	registry := map[string]authorizationdetails.Validator{
		"payment": func(context.Context, map[string]any, *store.Client) error { return nil },
	}
	for number, want := range map[string]bool{
		"0": true, "-0": true, "7": true, "10.50": true, "0.1": true, "1e2": true, "1E+2": true, "-1.5e-3": true,
		"9007199254740993": true, "9223372036854775807": true, "-9223372036854775808": true,
		"1.7976931348623157e308": true, "100000000000000000000": true,
		"9223372036854775809": false, "12345678901234567890123": false, "9007199254740993.0": false,
		"0.12345678901234567890": false, "1e400": false, "-1e200000": false, "1e-400": false, "1e99999999999999999999": false,
	} {
		for where, raw := range map[string]string{
			"member": `[{"type":"payment","amount":%s}]`,
			"nested": `[{"type":"payment"},{"type":"payment","lines":[{"amount":[1,%s]}]}]`,
		} {
			_, err := authorizationdetails.Check(t.Context(), fmt.Sprintf(raw, number), nil, registry)
			if want && err != nil || !want && !errors.Is(err, authorizationdetails.ErrNumberNotStorable) {
				t.Errorf("%s, %s: err = %v, want accepted = %t", number, where, err, want)
			}
		}
	}
}

func TestSet_Has(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		a, b any
		want bool
	}{
		"trailing zero":            {json.Number("10.50"), json.Number("10.5"), true},
		"exponent":                 {json.Number("1e2"), json.Number("100.0"), true},
		"negative zero":            {json.Number("-0"), json.Number("0.0"), true},
		"sign":                     {json.Number("-5"), json.Number("5"), false},
		"scale":                    {json.Number("10"), json.Number("1"), false},
		"integers one float64":     {json.Number("9007199254740993"), json.Number("9007199254740992"), false},
		"decoded as float64":       {json.Number("10.50"), 10.5, true},
		"exponent beyond int32":    {json.Number("1e99999999999"), json.Number("1e99999999998"), false},
		"number and string":        {json.Number("105e-1"), "105e-1", false},
		"strings by spelling":      {"10.50", "10.5", false},
		"array order":              {[]any{json.Number("1"), json.Number("2")}, []any{json.Number("2"), json.Number("1")}, false},
		"nested":                   {map[string]any{"v": []any{json.Number("1.0")}}, map[string]any{"v": []any{json.Number("1")}}, true},
		"another member":           {map[string]any{"v": true}, map[string]any{"v": true, "w": nil}, false},
		"empty array and null":     {[]any{}, nil, false},
		"value JSON does not hold": {make(chan int), "x", false},
	} {
		set := authorizationdetails.NewSet([]map[string]any{{"type": "payment", "v": tc.a}})
		if got := set.Has(map[string]any{"type": "payment", "v": tc.b}); got != tc.want {
			t.Errorf("%s: Has = %t, want %t", name, got, tc.want)
		}
	}
}

func BenchmarkNewSet_FullGrant(b *testing.B) {
	var elems []map[string]any
	for i := 0; authorizationdetails.WithinGrantLimit(elems, 0); i++ {
		elems = append(elems, map[string]any{
			"type": "payment_initiation", "actions": []any{"pay"}, "id": strconv.Itoa(i), "amount": json.Number("10.50"),
		})
	}
	b.ReportMetric(float64(len(elems)), "elements")
	for b.Loop() {
		authorizationdetails.NewSet(elems)
	}
}

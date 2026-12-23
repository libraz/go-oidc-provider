package authorizationdetails_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
)

const (
	locIssuer = "https://op.example.com"
	locA      = "https://api.example.com/a"
	locB      = "https://api.example.com/b"
)

func decodeDetails(t *testing.T, raw string) []map[string]any {
	t.Helper()
	var out []map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return out
}

func TestForAudience(t *testing.T) {
	t.Parallel()
	const (
		onlyA = `{"id":"a","locations":["` + locA + `"]}`
		onlyB = `{"id":"b","locations":["` + locB + `"]}`
		both  = `{"id":"ab","locations":["` + locB + `","` + locA + `"]}`
		none  = `{"id":"any"}`
	)
	for name, tc := range map[string]struct {
		details  string
		audience []string
		want     []string
	}{
		"one resource":          {`[` + onlyA + `,` + onlyB + `,` + both + `,` + none + `]`, []string{locA}, []string{"a", "ab", "any"}},
		"several resources":     {`[` + onlyA + `,` + onlyB + `,` + none + `]`, []string{locA, locB}, []string{"a", "b", "any"}},
		"no resource requested": {`[` + onlyA + `,` + onlyB + `]`, []string{locIssuer}, []string{"a", "b"}},
		"no audience recorded":  {`[` + onlyA + `,` + onlyB + `]`, nil, []string{"a", "b"}},
		"issuer among several":  {`[` + onlyA + `,` + onlyB + `]`, []string{locIssuer, locA}, []string{"a"}},
		"nothing for audience":  {`[` + onlyB + `]`, []string{locA}, nil},
		"normalised location":   {`[{"id":"a","locations":["HTTPS://API.example.com:443/a/"]}]`, []string{locA}, []string{"a"}},
		"path below audience":   {`[{"id":"a","locations":["` + locA + `/sub"]}]`, []string{locA}, nil},
		"locations empty":       {`[{"id":"a","locations":[]}]`, []string{locA}, nil},
		"locations null":        {`[{"id":"a","locations":null}]`, []string{locA}, nil},
		"locations a string":    {`[{"id":"a","locations":"` + locA + `"}]`, []string{locA}, nil},
		"locations mixed types": {`[{"id":"a","locations":["` + locA + `",1]}]`, []string{locA}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			details := decodeDetails(t, tc.details)
			kept := authorizationdetails.ForAudience(details, tc.audience, locIssuer)
			got := make([]string, 0, len(kept))
			for _, el := range kept {
				got = append(got, el["id"].(string))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("kept %v want %v", got, tc.want)
			}
			if len(details) != len(decodeDetails(t, tc.details)) {
				t.Error("the granted set was modified")
			}
		})
	}
}

func TestCheckLocations(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		details string
		ok      bool
	}{
		"without locations":      {`[{"type":"x"}]`, true},
		"allowed":                {`[{"locations":["` + locA + `"]},{"locations":["` + locB + `"]}]`, true},
		"normalised":             {`[{"locations":["HTTPS://API.example.com:443/a/"]}]`, true},
		"one outside":            {`[{"locations":["` + locA + `","https://other.example.com"]}]`, false},
		"second element outside": {`[{"type":"x"},{"locations":["https://other.example.com"]}]`, false},
		"not an array":           {`[{"locations":"` + locA + `"}]`, false},
		"not strings":            {`[{"locations":[{}]}]`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := authorizationdetails.CheckLocations(decodeDetails(t, tc.details), []string{locA, locB})
			if tc.ok && err != nil {
				t.Errorf("err=%v want nil", err)
			}
			if !tc.ok && !errors.Is(err, authorizationdetails.ErrLocationNotAllowed) {
				t.Errorf("err=%v want ErrLocationNotAllowed", err)
			}
		})
	}
}

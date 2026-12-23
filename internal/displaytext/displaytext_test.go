package displaytext_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/displaytext"
)

// TestControlsAndMarks walks every code point of both ranges, their
// neighbours and the marks that stay.
func TestControlsAndMarks(t *testing.T) {
	t.Parallel()

	shown := map[rune]string{
		0x202A: `\u202A`, 0x202B: `\u202B`, 0x202C: `\u202C`, 0x202D: `\u202D`, 0x202E: `\u202E`,
		0x2066: `\u2066`, 0x2067: `\u2067`, 0x2068: `\u2068`, 0x2069: `\u2069`,
	}
	for _, r := range []rune{
		0x2029, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x202F,
		0x2065, 0x2066, 0x2067, 0x2068, 0x2069, 0x206A,
		0x200E, 0x200F, 0x061C, 'a', 0x05D0,
	} {
		in := "x" + string(r) + "y"
		wantPlain, wantJSON := in, in
		if escape, control := shown[r]; control {
			wantPlain, wantJSON = "x\uFFFDy", "x"+escape+"y"
		}
		if got := displaytext.Plain(in); got != wantPlain {
			t.Errorf("Plain(%+q) = %+q, want %+q", in, got, wantPlain)
		}
		if got := displaytext.JSON(in); got != wantJSON {
			t.Errorf("JSON(%+q) = %+q, want %+q", in, got, wantJSON)
		}
	}
}

func TestJSON_DecodesToTheSameValue(t *testing.T) {
	t.Parallel()

	const encoded = "{\"payee\":\"a\u202Eb\\\\u202E\"}"
	var before, after map[string]string
	if err := json.Unmarshal([]byte(encoded), &before); err != nil {
		t.Fatalf("decode input: %v", err)
	}
	if err := json.Unmarshal([]byte(displaytext.JSON(encoded)), &after); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Errorf("decoded %+q, want %+q", after, before)
	}
}

func TestMembers_CopiesEveryMember(t *testing.T) {
	t.Parallel()

	in := map[string]any{
		"payee\u202E": "first",
		"payee\u202D": "second",
		"payee\uFFFD": "third",
		"nested":      map[string]any{"list": []any{"a\u2066b", json.Number("1"), true, nil}},
	}
	want := map[string]any{
		"payee\uFFFD":             "third",
		"payee\uFFFD\uFFFD":       "second",
		"payee\uFFFD\uFFFD\uFFFD": "first",
		"nested":                  map[string]any{"list": []any{"a\uFFFDb", json.Number("1"), true, nil}},
	}
	if got := displaytext.Members(in); !reflect.DeepEqual(got, want) {
		t.Errorf("Members = %+q, want %+q", got, want)
	}
	if in["payee\u202E"] != "first" || in["nested"].(map[string]any)["list"].([]any)[0] != "a\u2066b" {
		t.Errorf("Members changed its input: %+q", in)
	}
}

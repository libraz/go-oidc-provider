package clientauth

import (
	"os"
	"regexp"
	"slices"
	"testing"
)

// TestCredentialSingleValuedParams_MatchesFormReads compares the list of
// parameters a request may not repeat with those the parser reads. One that is
// read and not listed resolves to one of its occurrences instead of being
// refused, on every endpoint that authenticates a client.
func TestCredentialSingleValuedParams_MatchesFormReads(t *testing.T) {
	t.Parallel()

	src, err := os.ReadFile("parse.go")
	if err != nil {
		t.Fatalf("read the parser: %v", err)
	}
	matches := regexp.MustCompile(`\bform\.Get\("([^"]+)"\)`).FindAllSubmatch(src, -1)
	read := make([]string, 0, len(matches))
	for _, m := range matches {
		read = append(read, string(m[1]))
	}
	listed := slices.Sorted(slices.Values(credentialSingleValuedParams))
	slices.Sort(read)
	if !slices.Equal(read, listed) {
		t.Errorf("the parser reads %v, credentialSingleValuedParams lists %v", read, listed)
	}
}

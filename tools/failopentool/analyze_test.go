package main

import (
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// fixtureStoreMethods are the storage-read names the fixtures below
// call; [loadStoreMethods]'s own derivation from the real op/store
// interfaces is covered separately in storemethods_test.go.
var fixtureStoreMethods = map[string]bool{"Get": true, "Find": true, "List": true}

// analyze parses one source body and runs the check over it.
func analyze(t *testing.T, src string) []Finding {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return Analyze(newSource("internal/x/x.go", fset, f), newReads(fixtureStoreMethods))
}

// callees reduces findings to the storage calls they name.
func callees(findings []Finding) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.Callee)
	}
	return out
}

// wantCallees asserts the findings name exactly the expected calls.
func wantCallees(t *testing.T, findings []Finding, want ...string) {
	t.Helper()
	got := callees(findings)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("findings = %v; want %v", got, want)
	}
}

// TestAnalyze_ReportsAStoreFaultAnsweredAsAbsence is the shape the gate
// exists for: a lookup that could not reach the backend is reported to
// the caller as a record that is not there.
func TestAnalyze_ReportsAStoreFaultAnsweredAsAbsence(t *testing.T) {
	t.Parallel()
	got := analyze(t, `package x

func resolve(deps D, id string) (*Session, bool) {
	s, err := deps.Sessions.Find(ctx, id)
	if err != nil {
		return nil, false
	}
	return s, true
}
`)
	wantCallees(t, got, "Sessions.Find")
}

// TestAnalyze_AcceptsAPropagatedError leaves alone the branch that hands
// the failure to the caller, which is the correct handling and by far
// the common one.
func TestAnalyze_AcceptsAPropagatedError(t *testing.T) {
	t.Parallel()
	wantCallees(t, analyze(t, `package x

func resolve(deps D, id string) (*Session, error) {
	s, err := deps.Sessions.Find(ctx, id)
	if err != nil {
		return nil, err
	}
	return s, nil
}
`))
}

// TestAnalyze_AcceptsAClassifiedError is the pattern the fixed sites
// now use: the branch separates "no such record" from "the backend did
// not answer" before deciding.
func TestAnalyze_AcceptsAClassifiedError(t *testing.T) {
	t.Parallel()
	wantCallees(t, analyze(t, `package x

func resolve(deps D, id string) (*Session, bool) {
	s, err := deps.Sessions.Find(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, false
		}
		panic(err)
	}
	return s, true
}
`))
}

// TestAnalyze_AcceptsALoggedError covers the other correct shape: the
// wire answer stays uniform, and the failure is still observable.
func TestAnalyze_AcceptsALoggedError(t *testing.T) {
	t.Parallel()
	wantCallees(t, analyze(t, `package x

func resolve(deps D, id string) (*Session, bool) {
	s, err := deps.Sessions.Find(ctx, id)
	if err != nil {
		deps.audit().Emit(ctx, Event{Err: err})
		return nil, false
	}
	return s, true
}
`))
}

// TestAnalyze_ReadsTheIfInitialiser covers the other way the call and
// the test are written together.
func TestAnalyze_ReadsTheIfInitialiser(t *testing.T) {
	t.Parallel()
	got := analyze(t, `package x

func has(deps D, id string) bool {
	if _, err := deps.Grants.Get(ctx, id); err != nil {
		return false
	}
	return true
}
`)
	wantCallees(t, got, "Grants.Get")
}

// TestAnalyze_IgnoresANonStoreCall keeps the gate off the enormous
// population of ordinary error handling. A parse failure answered with
// a zero value is a different question from a storage failure answered
// as absence.
func TestAnalyze_IgnoresANonStoreCall(t *testing.T) {
	t.Parallel()
	wantCallees(t, analyze(t, `package x

func parse(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	return n, true
}
`))
}

// TestAnalyze_IgnoresABranchThatDoesNotAnswer keeps the gate to
// fabricated negatives. A branch that panics or continues has not told
// the caller the record is absent.
func TestAnalyze_IgnoresABranchThatDoesNotAnswer(t *testing.T) {
	t.Parallel()
	wantCallees(t, analyze(t, `package x

func warm(deps D, ids []string) {
	for _, id := range ids {
		s, err := deps.Sessions.Find(ctx, id)
		if err != nil {
			continue
		}
		use(s)
	}
}
`))
}

// TestAnalyze_ReportsALiteralAssignmentThatFallsThrough covers the
// shape the doc comment on [answers] names alongside a
// return: a branch that sets a "not found" flag to a fabricated
// negative and lets the caller read it after the if-statement, rather
// than returning from inside it.
func TestAnalyze_ReportsALiteralAssignmentThatFallsThrough(t *testing.T) {
	t.Parallel()
	got := analyze(t, `package x

func resolve(deps D, id string) bool {
	found := true
	s, err := deps.Sessions.Find(ctx, id)
	if err != nil {
		found = false
	}
	return found && use(s)
}
`)
	wantCallees(t, got, "Sessions.Find")
}

// TestAnalyze_IgnoresALocalDeclarationInTheBranch keeps the
// literal-assignment check to a flag the caller can still read: a `:=`
// declares a variable scoped to the if-block itself, so nothing after
// the statement can observe it.
func TestAnalyze_IgnoresALocalDeclarationInTheBranch(t *testing.T) {
	t.Parallel()
	wantCallees(t, analyze(t, `package x

func resolve(deps D, id string) *Session {
	s, err := deps.Sessions.Find(ctx, id)
	if err != nil {
		unused := false
		_ = unused
	}
	return s
}
`))
}

// TestAnalyze_ReportsABareReturn covers the void shape: the caller is
// told nothing happened, which reads as "there was nothing to do".
func TestAnalyze_ReportsABareReturn(t *testing.T) {
	t.Parallel()
	got := analyze(t, `package x

func cascade(deps D, id string) {
	grants, err := deps.Grants.List(ctx, id)
	if err != nil {
		return
	}
	revoke(grants)
}
`)
	wantCallees(t, got, "Grants.List")
}

// TestAnalyze_ReportsAnEmptyCompositeReturn covers the shape the
// introspection endpoint used: an empty record standing in for "no such
// token".
func TestAnalyze_ReportsAnEmptyCompositeReturn(t *testing.T) {
	t.Parallel()
	got := analyze(t, `package x

func introspect(deps D, tok string) (response, bool) {
	rec, err := deps.AccessTokens.Find(ctx, tok)
	if err != nil {
		return response{}, false
	}
	return build(rec), true
}
`)
	wantCallees(t, got, "AccessTokens.Find")
}

// TestAnalyze_MatchesTheErrorTheBranchTests stops a false positive
// where a store call is followed by an unrelated error check.
func TestAnalyze_MatchesTheErrorTheBranchTests(t *testing.T) {
	t.Parallel()
	wantCallees(t, analyze(t, `package x

func resolve(deps D, id string) (*Session, error) {
	s, storeErr := deps.Sessions.Find(ctx, id)
	if otherErr != nil {
		return nil, nil
	}
	return s, storeErr
}
`))
}

// TestLoadAllowlist_RejectsARowWithoutAReason keeps an exception from
// being added without an argument for it.
func TestLoadAllowlist_RejectsARowWithoutAReason(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := dir + "/failopen.txt"
	if err := writeFile(path, "internal/x/x.go:has:Sessions.Find\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := loadAllowlist(path); err == nil {
		t.Fatal("loadAllowlist accepted a row with no reason")
	}
}

// TestLoadAllowlist_AcceptsAJustifiedRow keeps the escape hatch usable.
func TestLoadAllowlist_AcceptsAJustifiedRow(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := dir + "/failopen.txt"
	if err := writeFile(path, "# comment\n\ninternal/x/x.go:has:Sessions.Find\tThe caller cannot act on the difference.\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := loadAllowlist(path)
	if err != nil {
		t.Fatalf("loadAllowlist: %v", err)
	}
	if !got.Allows("internal/x/x.go:has:Sessions.Find") {
		t.Errorf("allowlist = %v, want the justified row", got.Rows)
	}
}

// TestAllowlist_StaleRowIsReported keeps a row from silently outliving
// the branch it once excused: a row [keep] never consults this run is
// reported instead of counted as coverage.
func TestAllowlist_StaleRowIsReported(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := dir + "/failopen.txt"
	if err := writeFile(path, "internal/x/x.go:gone:Sessions.Find\tThe branch was fixed; nothing matches the row.\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	allowed, err := loadAllowlist(path)
	if err != nil {
		t.Fatalf("loadAllowlist: %v", err)
	}
	if got := keep(nil, allowed); len(got) != 0 {
		t.Fatalf("keep() = %v, want none", got)
	}
	if got := allowed.Unused(); len(got) != 1 || got[0] != "internal/x/x.go:gone:Sessions.Find" {
		t.Fatalf("Unused() = %v, want [internal/x/x.go:gone:Sessions.Find]", got)
	}
}

// TestAllowlist_ConsultedRowIsNotStale keeps a row that actually
// matched a finding this run out of the stale report.
func TestAllowlist_ConsultedRowIsNotStale(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := dir + "/failopen.txt"
	if err := writeFile(path, "internal/x/x.go:has:Sessions.Find\tThe caller cannot act on the difference.\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	allowed, err := loadAllowlist(path)
	if err != nil {
		t.Fatalf("loadAllowlist: %v", err)
	}
	findings := []Finding{{File: "internal/x/x.go", Line: 12, Func: "has", Callee: "Sessions.Find"}}
	if got := keep(findings, allowed); len(got) != 0 {
		t.Fatalf("keep() = %v, want the allowlisted finding dropped", got)
	}
	if got := allowed.Unused(); len(got) != 0 {
		t.Fatalf("Unused() = %v, want none", got)
	}
}

// TestAllowlist_ARowExcusesOneFinding keeps a second loss of the same error in
// the same function from hiding behind the row of the first.
func TestAllowlist_ARowExcusesOneFinding(t *testing.T) {
	t.Parallel()
	const key = "internal/x/x.go:Store.has:Rows.Find"
	path := t.TempDir() + "/failopen.txt"
	if err := writeFile(path, key+"\tThe caller cannot act on the difference.\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	allowed, err := loadAllowlist(path)
	if err != nil {
		t.Fatalf("loadAllowlist: %v", err)
	}
	got := keep(analyze(t, `package x

func (s *Store) has(d D, a, b string) bool {
	_, _ = d.Rows.Find(ctx, a)
	func() { _, _ = d.Rows.Find(ctx, b) }()
	return true
}
`), allowed)
	if len(got) != 1 || got[0].Line != 5 || !strings.Contains(got[0].Detail, key+"#2") {
		t.Fatalf("keep() = %v, want the second call only, with its own key", got)
	}
}

// writeFile is a thin os.WriteFile wrapper the tests use to build
// allowlist fixtures.
func writeFile(path, body string) error {
	return os.WriteFile(path, []byte(body), 0o600)
}

package main

import (
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// analyzeAll parses the files of a tree, by path, follows their helpers and
// runs the check over each.
func analyzeAll(t *testing.T, files map[string]string) []Finding {
	t.Helper()
	fset := token.NewFileSet()
	sources := make([]source, 0, len(files))
	for rel, body := range files {
		f, err := parser.ParseFile(fset, rel, body, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		sources = append(sources, newSource(rel, fset, f))
	}
	known := newReads(fixtureStoreMethods)
	known.addHelpers(sources)
	out := make([]Finding, 0, len(sources))
	for _, src := range sources {
		out = append(out, Analyze(src, known)...)
	}
	return out
}

// TestHelpers_FollowTheErrorOfARead runs a caller that answers false to the
// error of load, over the ways load can come by that error.
func TestHelpers_FollowTheErrorOfARead(t *testing.T) {
	t.Parallel()

	const caller = `
func has(d D, id string) bool {
	if _, err := load(ctx, d, id); err != nil {
		return false
	}
	return true
}
`
	for name, tc := range map[string]struct {
		load     string
		reported bool
	}{
		"returned call": {`func load(ctx C, d D, id string) (*R, error) { return d.Rows.Find(ctx, id) }`, true},
		"unchanged": {`func load(ctx C, d D, id string) (*R, error) {
	r, err := d.Rows.Find(ctx, id)
	if err != nil {
		return nil, err
	}
	return r, nil
}`, true},
		"wrapped": {`func load(ctx C, d D, id string) (*R, error) {
	r, err := d.Rows.Find(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	return r, nil
}`, true},
		"named result": {`func load(ctx C, d D, id string) (r *R, err error) {
	r, err = d.Rows.Find(ctx, id)
	return
}`, true},
		"absence split off, the rest returned": {`func load(ctx C, d D, id string) (*R, error) {
	r, err := d.Rows.Find(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return r, err
}`, true},
		"two levels deep": {`func load(ctx C, d D, id string) (*R, error) { return d.middle(ctx, id) }

func (d D) middle(ctx C, id string) (*R, error) {
	r, err := d.Rows.Find(ctx, id)
	if err != nil {
		return nil, err
	}
	return r, nil
}`, true},
		"classified into errors of its own": {`func load(ctx C, d D, id string) (*R, error) {
	r, err := d.Rows.Find(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errAbsent
	}
	if err != nil {
		d.audit(err)
		return nil, errUnavailable
	}
	return r, nil
}`, false},
		"the variable holds another error by then": {`func load(ctx C, d D, id string) (*R, error) {
	r, err := d.Rows.Find(ctx, id)
	if err != nil {
		d.audit(err)
		return nil, errUnavailable
	}
	n, err := strconv.Atoi(r.N)
	if err != nil {
		return nil, err
	}
	return use(r, n), nil
}`, false},
		"callback of a transaction": {`func load(ctx C, d D, id string) (r *R, err error) {
	err = d.inTx(ctx, func(tx Tx) error {
		r, err = tx.Rows.Find(ctx, id)
		return err
	})
	return r, err
}`, true},
		"local closure": {`func load(ctx C, d D, id string) (*R, error) {
	find := func(key string) (*R, error) { return d.Rows.Find(ctx, key) }
	return find(id)
}`, true},
		"closure that keeps the error": {`func load(ctx C, d D, id string) (*R, error) {
	var r *R
	return r, d.inTx(ctx, func(tx Tx) error {
		_, err := tx.Rows.Find(ctx, id)
		d.audit(err)
		return errUnavailable
	})
}`, false},
		"no read": {`func load(ctx C, d D, id string) (*R, error) { return parse(id) }`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var want []string
			if tc.reported {
				want = []string{"load"}
			}
			wantCallees(t, analyzeAll(t, map[string]string{
				"internal/x/x.go": "package x\n\n" + tc.load + "\n" + caller,
			}), want...)
		})
	}
}

// TestHelpers_ResolveAcrossPackages covers a function named through its
// import, renamed or not, and internal/lookup, whose exported functions count
// whatever their body does.
func TestHelpers_ResolveAcrossPackages(t *testing.T) {
	t.Parallel()

	tree := func(imports, call string) map[string]string {
		return map[string]string{
			"internal/lookup/lookup.go": `package lookup

func Verify(rec *R, key string) error { return errForeign }

func Filter(recs []*R, key string) []*R { return recs }
`,
			"internal/rows/rows.go": `package rows

func Load(ctx C, s S, id string) (*R, error) { return s.Find(ctx, id) }
`,
			"internal/x/x.go": "package x\n\nimport " + imports + `

func has(rec *R, id string) bool {
	if ` + call + `; err != nil {
		return false
	}
	return true
}
`,
		}
	}
	for name, tc := range map[string]struct {
		imports, call string
		want          []string
	}{
		"lookup":          {`"` + modulePath + `internal/lookup"`, `err := lookup.Verify(rec, id)`, []string{"lookup.Verify"}},
		"generic call":    {`"` + modulePath + `internal/lookup"`, `err := lookup.Verify[R](rec, id)`, []string{"lookup.Verify"}},
		"renamed":         {`r "` + modulePath + `internal/rows"`, `_, err := r.Load(ctx, s, id)`, []string{"r.Load"}},
		"another package": {`"example.test/rows"`, `_, err := rows.Load(ctx, s, id)`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantCallees(t, analyzeAll(t, tree(tc.imports, tc.call)), tc.want...)
		})
	}
}

// TestHelpers_MatchAMethodByItsShape covers the methods, whose receiver the
// gate cannot resolve: the counts of arguments and results stand in for it, and
// an unexported name counts in its own package only.
func TestHelpers_MatchAMethodByItsShape(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		call string
		want []string
	}{
		"same shape":        {`_, err := v.Check(ctx, id)`, []string{"v.Check"}},
		"fewer arguments":   {`_, err := v.Check(id)`, nil},
		"fewer results":     {`err := v.Check(ctx, id)`, nil},
		"variadic, none":    {`_, err := v.Any(ctx)`, []string{"v.Any"}},
		"variadic, two":     {`_, err := v.Any(ctx, id, id)`, []string{"v.Any"}},
		"another's private": {`_, err := v.check(ctx, id)`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantCallees(t, analyzeAll(t, map[string]string{
				"internal/rows/rows.go": `package rows

func (s S) Check(ctx C, id string) (*R, error) { return s.rows.Find(ctx, id) }

func (s S) check(ctx C, id string) (*R, error) { return s.rows.Find(ctx, id) }

func (s S) Any(ctx C, ids ...string) (*R, error) { return s.rows.Find(ctx, ids[0]) }
`,
				"internal/x/x.go": `package x

func has(v V, id string) bool {
	if ` + tc.call + `; err != nil {
		return false
	}
	return true
}
`,
			}), tc.want...)
		})
	}
}

// TestRun_RefusesATreeWithoutHelpers keeps a search that finds nothing from
// passing as a clean tree.
func TestRun_RefusesATreeWithoutHelpers(t *testing.T) {
	t.Parallel()

	var methods strings.Builder
	for i := range minStoreMethods {
		fmt.Fprintf(&methods, "\tRead%d(id string) (*R, error)\n", i)
	}
	root := writeStoreDir(t, map[string]string{"rows.go": "package store\n\ntype Rows interface {\n" + methods.String() + "}\n"})
	for _, dir := range []string{"api", "internal/x"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	if err := writeFile(filepath.Join(root, allowlistPath), "# none\n"); err != nil {
		t.Fatalf("write the allowlist: %v", err)
	}
	for i := range minFiles {
		if err := writeFile(filepath.Join(root, "internal", "x", fmt.Sprintf("x%d.go", i)), "package x\n"); err != nil {
			t.Fatalf("write a library file: %v", err)
		}
	}
	if err := run(root); err == nil || !strings.Contains(err.Error(), "the helper search is broken") {
		t.Fatalf("run = %v, want a refusal of the tree without helpers", err)
	}
}

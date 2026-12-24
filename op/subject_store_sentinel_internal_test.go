package op

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/subject"
)

// generatorFailure is an error type of an embedder.
type generatorFailure struct{ table string }

func (e *generatorFailure) Error() string { return "read " + e.table }

type erringGenerator struct{ err error }

func (g erringGenerator) Generate(context.Context, SubjectGeneratorInput) (Subject, error) {
	return "", g.err
}

func errNames(spec *ast.ValueSpec) []string {
	var out []string
	for _, name := range spec.Names {
		if strings.HasPrefix(name.Name, "Err") {
			out = append(out, name.Name)
		}
	}
	return out
}

// declaredStoreSentinels returns the names of the Err variables of op/store.
func declaredStoreSentinels(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("store/*.go")
	if err != nil {
		t.Fatalf("Glob: %v", err)
	}
	var names []string
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatalf("ParseFile: %v", err)
		}
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR {
				continue
			}
			for _, spec := range gen.Specs {
				if value, ok := spec.(*ast.ValueSpec); ok {
					names = append(names, errNames(value)...)
				}
			}
		}
	}
	slices.Sort(names)
	return names
}

// TestBuildSubjectProjector_HidesStoreSentinels hands on the error of a store
// the generator reads. A caller that knows its own record exists must not read
// the error as "no such record", and every other identity of it stays.
func TestBuildSubjectProjector_HidesStoreSentinels(t *testing.T) {
	t.Parallel()

	sentinels := map[string]error{
		"ErrNotFound":                      store.ErrNotFound,
		"ErrAlreadyExists":                 store.ErrAlreadyExists,
		"ErrAlreadyConsumed":               store.ErrAlreadyConsumed,
		"ErrConflict":                      store.ErrConflict,
		"ErrTxRequired":                    store.ErrTxRequired,
		"ErrPasswordHashUpdateUnsupported": store.ErrPasswordHashUpdateUnsupported,
	}
	if got := slices.Sorted(maps.Keys(sentinels)); !slices.Equal(got, declaredStoreSentinels(t)) {
		t.Fatalf("op/store declares %v, this test covers %v", declaredStoreSentinels(t), got)
	}
	project := func(err error) error {
		_, got := buildSubjectProjector(&config{subjectGenerator: erringGenerator{err}})(t.Context(), "user-1", &store.Client{ID: "rp"})
		return got
	}
	for name, sentinel := range sentinels {
		own := &generatorFailure{table: "sectors"}
		for shape, err := range map[string]error{
			"bare":    sentinel,
			"wrapped": fmt.Errorf("sector lookup: %w", sentinel),
			"joined":  errors.Join(own, context.Canceled, fmt.Errorf("%w: %w", subject.ErrSectorUnresolved, sentinel)),
		} {
			got := project(err)
			if got == nil || errors.Is(got, sentinel) {
				t.Errorf("%s %s: the projector answers %v, which matches the sentinel", shape, name, got)
				continue
			}
			if errors.Is(fmt.Errorf("project: %w", got), sentinel) {
				t.Errorf("%s %s: the sentinel is reachable through a wrapper", shape, name)
			}
			if !strings.Contains(got.Error(), err.Error()) {
				t.Errorf("%s %s: text = %q, want %q in it", shape, name, got, err)
			}
			if shape != "joined" {
				continue
			}
			var typed *generatorFailure
			if !errors.As(got, &typed) || typed != own {
				t.Errorf("%s: the generator's own error type is lost", name)
			}
			for _, want := range []error{context.Canceled, subject.ErrSectorUnresolved, ErrPairwiseSectorUnresolved} {
				if !errors.Is(got, want) {
					t.Errorf("%s: %v no longer matches", name, want)
				}
			}
		}
	}
	if plain := errors.New("sector registry unavailable"); project(plain) != plain { //nolint:errorlint // identity is what is checked.
		t.Error("an error of the generator's own is not returned verbatim")
	}
}

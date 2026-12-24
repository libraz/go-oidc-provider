package contract //nolint:testpackage // reads the unexported interface registry it exists to check.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// storePackageDir is the directory holding the interface declarations
// the registry mirrors. The harness lives one level below it.
const storePackageDir = ".."

// TestStoreInterfaceRegistryIsComplete pins allStoreInterfaces against
// the declarations it claims to mirror.
//
// The registry is what makes the single-winner surface derived: the scan
// walks it, so an interface missing from it has its conditional writes
// excused without anyone noticing. Reading the declarations out of the
// package source is the only check that cannot itself go stale — a
// hand-kept list of "interfaces we remembered" would reproduce exactly
// the failure mode the derivation exists to remove.
func TestStoreInterfaceRegistryIsComplete(t *testing.T) {
	t.Parallel()

	declared := declaredStoreInterfaces(t)
	registered := make([]string, 0, len(allStoreInterfaces))
	for _, iface := range allStoreInterfaces {
		if iface.Kind() != reflect.Interface {
			t.Fatalf("allStoreInterfaces holds %s, which is not an interface type", iface)
		}
		registered = append(registered, iface.Name())
	}
	slices.Sort(registered)

	for _, name := range declared {
		if !slices.Contains(registered, name) {
			t.Errorf("store.%s is declared but missing from allStoreInterfaces: its conditional writes "+
				"are excluded from the single-winner surface, so a backend may implement them "+
				"non-atomically and still pass the suite", name)
		}
	}
	for _, name := range registered {
		if !slices.Contains(declared, name) {
			t.Errorf("allStoreInterfaces names store.%s, which the package no longer declares", name)
		}
	}
}

// TestSingleWinnerCoverage checks that every method of the concurrency
// surface has a case that races it, and that every case the coverage map
// names is one a shipped entry point actually runs.
//
// The sequential cases pin these rules as one caller sees them, and every
// read-decide-write implementation passes them, so a method without a
// racing case is a rule the suite states and never tests. A map entry
// naming a case that was renamed or dropped is the same gap with a label
// on it.
func TestSingleWinnerCoverage(t *testing.T) {
	t.Parallel()

	for _, ref := range atomicWrites {
		if !declaresMethod(ref) {
			t.Errorf("atomicWrites names %s, which no registered interface declares", ref)
		}
	}
	surface := singleWinnerSurface()
	assertCovers(t, "single-winner surface", surface, singleWinnerCases)

	tables := harnessCaseTables()
	for ref, path := range singleWinnerCases {
		if !slices.Contains(surface, ref) {
			t.Errorf("singleWinnerCases maps %s, which is not on the single-winner surface", ref)
		}
		group, name, ok := strings.Cut(path, "/")
		if !ok || !slices.Contains(tables[group], name) {
			t.Errorf("singleWinnerCases maps %s to %q, which no case table runs: the method "+
				"reads as covered while nothing races it", ref, path)
		}
	}
}

// harnessCaseTables reports the case names each shipped entry point
// runs, keyed by the path segment a [singleWinnerCases] value starts
// with: a [Run] group name, or the Run* function of a standalone
// substore.
func harnessCaseTables() map[string][]string {
	tables := map[string][]string{
		"RunAuthnLockouts": factorCaseNames(authnLockoutCases),
		"RunEmailOTPs":     factorCaseNames(emailOTPCases),
		"RunPasskeys":      factorCaseNames(passkeyCases),
		"RunRecoveryCodes": factorCaseNames(recoveryCases),
		"RunSSF":           factorCaseNames(allSSFCases()),
		"RunTOTPs":         factorCaseNames(totpCases),
	}
	for _, g := range runGroups {
		names := make([]string, 0, len(g.cases))
		for _, c := range g.cases {
			names = append(names, c.name)
		}
		tables[g.name] = names
	}
	return tables
}

func factorCaseNames[B any](cases []factorCase[B]) []string {
	names := make([]string, 0, len(cases))
	for _, c := range cases {
		names = append(names, c.name)
	}
	return names
}

// declaresMethod reports whether the registered interface ref names
// declares ref's method.
func declaresMethod(ref methodRef) bool {
	for _, iface := range allStoreInterfaces {
		if iface.Name() == ref.iface {
			_, ok := iface.MethodByName(ref.method)
			return ok
		}
	}
	return false
}

// declaredStoreInterfaces reports every exported interface type the
// store package declares, read from its source.
func declaredStoreInterfaces(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(storePackageDir)
	if err != nil {
		t.Fatalf("read store package dir: %v", err)
	}
	fset := token.NewFileSet()
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(storePackageDir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		names = append(names, exportedInterfaceNames(file)...)
	}
	if len(names) < 45 {
		t.Fatalf("found %d interface declarations in the store package, want at least 45: the parse lost some", len(names))
	}
	slices.Sort(names)
	return names
}

func exportedInterfaceNames(file *ast.File) []string {
	var names []string
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || !ts.Name.IsExported() {
				continue
			}
			if _, ok := ts.Type.(*ast.InterfaceType); ok {
				names = append(names, ts.Name.Name)
			}
		}
	}
	return names
}

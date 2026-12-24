package hygiene_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/i18n"
)

// Every string the library hands a renderer as an i18n key — the
// [interaction.FieldSpec.Label] of a form field, the [interaction.Prompt.Type]
// a screen is titled by — is resolved against the locale catalogue at
// render time, and there is no compiler edge between the two. A key with
// no catalogue entry does not fail: it renders as itself, so the user is
// shown "chooser.session_id" as the label of the field they are being
// asked to fill in.
//
// Enumerating those keys in a table here would reproduce the same drift
// one layer up, so the emission set is recovered from the AST. A factor
// that starts emitting a new label fails this test until the catalogue
// grows the entry, in every shipped locale.

// labelScanRoots are the trees whose emissions the catalogue must
// answer: the built-in factors and interactions, plus the op package's
// own login-flow compiler, which emits a captcha label of its own.
//
// op/interaction declares the types an embedder's own screens match on.
var labelScanRoots = []scanRoot{
	{path: "../../internal/authn", recurse: true},
	// Depth one only: op/testkit declares a prompt type that exists to
	// be driven by a test, not read by a user, and holding the shipped
	// catalogue responsible for it would put test scaffolding in a
	// production bundle.
	{path: "../../op", recurse: false},
	{path: "../../op/interaction", recurse: false},
}

// scanRoot is a tree to parse and whether to descend into it.
type scanRoot struct {
	path    string
	recurse bool
}

// keyReferenceRoots are the trees a catalogue entry may be reached
// from. The library trees are where a key is resolved at render time;
// examples/ is where a key the library ships for embedders to override
// is demonstrated. A key named by neither is reachable from nothing.
var keyReferenceRoots = []scanRoot{
	{path: "../../internal", recurse: true},
	{path: "../../op", recurse: true},
	{path: "../../examples", recurse: true},
}

// emissions is the key set recovered from the library's own source.
type emissions struct {
	// labels are the strings passed as FieldSpec.Label.
	labels []string
	// promptTypes are the strings used as Prompt.Type, as literals or
	// through a constant, and the PromptType constants in the scan roots.
	promptTypes []string
	// unresolved are the Prompt.Type values that are neither.
	unresolved []string
}

// TestInteractionKeysResolveInEveryShippedLocale is the forward
// direction: everything the library emits must have an entry, in every
// bundle the library ships. A missing entry in one locale is worse than
// a missing entry in all of them, because it only surfaces for the users
// who selected that locale.
func TestInteractionKeysResolveInEveryShippedLocale(t *testing.T) {
	t.Parallel()

	emitted := scanEmissions(t)
	if len(emitted.labels) < 9 || len(emitted.promptTypes) < 10 {
		t.Fatalf("the source scan found %d labels and %d prompt types, want at least 9 and 10; the scan is broken, not the catalogue",
			len(emitted.labels), len(emitted.promptTypes))
	}

	for _, pos := range emitted.unresolved {
		t.Errorf("%s: this Prompt.Type is no constant the scan can read, so no catalogue entry is checked for it", pos)
	}

	bundles, err := i18n.DefaultBundles()
	if err != nil {
		t.Fatalf("i18n.DefaultBundles: %v", err)
	}
	if len(bundles) < 2 {
		t.Fatalf("only %d shipped bundle(s); the cross-locale check needs the full seed set", len(bundles))
	}

	for _, bundle := range bundles {
		for _, key := range emitted.labels {
			if value, ok := bundle.Get(key, nil); !ok || value == "" {
				t.Errorf("locale %q has no entry for FieldSpec.Label %q: the field renders with the raw key as its label",
					bundle.Tag(), key)
			}
		}
		for _, key := range emitted.promptTypes {
			if value, ok := bundle.Get(key, nil); !ok || value == "" {
				t.Errorf("locale %q has no entry for Prompt.Type %q: the screen is titled with the raw prompt identifier",
					bundle.Tag(), key)
			}
		}
	}
}

// TestInteractionCatalogueKeysAreReachable is the whole reverse
// direction: no seed-catalogue entry may be unreachable from every
// shipped source. A dead entry is worse than a missing one, because its
// presence reads as coverage — the bundle looks like it answers a
// screen it will never be consulted for, and the screen it was written
// for renders hardcoded English or the raw key instead. That is exactly
// how a translated logout page shipped as an English one.
//
// Reachable means the key is named as a string literal somewhere in the
// tree: by the library, which resolves it at render time, or by a
// shipped example, which demonstrates overriding it. Both are derived
// by scanning, so there is no exemption list to fall out of date.
func TestInteractionCatalogueKeysAreReachable(t *testing.T) {
	t.Parallel()

	referenced := referencedStringLiterals(t)
	emitted := scanEmissions(t)
	keys := seedCatalogueKeys(t)
	if len(keys) < 49 {
		t.Fatalf("the seed catalogues yielded %d keys, want at least 49; the scan is broken, not the catalogue", len(keys))
	}

	for _, key := range keys {
		if referenced[key] || slices.Contains(emitted.labels, key) || slices.Contains(emitted.promptTypes, key) {
			continue
		}
		t.Errorf("the seed catalogue carries %q but nothing in the tree names it: "+
			"no library render path resolves it and no example overrides it, so the surface it "+
			"describes is either unlocalized or gone", key)
	}
}

// referencedStringLiterals returns every string literal appearing in
// non-test Go source under [keyReferenceRoots]. Scanning literals
// rather than call sites keeps the check independent of how a key
// reaches the resolver — a message lookup, a template data field, an
// embedder's override map in an example all count equally.
func referencedStringLiterals(tb testing.TB) map[string]bool {
	tb.Helper()
	out := map[string]bool{}
	for _, root := range keyReferenceRoots {
		for _, path := range goSources(tb, root) {
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				// Examples are separate modules under build tags; a file
				// this parser cannot read is not evidence about the
				// catalogue, so skip rather than fail.
				continue
			}
			ast.Inspect(file, func(n ast.Node) bool {
				if expr, ok := n.(ast.Expr); ok {
					if value, ok := literalString(expr); ok {
						out[value] = true
					}
				}
				return true
			})
		}
	}
	return out
}

// TestInteractionCatalogueHasNoUnreachableFieldKeys narrows the same
// question to the field keys, where the answer is sharper: a key that
// is an emitted prompt type followed by a further segment names a field
// under that screen, so some FieldSpec must emit exactly it. A rename
// on one side shows up here as a specific mismatch rather than as a
// generic "nothing names this".
func TestInteractionCatalogueHasNoUnreachableFieldKeys(t *testing.T) {
	t.Parallel()

	emitted := scanEmissions(t)
	bundles, err := i18n.DefaultBundles()
	if err != nil {
		t.Fatalf("i18n.DefaultBundles: %v", err)
	}

	checked := 0
	for _, bundle := range bundles {
		for _, key := range catalogueKeys(t, bundle) {
			owner, ok := promptTypeNamespace(key, emitted.promptTypes)
			if !ok {
				continue
			}
			checked++
			if !slices.Contains(emitted.labels, key) {
				t.Errorf("locale %q carries %q, a field under the %q screen that no FieldSpec emits: "+
					"either the label moved and this entry is dead, or the field is emitting a key the catalogue misspells",
					bundle.Tag(), key, owner)
			}
		}
	}
	if checked < 9 {
		t.Fatalf("%d catalogue keys fell under an emitted prompt type, want at least 9; the namespace match is broken, not the catalogue", checked)
	}
}

// promptTypeNamespace reports the emitted prompt type that owns key,
// when key names a field beneath one. The longest match wins so
// "auth.email_otp.send" is preferred over a hypothetical
// "auth.email_otp".
func promptTypeNamespace(key string, promptTypes []string) (string, bool) {
	best := ""
	for _, promptType := range promptTypes {
		if !strings.HasPrefix(key, promptType+".") {
			continue
		}
		if len(promptType) > len(best) {
			best = promptType
		}
	}
	return best, best != ""
}

// catalogueKeys returns every key the bundle carries, sorted so failure
// output is stable. Bundle exposes lookup rather than enumeration, so
// the key list is recovered by probing the union of both shipped
// catalogues' raw JSON.
func catalogueKeys(tb testing.TB, bundle *i18n.Bundle) []string {
	tb.Helper()
	keys := make([]string, 0, len(seedCatalogueKeys(tb)))
	for _, key := range seedCatalogueKeys(tb) {
		if _, ok := bundle.Get(key, nil); ok {
			keys = append(keys, key)
		}
	}
	return keys
}

// seedCatalogueKeys reads the key names straight out of the shipped
// JSON files. The bundles are the source of truth for values; the files
// are the only place the key list itself exists.
func seedCatalogueKeys(tb testing.TB) []string {
	tb.Helper()
	var keys []string
	root := filepath.Join("..", "..", "internal", "i18n", "embedded")
	entries, err := filepath.Glob(filepath.Join(root, "*.json"))
	if err != nil {
		tb.Fatalf("glob seed catalogues: %v", err)
	}
	if len(entries) == 0 {
		tb.Fatalf("no seed catalogues under %s; the path is wrong", root)
	}
	for _, path := range entries {
		for _, key := range jsonObjectKeys(tb, path) {
			if !slices.Contains(keys, key) {
				keys = append(keys, key)
			}
		}
	}
	sort.Strings(keys)
	return keys
}

// jsonObjectKeys returns the top-level member names of a JSON object
// file. The seed catalogues are flat dotted-key maps, so this is the
// whole key list.
func jsonObjectKeys(tb testing.TB, path string) []string {
	tb.Helper()
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		tb.Fatalf("read %s: %v", path, err)
	}
	var object map[string]string
	if err := json.Unmarshal(raw, &object); err != nil {
		tb.Fatalf("decode %s: %v", path, err)
	}
	out := make([]string, 0, len(object))
	for key := range object {
		out = append(out, key)
	}
	return out
}

// scanEmissions parses the library's non-test sources under
// [labelScanRoots] and recovers the label / prompt-type key sets.
func scanEmissions(tb testing.TB) emissions {
	tb.Helper()
	fset := token.NewFileSet()
	var files []*ast.File
	for _, root := range labelScanRoots {
		for _, path := range goSources(tb, root) {
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				tb.Fatalf("parse %s: %v", path, err)
			}
			files = append(files, file)
		}
	}
	return emissionsOf(fset, files)
}

// emissionsOf recovers the key sets from parsed sources.
func emissionsOf(fset *token.FileSet, files []*ast.File) emissions {
	var out emissions
	consts := map[string]string{}
	for _, file := range files {
		collectStringConsts(file, consts, &out)
	}
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			switch {
			case typeNameMentions(lit.Type, "FieldSpec"):
				collectFieldSpecLabels(lit, &out)
			case typeNameMentions(lit.Type, "Prompt"):
				value, found := fieldValue(lit, "Type")
				if !found {
					return true
				}
				if text, ok := constantString(value, file.Name.Name, consts); ok {
					out.promptTypes = addUnique(out.promptTypes, text)
				} else {
					out.unresolved = append(out.unresolved, fset.Position(value.Pos()).String())
				}
			}
			return true
		})
	}
	sort.Strings(out.labels)
	sort.Strings(out.promptTypes)
	return out
}

// constantString returns the text of expr, read in package pkg: a literal, or
// a constant in consts, which is keyed by package name and constant.
func constantString(expr ast.Expr, pkg string, consts map[string]string) (string, bool) {
	switch expr := expr.(type) {
	case *ast.Ident:
		value, ok := consts[pkg+"."+expr.Name]
		return value, ok
	case *ast.SelectorExpr:
		from, ok := expr.X.(*ast.Ident)
		if !ok {
			return "", false
		}
		value, ok := consts[from.Name+"."+expr.Sel.Name]
		return value, ok
	default:
		return literalString(expr)
	}
}

// TestEmissionScan_ReadsAPromptTypeThroughItsConstant feeds the scan each way
// a screen names its type.
func TestEmissionScan_ReadsAPromptTypeThroughItsConstant(t *testing.T) {
	t.Parallel()

	sources := map[string]string{
		"factor.go": `package factor
const kindName = "own.constant"
var a = &interaction.Prompt{Type: kindName}
var b = interaction.Prompt{Type: other.Kind}
var c = interaction.Prompt{Type: "literal"}
func f(kind string) interaction.Prompt { return interaction.Prompt{Type: kind} }`,
		"other.go": `package other
const Kind = "other.constant"
const PromptTypeUnused = "declared"`,
	}
	fset := token.NewFileSet()
	files := make([]*ast.File, 0, len(sources))
	for name, src := range sources {
		file, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		files = append(files, file)
	}
	got := emissionsOf(fset, files)
	if want := []string{"declared", "literal", "other.constant", "own.constant"}; !slices.Equal(got.promptTypes, want) {
		t.Errorf("prompt types = %v, want %v", got.promptTypes, want)
	}
	if len(got.unresolved) != 1 || !strings.HasPrefix(got.unresolved[0], "factor.go:6:") {
		t.Errorf("unresolved = %v, want the one on line 6 of factor.go", got.unresolved)
	}
}

// collectFieldSpecLabels reads Label off a FieldSpec literal and, when
// the literal is a []FieldSpec, off each of its elements. Slice
// elements carry no Type of their own, so the enclosing literal is the
// only place the type is written.
func collectFieldSpecLabels(lit *ast.CompositeLit, out *emissions) {
	if value, ok := stringField(lit, "Label"); ok {
		out.labels = addUnique(out.labels, value)
	}
	for _, element := range lit.Elts {
		nested, ok := element.(*ast.CompositeLit)
		if !ok {
			continue
		}
		if value, ok := stringField(nested, "Label"); ok {
			out.labels = addUnique(out.labels, value)
		}
	}
}

// collectStringConsts records the string constants of file in consts, and
// those named for a prompt type as emitted ones.
func collectStringConsts(file *ast.File, consts map[string]string, out *emissions) {
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			value, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range value.Names {
				if i >= len(value.Values) {
					continue
				}
				literal, ok := literalString(value.Values[i])
				if !ok {
					continue
				}
				consts[file.Name.Name+"."+name.Name] = literal
				if strings.Contains(name.Name, "PromptType") {
					out.promptTypes = addUnique(out.promptTypes, literal)
				}
			}
		}
	}
}

// typeNameMentions reports whether the composite literal's type
// expression names the given struct, with or without a package
// qualifier and through a slice element type.
func typeNameMentions(expr ast.Expr, name string) bool {
	switch typed := expr.(type) {
	case *ast.Ident:
		return typed.Name == name
	case *ast.SelectorExpr:
		return typed.Sel.Name == name
	case *ast.ArrayType:
		return typeNameMentions(typed.Elt, name)
	case *ast.StarExpr:
		return typeNameMentions(typed.X, name)
	default:
		return false
	}
}

// stringField returns the string literal assigned to the named field of
// a composite literal.
func stringField(lit *ast.CompositeLit, field string) (string, bool) {
	value, ok := fieldValue(lit, field)
	if !ok {
		return "", false
	}
	return literalString(value)
}

// fieldValue returns what a composite literal assigns to the named field.
func fieldValue(lit *ast.CompositeLit, field string) (ast.Expr, bool) {
	for _, element := range lit.Elts {
		kv, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok || key.Name != field {
			continue
		}
		return kv.Value, true
	}
	return nil, false
}

// literalString unquotes expr when it is an untagged string literal.
func literalString(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	value, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return value, true
}

// goSources lists the non-test .go files under root, descending into
// subdirectories only when the root asks for it.
func goSources(tb testing.TB, root scanRoot) []string {
	tb.Helper()
	var out []string
	err := filepath.WalkDir(root.path, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path != root.path && !root.recurse {
				return fs.SkipDir
			}
			return nil
		}
		name := entry.Name()
		if strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
			out = append(out, path)
		}
		return nil
	})
	if err != nil {
		tb.Fatalf("walk %s: %v", root.path, err)
	}
	if len(out) == 0 {
		tb.Fatalf("no Go sources under %s; the scan root is wrong", root.path)
	}
	return out
}

func addUnique(dst []string, value string) []string {
	if value == "" || slices.Contains(dst, value) {
		return dst
	}
	return append(dst, value)
}

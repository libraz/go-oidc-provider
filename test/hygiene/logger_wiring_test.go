package hygiene_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// loggerlessLiterals are the composite literals that leave the logger out on
// purpose, by file and type.
var loggerlessLiterals = map[string]string{
	"internal/clientencjwks/resolver.go: internal/rpjwks.Config": "only without Config.Fetcher, which op always sets",
	"internal/jar/jwks_fetcher.go: internal/rpjwks.Config":       "op replaces the fetcher by the shared one, which has a logger",
}

// TestLoggerReachesEveryComponent: a component built without its logger
// discards what it reports, so leaving the field out shows nowhere. Every
// struct literal in op and internal whose type has a *slog.Logger field for the
// caller to set has to set it, to nil if it must.
// A logger passed by a functional option, such as sector.WithLogger, is not
// held here.
func TestLoggerReachesEveryComponent(t *testing.T) {
	t.Parallel()

	files := parseLibrary(t)
	fields := map[string]string{} // package directory and type to its logger field
	for name, file := range files {
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range gen.Specs {
				if typ, ok := spec.(*ast.TypeSpec); ok {
					if field := loggerField(typ.Type); field != "" {
						fields[path.Dir(name)+"."+typ.Name.Name] = field
					}
				}
			}
		}
	}
	if len(fields) < 12 {
		t.Fatalf("found %d types with a logger field, the walk no longer reads the tree: %v", len(fields), fields)
	}

	built, excused := 0, map[string]bool{}
	for name, file := range files {
		imports := libraryImports(file)
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			typ := literalType(path.Dir(name), imports, lit.Type)
			field, ok := fields[typ]
			if !ok {
				return true
			}
			built++
			if literalFieldNames(lit)[field] {
				return true
			}
			site := name + ": " + typ
			if _, ok := loggerlessLiterals[site]; ok {
				excused[site] = true
				return true
			}
			t.Errorf("%s without %s: what it reports is discarded", site, field)
			return true
		})
	}
	if built < 18 {
		t.Errorf("found %d literals of these types, want at least 18", built)
	}
	for site := range loggerlessLiterals {
		if !excused[site] {
			t.Errorf("%s is excused and no longer there", site)
		}
	}
}

// parseLibrary parses the non-test files of op and internal that belong to the
// main module, by path relative to the repository.
func parseLibrary(t *testing.T) map[string]*ast.File {
	t.Helper()
	root := repoRoot(t)
	files := map[string]*ast.File{}
	for _, tree := range []string{"op", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, tree), func(name string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(root, name)
			if err != nil {
				return err
			}
			files[filepath.ToSlash(rel)], err = parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
			return err
		})
		if err != nil {
			t.Fatalf("parse %s: %v", tree, err)
		}
	}
	return files
}

// loggerField returns the exported *slog.Logger field of a struct type.
func loggerField(typ ast.Expr) string {
	structure, ok := typ.(*ast.StructType)
	if !ok {
		return ""
	}
	for _, field := range structure.Fields.List {
		pointer, ok := field.Type.(*ast.StarExpr)
		if !ok || len(field.Names) != 1 || !field.Names[0].IsExported() {
			continue
		}
		selector, ok := pointer.X.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != "Logger" {
			continue
		}
		if pkg, ok := selector.X.(*ast.Ident); ok && pkg.Name == "slog" {
			return field.Names[0].Name
		}
	}
	return ""
}

// libraryImports maps the name of each imported package of this module to its
// directory.
func libraryImports(file *ast.File) map[string]string {
	imports := map[string]string{}
	for _, spec := range file.Imports {
		full, err := strconv.Unquote(spec.Path.Value)
		dir, ok := strings.CutPrefix(full, modulePath)
		if err != nil || !ok {
			continue
		}
		name := path.Base(dir)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		imports[name] = dir
	}
	return imports
}

func literalType(dir string, imports map[string]string, typ ast.Expr) string {
	switch typ := typ.(type) {
	case *ast.Ident:
		return dir + "." + typ.Name
	case *ast.SelectorExpr:
		if pkg, ok := typ.X.(*ast.Ident); ok && imports[pkg.Name] != "" {
			return imports[pkg.Name] + "." + typ.Sel.Name
		}
	}
	return ""
}

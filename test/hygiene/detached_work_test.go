package hygiene_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const timexImport = "github.com/libraz/go-oidc-provider/internal/timex"

// ownContexts lists the files that start a context for work that detaches
// nothing, with that work.
var ownContexts = map[string]string{
	"internal/registrationendpoint/metadata_document.go": "the fetch of a sector document, bounded by its resolver",
}

// detachedScan holds what one package does with the context of its caller.
type detachedScan struct {
	detaches []string // calls of timex.Detach, DetachRecord and Linger
	roots    []string // calls of context.Background and context.TODO that no Track takes
}

// TestDetachedWork_KeepsTheCallersContext fails on a package that calls
// timex.Detach, or one of its forms, and also starts a context from nothing. The router puts
// into the request context what Provider.Shutdown waits for, so a section
// detached from any other context would run without being waited for. A context
// passed straight to Track of the Provider's timex.Detached is counted.
func TestDetachedWork_KeepsTheCallersContext(t *testing.T) {
	t.Parallel()

	root := repoRoot(t)
	packages := map[string]*detachedScan{}
	for _, dir := range []string{"internal", "op"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			scan := scanDetached(t, path, nil)
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			pkg := packages[filepath.Dir(rel)]
			if pkg == nil {
				pkg = &detachedScan{}
				packages[filepath.Dir(rel)] = pkg
			}
			pkg.detaches = append(pkg.detaches, scan.detaches...)
			if ownContexts[rel] == "" {
				pkg.roots = append(pkg.roots, scan.roots...)
			} else if len(scan.roots) == 0 || len(scan.detaches) != 0 {
				t.Errorf("%s is in ownContexts, so it must start a context and detach nothing", rel)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
	found := 0
	for name, pkg := range packages {
		if len(pkg.detaches) == 0 {
			continue
		}
		found += len(pkg.detaches)
		for _, at := range pkg.roots {
			t.Errorf("%s: %s calls timex.Detach (%s), so its contexts must come from its callers", at, name, pkg.detaches[0])
		}
	}
	if found < 15 {
		t.Errorf("found %d calls of timex.Detach; the scan lost some", found)
	}
}

// TestDetachedScan_SeesEveryForm runs the scan over a file with one of each.
func TestDetachedScan_SeesEveryForm(t *testing.T) {
	t.Parallel()

	scan := scanDetached(t, "sample.go", `package sample

import (
	stdctx "context"

	clock "`+timexImport+`"
)

func work() {
	ctx, end := clock.Detach(stdctx.Background(), clock.DetachTimeout)
	defer end()
	_, _, _ = ctx, stdctx.TODO(), provider.detached.Track(stdctx.Background())
	_, _ = clock.Linger(ctx, clock.SettleTimeout)
	_, _ = clock.DetachRecord(ctx)
}
`)
	if len(scan.detaches) != 3 || len(scan.roots) != 2 {
		t.Errorf("scan = %+v, want three sections and two contexts from nothing", scan)
	}
}

// scanDetached reads the file at path, or src in its place when it is set.
func scanDetached(t *testing.T, path string, src any) detachedScan {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	names := map[string]string{}
	for _, imp := range file.Imports {
		target, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			t.Fatalf("import in %s: %v", path, err)
		}
		name := target[strings.LastIndex(target, "/")+1:]
		if imp.Name != nil {
			name = imp.Name.Name
		}
		names[name] = target
	}
	var out detachedScan
	tracked := map[ast.Node]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && len(call.Args) == 1 {
			fun, isSel := call.Fun.(*ast.SelectorExpr)
			arg, isCall := call.Args[0].(*ast.CallExpr)
			if isSel && isCall && fun.Sel.Name == "Track" {
				tracked[arg.Fun] = true
			}
		}
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		at := fset.Position(sel.Pos()).String()
		switch names[pkg.Name] + "." + sel.Sel.Name {
		case timexImport + ".Detach", timexImport + ".DetachRecord", timexImport + ".Linger":
			out.detaches = append(out.detaches, at)
		case "context.Background", "context.TODO":
			if !tracked[sel] {
				out.roots = append(out.roots, at)
			}
		}
		return true
	})
	return out
}

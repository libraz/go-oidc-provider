package container_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	testcontainersPath = "github.com/testcontainers/testcontainers-go"
	requirePath        = "github.com/libraz/go-oidc-provider/internal/testutil/container"
)

// TestAdapterContainersGoThroughRequire fails when an adapter test starts a
// container without handing the error straight to Require, or skips on its
// own, which is how a test comes to skip silently in CI.
func TestAdapterContainersGoThroughRequire(t *testing.T) {
	t.Parallel()

	started := 0
	err := filepath.WalkDir("../../../op/storeadapter", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(name, "_test.go") {
			return err
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		starts, problems := checkStarts(fset, file)
		started += starts
		for _, problem := range problems {
			t.Error(problem)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the adapters: %v", err)
	}
	if started < 9 {
		t.Fatalf("found %d container starts, want at least 9; the check no longer matches", started)
	}
}

// checkStarts counts the container starts of file and describes each one
// whose error is not the argument of a Require in the next statement, each
// import that hides where a call goes, and each direct skip. A skip counts in
// every file, since a test can use a container another file starts.
func checkStarts(fset *token.FileSet, file *ast.File) (starts int, problems []string) {
	report := func(n ast.Node, what string) {
		problems = append(problems, fset.Position(n.Pos()).String()+": "+what)
	}
	engines, requires := map[string]bool{}, map[string]bool{}
	for _, spec := range file.Imports {
		importPath, _ := strconv.Unquote(spec.Path.Value)
		engine := importPath == testcontainersPath || strings.HasPrefix(importPath, testcontainersPath+"/")
		if !engine && importPath != requirePath {
			continue
		}
		local := localName(spec, importPath)
		switch {
		case local == ".":
			report(spec, "dot import of "+importPath)
		case !engine:
			requires[local] = true
		case importPath != testcontainersPath+"/wait":
			engines[local] = true
		}
	}
	required := map[*ast.SelectorExpr]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		for _, start := range requiredStarts(n, engines, requires) {
			required[start] = true
		}
		return true
	})
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		switch {
		case !ok:
		case slices.Contains([]string{"Skip", "Skipf", "SkipNow"}, sel.Sel.Name):
			report(sel, "direct "+sel.Sel.Name+"; container.Require decides whether to skip")
		case isStart(sel, engines):
			starts++
			if !required[sel] {
				report(sel, sel.Sel.Name+" is not followed by container.Require on its error")
			}
		}
		return true
	})
	return starts, problems
}

// localName is the name a file refers to an import by. The testcontainers
// root package is named after its path without the "-go".
func localName(spec *ast.ImportSpec, importPath string) string {
	if spec.Name != nil {
		return spec.Name.Name
	}
	return strings.TrimSuffix(path.Base(importPath), "-go")
}

// isStart reports whether sel names something of a testcontainers package
// other than an option: With*, or StopTimeout, which Terminate takes. Taking a
// function's value counts as well.
func isStart(sel *ast.SelectorExpr, engines map[string]bool) bool {
	pkg, ok := sel.X.(*ast.Ident)
	return ok && engines[pkg.Name] && !strings.HasPrefix(sel.Sel.Name, "With") && sel.Sel.Name != "StopTimeout"
}

// requiredStarts returns the starts in n's statement list written as
// "ctr, err := start(...)" followed at once by "container.Require(t, name, err)".
func requiredStarts(n ast.Node, engines, requires map[string]bool) []*ast.SelectorExpr {
	block, ok := n.(*ast.BlockStmt)
	if !ok {
		return nil
	}
	var out []*ast.SelectorExpr
	for i := range max(len(block.List)-1, 0) {
		start, errName := assignedStart(block.List[i], engines)
		if start != nil && requiresError(block.List[i+1], requires, errName) {
			out = append(out, start)
		}
	}
	return out
}

func assignedStart(stmt ast.Stmt, engines map[string]bool) (*ast.SelectorExpr, string) {
	assign, ok := stmt.(*ast.AssignStmt)
	if !ok || len(assign.Rhs) != 1 {
		return nil, ""
	}
	call, ok := assign.Rhs[0].(*ast.CallExpr)
	if !ok {
		return nil, ""
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !isStart(sel, engines) {
		return nil, ""
	}
	err, ok := assign.Lhs[len(assign.Lhs)-1].(*ast.Ident)
	if !ok || err.Name == "_" {
		return nil, ""
	}
	return sel, err.Name
}

func requiresError(stmt ast.Stmt, requires map[string]bool, errName string) bool {
	expr, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := expr.X.(*ast.CallExpr)
	if !ok || len(call.Args) == 0 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Require" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	arg, isIdent := call.Args[len(call.Args)-1].(*ast.Ident)
	return ok && requires[pkg.Name] && isIdent && arg.Name == errName
}

// TestCheckStarts shows the check the ways past Require it has to catch.
func TestCheckStarts(t *testing.T) {
	t.Parallel()

	const (
		redis = testcontainersPath + "/modules/redis"
		ok    = "\tcontainer.Require(t, \"redis\", err)\n"
	)
	for _, tc := range []struct {
		name, imports, body string
		clean               bool
	}{
		{"Required", `redismod "` + redis + `"`, "\tctr, err := redismod.Run(ctx, image, redismod.WithLogLevel(1))\n" + ok, true},
		{"StopOption", `tc "` + testcontainersPath + `"`, "\t_ = ctr.Terminate(ctx, tc.StopTimeout(0))\n", true},
		{"NoRequire", `redismod "` + redis + `"`, "\tctr, err := redismod.Run(ctx, image)\n", false},
		{"OtherAlias", `tcredis "` + redis + `"`, "\tctr, err := tcredis.Run(ctx, image)\n", false},
		{"DefaultName", `"` + redis + `"`, "\tctr, err := redis.Run(ctx, image)\n", false},
		{"RootAlias", `tc "` + testcontainersPath + `"`, "\tctr, err := tc.GenericContainer(ctx, req)\n", false},
		{"RootDefaultName", `"` + testcontainersPath + `"`, "\tctr, err := testcontainers.Run(ctx, image)\n", false},
		{"OtherFunction", `redismod "` + redis + `"`, "\tctr, err := redismod.RunContainer(ctx)\n", false},
		{"SkipBeforeRequire", `redismod "` + redis + `"`, "\tctr, err := redismod.Run(ctx, image)\n\tif err != nil {\n\t\tt.Skip(err)\n\t}\n" + ok, false},
		{"SkipAfterRequire", `redismod "` + redis + `"`, "\tctr, err := redismod.Run(ctx, image)\n" + ok + "\tt.SkipNow()\n", false},
		{"RequireOfAnotherError", `redismod "` + redis + `"`, "\tctr, startErr := redismod.Run(ctx, image)\n" + ok, false},
		{"FunctionValue", `redismod "` + redis + `"`, "\tstart := redismod.Run\n\tctr, err := start(ctx, image)\n" + ok, false},
		{"SkipWithoutStart", `"os"`, "\tif os.Getenv(\"X\") == \"\" {\n\t\tt.Skip(\"x\")\n\t}\n", false},
		{"NoContainer", `"go/parser"`, "\t_ = parser.SkipObjectResolution\n", true},
		{"DotImport", `. "` + redis + `"`, "\tctr, err := Run(ctx, image)\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			src := "package p\n\nimport (\n\t" + tc.imports + "\n\t\"" + requirePath + "\"\n)\n\nfunc f() {\n" + tc.body + "}\n"
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "p_test.go", src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if _, problems := checkStarts(fset, file); (len(problems) == 0) != tc.clean {
				t.Errorf("problems = %v, want clean = %v", problems, tc.clean)
			}
		})
	}
}

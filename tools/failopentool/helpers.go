package main

import (
	"go/ast"
	"go/token"
	"path"
	"slices"
	"strconv"
	"strings"
)

// modulePath prefixes the import path of every package of this repository,
// the nested modules included; what follows is the directory.
const modulePath = "github.com/libraz/go-oidc-provider/"

// lookupDir declares the functions that hold a store's answer to the key it
// was asked for. An error they return is the error of a read.
const lookupDir = "internal/lookup"

// source is one parsed library file.
type source struct {
	rel     string
	fset    *token.FileSet
	syntax  *ast.File
	imports map[string]string
	// closures holds the function literals assigned to a variable, by its name.
	closures map[string][]closure
}

// closure is a function literal a variable holds within the declaration decl.
type closure struct {
	decl *ast.FuncDecl
	lit  *ast.FuncLit
}

// newSource resolves the imports of a file that name a package of this
// repository to that package's directory.
func newSource(rel string, fset *token.FileSet, f *ast.File) source {
	imports := map[string]string{}
	for _, spec := range f.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		name := path.Base(p)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		dir, own := strings.CutPrefix(p, modulePath)
		if !own {
			dir = ""
		}
		imports[name] = dir
	}
	return source{rel: rel, fset: fset, syntax: f, imports: imports, closures: closuresOf(f)}
}

func closuresOf(f *ast.File) map[string][]closure {
	out := map[string][]closure{}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if assign, ok := n.(*ast.AssignStmt); ok {
				for name, lit := range literalsOf(assign) {
					out[name] = append(out[name], closure{decl: fn, lit: lit})
				}
			}
			return true
		})
	}
	return out
}

// literalsOf returns the function literals an assignment gives to variables.
func literalsOf(assign *ast.AssignStmt) map[string]*ast.FuncLit {
	out := map[string]*ast.FuncLit{}
	if len(assign.Lhs) != len(assign.Rhs) {
		return out
	}
	for i, l := range assign.Lhs {
		id, named := l.(*ast.Ident)
		if lit, ok := assign.Rhs[i].(*ast.FuncLit); ok && named {
			out[id.Name] = lit
		}
	}
	return out
}

func (s source) dir() string { return path.Dir(s.rel) }

// reads is what the gate takes for a storage read: the methods of op/store,
// and the functions and methods of the library that hand on the error of one.
type reads struct {
	store map[string]bool
	// funcs holds "<directory>.<name>" of the package-level functions.
	funcs map[string]bool
	// methods holds the declarations by method name. The receiver's type is
	// unknown to a gate that only parses, so a call is matched by its name and
	// the number of its arguments and results.
	methods map[string][]method
	known   map[*ast.FuncDecl]bool
	// reporting holds the names of the helpers that pass the error of their
	// read to a call of its own, a log line or an audit event.
	reporting map[string]bool
}

// method is the shape of a declared method and the directory it is in.
type method struct {
	dir             string
	params, results int
	variadic        bool
}

func newReads(store map[string]bool) *reads {
	return &reads{store: store, funcs: map[string]bool{}, methods: map[string][]method{}, known: map[*ast.FuncDecl]bool{}, reporting: map[string]bool{}}
}

// helpers counts the functions and methods beside those of op/store.
func (r *reads) helpers() int { return len(r.known) }

// callee reports the name of the storage read a call is, as seen from src.
// results is the number of values the caller takes, or 0 when it is unknown. A
// call that is given a function literal is one when the literal returns the
// error of a read, as the callback of a transaction does.
func (r *reads) callee(src source, call *ast.CallExpr, results int) (string, bool) {
	name, ok := r.named(src, call, results)
	return name, ok || slices.ContainsFunc(call.Args, func(arg ast.Expr) bool { return r.literal(src, arg) })
}

// literal reports whether an expression is a function literal, or a variable
// that holds one, that returns the error of a read.
func (r *reads) literal(src source, e ast.Expr) bool {
	switch e := e.(type) {
	case *ast.FuncLit:
		if !returnsError(e.Type) {
			return false
		}
		found, _ := r.handsOn(src, e.Type, e.Body)
		return found
	case *ast.Ident:
		return slices.ContainsFunc(src.closures[e.Name], func(c closure) bool {
			return c.decl.Pos() <= e.Pos() && e.Pos() < c.decl.End() &&
				(e.Pos() < c.lit.Pos() || c.lit.End() <= e.Pos()) && r.literal(src, c.lit)
		})
	}
	return false
}

func (r *reads) named(src source, call *ast.CallExpr, results int) (string, bool) {
	switch fun := uninstantiated(call.Fun).(type) {
	case *ast.Ident:
		return fun.Name, r.funcs[src.dir()+"."+fun.Name] || r.literal(src, fun)
	case *ast.FuncLit:
		return "func literal", r.literal(src, fun)
	case *ast.SelectorExpr:
		recv, name := "", fun.Sel.Name
		switch x := fun.X.(type) {
		case *ast.Ident:
			recv = x.Name + "."
			if dir, ok := src.imports[x.Name]; ok {
				return recv + name, r.store[name] || r.funcs[dir+"."+name]
			}
		case *ast.SelectorExpr:
			recv = x.Sel.Name + "."
		}
		return recv + name, r.store[name] || r.calls(src, name, len(call.Args), results)
	}
	return "", false
}

// calls reports whether a method call can be one of the known helpers: an
// unexported one of the same package, an exported one of any.
func (r *reads) calls(src source, name string, args, results int) bool {
	return slices.ContainsFunc(r.methods[name], func(m method) bool {
		return (ast.IsExported(name) || m.dir == src.dir()) &&
			(args == m.params || m.variadic && args >= m.params-1) &&
			(results == 0 || results == m.results)
	})
}

// uninstantiated drops the type arguments of a generic call.
func uninstantiated(e ast.Expr) ast.Expr {
	switch v := e.(type) {
	case *ast.IndexExpr:
		return v.X
	case *ast.IndexListExpr:
		return v.X
	default:
		return e
	}
}

// addHelpers adds the functions of the sources that return the error of a read
// unchanged or wrapped, until no further one is found.
func (r *reads) addHelpers(sources []source) {
	for changed := true; changed; {
		changed = false
		for _, src := range sources {
			for _, d := range src.syntax.Decls {
				if fn, ok := d.(*ast.FuncDecl); ok && r.addHelper(src, fn) {
					changed = true
				}
			}
		}
	}
}

// addHelper adds one function if it hands on the error of a read and is not
// known yet, and reports whether it did.
func (r *reads) addHelper(src source, fn *ast.FuncDecl) bool {
	if fn.Body == nil || !returnsError(fn.Type) || r.known[fn] {
		return false
	}
	found, reports := r.handsOn(src, fn.Type, fn.Body)
	if !found && (src.dir() != lookupDir || fn.Recv != nil || !fn.Name.IsExported()) {
		return false
	}
	r.add(src, fn)
	r.reporting[fn.Name.Name] = r.reporting[fn.Name.Name] || reports
	return true
}

func (r *reads) add(src source, fn *ast.FuncDecl) {
	r.known[fn] = true
	name := fn.Name.Name
	if fn.Recv == nil {
		r.funcs[src.dir()+"."+name] = true
		return
	}
	m := method{dir: src.dir(), params: fn.Type.Params.NumFields(), results: fn.Type.Results.NumFields()}
	if m.params > 0 {
		_, m.variadic = fn.Type.Params.List[len(fn.Type.Params.List)-1].Type.(*ast.Ellipsis)
	}
	r.methods[name] = append(r.methods[name], m)
}

// returnsError reports whether the last result of a function is an error.
func returnsError(fn *ast.FuncType) bool {
	results := resultTypes(fn)
	if len(results) == 0 {
		return false
	}
	id, ok := results[len(results)-1].(*ast.Ident)
	return ok && id.Name == "error"
}

// flow follows, through one function, which variables hold the error of a read.
type flow struct {
	reads *reads
	src   source
	// result is the named error result a bare return hands back.
	result  string
	results int
	found   bool
	// reports is set when the error is passed to a call that stands alone.
	reports bool
}

// passes reports whether an expression mentions one of the held variables.
func passes(e ast.Expr, held map[string]bool) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && held[id.Name] {
			found = true
		}
		return !found
	})
	return found
}

// handsOn reports whether a function returns the error of a read, unchanged or
// as part of the expression that wraps it, and whether it also passes that
// error to a call that stands alone.
func (r *reads) handsOn(src source, fn *ast.FuncType, body *ast.BlockStmt) (found, reports bool) {
	f := flow{reads: r, src: src, results: fn.Results.NumFields()}
	if last := fn.Results.List[len(fn.Results.List)-1]; len(last.Names) > 0 {
		f.result = last.Names[len(last.Names)-1].Name
	}
	f.block(body.List, map[string]bool{})
	return f.found, f.reports
}

// block follows the statements in order; held names the variables that hold
// the error of a read, and is updated in place.
func (f *flow) block(list []ast.Stmt, held map[string]bool) {
	for _, s := range list {
		f.stmt(s, held)
	}
}

func (f *flow) stmt(s ast.Stmt, held map[string]bool) {
	switch s := s.(type) {
	case *ast.AssignStmt:
		f.assign(s.Lhs, s.Rhs, held)
	case *ast.DeclStmt:
		f.declare(s, held)
	case *ast.ReturnStmt:
		f.ret(s, held)
	case *ast.ExprStmt:
		f.reports = f.reports || passes(s.X, held)
	default:
		f.compound(s, held)
	}
}

func (f *flow) declare(s *ast.DeclStmt, held map[string]bool) {
	gen, ok := s.Decl.(*ast.GenDecl)
	if !ok {
		return
	}
	for _, spec := range gen.Specs {
		if v, ok := spec.(*ast.ValueSpec); ok {
			lhs := make([]ast.Expr, len(v.Names))
			for i, name := range v.Names {
				lhs[i] = name
			}
			f.assign(lhs, v.Values, held)
		}
	}
}

// compound follows the statements that hold others.
func (f *flow) compound(s ast.Stmt, held map[string]bool) {
	switch s := s.(type) {
	case *ast.BlockStmt:
		f.block(s.List, held)
	case *ast.LabeledStmt:
		f.stmt(s.Stmt, held)
	case *ast.IfStmt:
		f.branch(held, s.Init, s.Body.List)
		if s.Else != nil {
			f.branch(held, s.Init, []ast.Stmt{s.Else})
		}
	case *ast.ForStmt:
		f.branch(held, s.Init, s.Body.List)
	case *ast.RangeStmt:
		f.branch(held, nil, s.Body.List)
	case *ast.SwitchStmt:
		f.clauses(held, s.Init, s.Body)
	case *ast.TypeSwitchStmt:
		f.clauses(held, s.Init, s.Body)
	case *ast.SelectStmt:
		f.clauses(held, nil, s.Body)
	}
}

// branch follows statements that may not run: what they add to held is kept,
// what they clear is not.
func (f *flow) branch(held map[string]bool, init ast.Stmt, list []ast.Stmt) {
	inner := make(map[string]bool, len(held))
	for name := range held {
		inner[name] = true
	}
	if init != nil {
		f.stmt(init, inner)
	}
	f.block(list, inner)
	for name := range inner {
		held[name] = true
	}
}

func (f *flow) clauses(held map[string]bool, init ast.Stmt, body *ast.BlockStmt) {
	for _, c := range body.List {
		switch c := c.(type) {
		case *ast.CaseClause:
			f.branch(held, init, c.Body)
		case *ast.CommClause:
			f.branch(held, c.Comm, c.Body)
		}
	}
}

func (f *flow) assign(lhs, rhs []ast.Expr, held map[string]bool) {
	for i, l := range lhs {
		id, ok := l.(*ast.Ident)
		if !ok || !looksLikeError(id.Name) {
			continue
		}
		from := rhs
		if len(rhs) == len(lhs) {
			from = rhs[i : i+1]
		}
		if len(from) == 1 && f.holds(from[0], len(lhs)/len(rhs), held) {
			held[id.Name] = true
		} else {
			delete(held, id.Name)
		}
	}
}

func (f *flow) ret(s *ast.ReturnStmt, held map[string]bool) {
	if len(s.Results) == 0 {
		f.found = f.found || held[f.result]
		return
	}
	f.found = f.found || f.holds(s.Results[len(s.Results)-1], f.taken(s), held)
}

// taken returns how many values the last expression of a return stands for.
func (f *flow) taken(s *ast.ReturnStmt) int {
	if len(s.Results) == 1 {
		return f.results
	}
	return 1
}

// holds reports whether an expression is the error of a read: the read itself,
// a variable that holds it, or a call that is given one to wrap. results is
// the number of values the expression stands for.
func (f *flow) holds(e ast.Expr, results int, held map[string]bool) bool {
	switch e := e.(type) {
	case *ast.Ident:
		return held[e.Name]
	case *ast.ParenExpr:
		return f.holds(e.X, results, held)
	case *ast.UnaryExpr:
		return f.holds(e.X, results, held)
	case *ast.CompositeLit:
		return slices.ContainsFunc(e.Elts, func(elt ast.Expr) bool {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				elt = kv.Value
			}
			return f.holds(elt, 1, held)
		})
	case *ast.CallExpr:
		if _, ok := f.reads.callee(f.src, e, results); ok {
			return true
		}
		return slices.ContainsFunc(e.Args, func(arg ast.Expr) bool {
			id, ok := arg.(*ast.Ident)
			return ok && held[id.Name]
		})
	}
	return false
}

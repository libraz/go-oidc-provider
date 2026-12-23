package hygiene_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const modulePath = "github.com/libraz/go-oidc-provider/"

// descriptionExits are the places a description leaves the library from: the
// parameter or the struct field that carries it.
var descriptionExits = []string{
	"param " + modulePath + "internal/httpx.WriteError 3",
	"param " + modulePath + "internal/authorizeendpoint.emitAuthorizeError 5",
	"param " + modulePath + "internal/authorizeendpoint.renderBrowserError 5",
	"param " + modulePath + "internal/endsession.writeLogoutError 2",
	"field " + modulePath + "internal/endpointsupport.BearerError.Description",
	"field " + modulePath + "op/rs.Error.Description",
}

// describedElsewhere lists the computed values a description may hold without
// httpx.EchoValue, each with the reason no caller chooses its characters.
var describedElsewhere = map[string]string{
	"registrationendpoint.handleUpdate: err.Error()":                                      "validateManageUpdateRequest returns fixed texts",
	"registrationendpoint.validateNativePostLogoutScheme: err.Error()":                    "a validationError, whose text is followed at its constructor",
	"registrationendpoint.writeMetadataValidationError: sanitizeDescription(err.Error())": "the text of the embedder's own hook",
	"tokenendpoint.writeCustomGrantError: sanitizeMessage(err)":                           "the part of a dispatcher error before the parameter name",
	"authorizeendpoint.serveInteractionDelete: err.Error()":                               "interactionCAS returns one fixed text",
	"authorizeendpoint.claimTerminalInteraction: err.Error()":                             "interactionCAS returns one fixed text",
	"op.checkUsersForgotten: u.label":                                                     "names a store option, and goes to the embedder only",
}

// TestErrorDescriptions_StayInTheAllowedSet follows every error_description
// back from its exits to the texts it is built from. A fixed text uses only
// the characters RFC 6749 §5.2 allows, printable ASCII without the double
// quote and the backslash; a computed one passes through httpx.EchoValue.
func TestErrorDescriptions_StayInTheAllowedSet(t *testing.T) {
	t.Parallel()

	w := loadDescriptionWalk(t)
	for _, exit := range descriptionExits {
		if w.sources[exit] == nil {
			t.Errorf("no call or literal feeds %q; the exit was renamed", exit)
		}
		w.follow(exit)
	}
	for expr, reason := range describedElsewhere {
		if !w.excused[expr] {
			t.Errorf("describedElsewhere names %q (%s), which no description uses", expr, reason)
		}
	}
	if w.texts < 400 || w.echoes < 20 {
		t.Errorf("followed %d texts and %d echoed values, want at least 400 and 20; the walk lost its way", w.texts, w.echoes)
	}
	t.Logf("followed %d texts and %d echoed values", w.texts, w.echoes)
}

// descriptionWalk knows, for every slot a string can sit in, the expressions
// that are put there. A slot is a parameter, a result, a struct field, a
// variable or a named string type, spelled so that a package's own view of it
// and an importer's agree.
type descriptionWalk struct {
	tb      testing.TB
	fset    *token.FileSet
	sources map[string][]source
	pkg     string                  // the package being indexed
	params  map[types.Object]string // parameters, by the slot of their function
	done    map[string]bool
	bodies  []body
	path    []string // the slots between the exit and the current text
	excused map[string]bool
	texts   int
	echoes  int
}

// body is the span of one function, to name the place of an expression.
type body struct {
	name     string
	from, to token.Pos
}

type source struct {
	expr ast.Expr
	info *types.Info
}

func (w *descriptionWalk) follow(slot string) {
	if w.done[slot] {
		return
	}
	w.done[slot] = true
	w.path = append(w.path, strings.ReplaceAll(slot, modulePath, ""))
	defer func() { w.path = w.path[:len(w.path)-1] }()
	for _, s := range w.sources[slot] {
		w.check(s)
	}
}

func (w *descriptionWalk) check(s source) {
	e := ast.Unparen(s.expr)
	if tv := s.info.Types[e]; tv.Value != nil || tv.IsNil() {
		if tv.Value != nil && tv.Value.Kind() == constant.String {
			w.checkText(e, constant.StringVal(tv.Value))
		}
		return
	}
	if w.excuse(e) {
		return
	}
	sub := func(x ast.Expr) { w.check(source{x, s.info}) }
	switch e := e.(type) {
	case *ast.BinaryExpr:
		sub(e.X)
		sub(e.Y)
	case *ast.CallExpr:
		w.checkCall(e, s.info)
	case *ast.CompositeLit: // a table the description is picked from
		for _, el := range e.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				el = kv.Value
			}
			sub(el)
		}
	case *ast.IndexExpr:
		sub(e.X)
	case *ast.Ident:
		slot := w.objectSlot(s.info.Uses[e])
		if named := namedString(s.info.TypeOf(e)); named != "" && w.sources[slot] == nil {
			slot = "type " + named // set through a pointer, as errors.As does
		}
		w.followOr(e, slot)
	case *ast.SelectorExpr:
		if sel, ok := s.info.Selections[e]; ok {
			w.followOr(e, fieldSlot(sel.Recv(), e.Sel.Name))
			return
		}
		w.followOr(e, w.objectSlot(s.info.Uses[e.Sel]))
	default:
		w.reject(e)
	}
}

func (w *descriptionWalk) checkCall(call *ast.CallExpr, info *types.Info) {
	if tv := info.Types[call.Fun]; tv.IsType() {
		if named := namedString(tv.Type); named != "" {
			w.follow("type " + named)
		}
		w.check(source{call.Args[0], info})
		return
	}
	if tv := info.Types[call.Fun]; tv.IsBuiltin() { // append, make: a list or table under construction
		for _, a := range call.Args {
			if t := info.TypeOf(a); !info.Types[a].IsType() && holdsText(t) {
				w.check(source{a, info})
			}
		}
		return
	}
	fn := calledFunc(call, info)
	if fn == nil {
		w.reject(call)
		return
	}
	switch fn.FullName() {
	case modulePath + "internal/httpx.EchoValue", "strconv.Itoa":
		w.echoes++
	case modulePath + "internal/httpx.StripControls":
		w.check(source{call.Args[0], info})
	case "strings.Join":
		w.check(source{call.Args[0], info})
		w.check(source{call.Args[1], info})
	default:
		w.followOr(call, "result "+fn.FullName()+" 0")
	}
}

// followOr follows slot, or rejects e when nothing in the library fills it.
func (w *descriptionWalk) followOr(e ast.Expr, slot string) {
	if w.sources[slot] == nil {
		w.reject(e)
		return
	}
	w.follow(slot)
}

func (w *descriptionWalk) checkText(e ast.Expr, text string) {
	w.texts++
	for _, r := range text {
		if r < 0x20 || r > 0x7E || r == '"' || r == '\\' {
			w.tb.Errorf("%s: %q holds %q, which error_description may not", w.fset.Position(e.Pos()), text, r)
			return
		}
	}
}

func (w *descriptionWalk) excuse(e ast.Expr) bool {
	key := w.spell(e)
	if _, ok := describedElsewhere[key]; !ok {
		return false
	}
	w.excused[key] = true
	return true
}

func (w *descriptionWalk) reject(e ast.Expr) {
	w.tb.Errorf("%s: %q reaches error_description without httpx.EchoValue, through:\n\t%s",
		w.fset.Position(e.Pos()), w.spell(e), strings.Join(w.path, "\n\t"))
}

// spell names an expression by its enclosing function and source text.
func (w *descriptionWalk) spell(e ast.Expr) string {
	for _, b := range w.bodies {
		if b.from <= e.Pos() && e.Pos() < b.to {
			return b.name + ": " + types.ExprString(e)
		}
	}
	return types.ExprString(e)
}

func (w *descriptionWalk) objectSlot(obj types.Object) string {
	if slot, ok := w.params[obj]; ok {
		return slot
	}
	if v, ok := obj.(*types.Var); ok {
		if v.Pkg() != nil && v.Parent() == v.Pkg().Scope() {
			return "var " + v.Pkg().Path() + "." + v.Name()
		}
		return fmt.Sprintf("local %p", v)
	}
	return ""
}

// fill records that e is put into slot.
func (w *descriptionWalk) fill(slot string, e ast.Expr, info *types.Info) {
	if slot != "" {
		w.sources[slot] = append(w.sources[slot], source{e, info})
	}
}

func fieldSlot(recv types.Type, field string) string {
	if p, ok := types.Unalias(recv).(*types.Pointer); ok {
		recv = p.Elem()
	}
	return "field " + types.TypeString(recv, nil) + "." + field
}

// holdsText reports whether t is a string, or a list or table of strings.
func holdsText(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Slice:
		return holdsText(u.Elem())
	case *types.Map:
		return holdsText(u.Elem())
	case *types.Basic:
		return u.Info()&types.IsString != 0
	default:
		return false
	}
}

// namedString returns the name of a defined string type, or "".
func namedString(t types.Type) string {
	named, ok := types.Unalias(t).(*types.Named)
	if !ok {
		return ""
	}
	if b, ok := named.Underlying().(*types.Basic); !ok || b.Info()&types.IsString == 0 {
		return ""
	}
	return named.String()
}

func calledFunc(call *ast.CallExpr, info *types.Info) *types.Func {
	switch f := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		fn, _ := info.Uses[f].(*types.Func)
		return fn
	case *ast.SelectorExpr:
		fn, _ := info.Uses[f.Sel].(*types.Func)
		return fn
	default:
		return nil
	}
}

// index records what one package puts into each slot.
func (w *descriptionWalk) index(files []*ast.File, info *types.Info) {
	w.pkg = files[0].Name.Name
	for _, file := range files {
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok {
				w.indexSignature(info.Defs[fn.Name].(*types.Func))
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if lit, ok := n.(*ast.FuncLit); ok {
				if sig, ok := info.TypeOf(lit).(*types.Signature); ok {
					w.indexParams(sig, closureSlot(file.Name.Name, sig))
				}
			}
			return true
		})
	}
	for _, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				w.indexNode(decl, nil, "", info)
				continue
			}
			obj := info.Defs[fn.Name].(*types.Func)
			w.bodies = append(w.bodies, body{file.Name.Name + "." + fn.Name.Name, fn.Pos(), fn.End()})
			w.indexNode(fn, obj.Signature(), obj.FullName(), info)
		}
	}
}

func (w *descriptionWalk) indexSignature(fn *types.Func) {
	sig := fn.Signature()
	w.indexParams(sig, "param "+fn.FullName())
	if recv := sig.Recv(); recv != nil {
		if named := namedString(recv.Type()); named != "" {
			w.params[recv] = "type " + named
		}
	}
}

func (w *descriptionWalk) indexParams(sig *types.Signature, prefix string) {
	for i := range sig.Params().Len() {
		w.params[sig.Params().At(i)] = fmt.Sprintf("%s %d", prefix, i)
	}
}

// closureSlot names the parameters of a function value by its types: a call
// through a variable does not say which closure of the package it reaches.
func closureSlot(pkg string, sig *types.Signature) string {
	list := make([]string, 0, sig.Params().Len())
	for i := range sig.Params().Len() {
		list = append(list, types.TypeString(sig.Params().At(i).Type(), nil))
	}
	return "closure " + pkg + " (" + strings.Join(list, ", ") + ")"
}

// indexNode records the sources under n, whose enclosing function is name.
func (w *descriptionWalk) indexNode(n ast.Node, sig *types.Signature, name string, info *types.Info) {
	ast.Inspect(n, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit:
			w.indexNode(n.Body, nil, "", info)
			return false
		case *ast.CallExpr:
			w.indexCall(n, info)
		case *ast.CompositeLit:
			return !w.indexLiteral(n, info)
		case *ast.ReturnStmt:
			if name != "" {
				w.indexReturn(n, sig, name, info)
			}
		case *ast.RangeStmt:
			if n.Value != nil {
				w.indexAssign([]ast.Expr{n.Value}, []ast.Expr{n.X}, info)
			}
		case *ast.AssignStmt:
			w.indexAssign(n.Lhs, n.Rhs, info)
		case *ast.ValueSpec:
			lhs := make([]ast.Expr, len(n.Names))
			for i, id := range n.Names {
				lhs[i] = id
			}
			w.indexAssign(lhs, n.Values, info)
		}
		return true
	})
}

// indexReturn records a return's values, the named results of a bare return,
// or the results of a call it forwards.
func (w *descriptionWalk) indexReturn(ret *ast.ReturnStmt, sig *types.Signature, name string, info *types.Info) {
	for i := range sig.Results().Len() {
		slot := fmt.Sprintf("result %s %d", name, i)
		switch {
		case len(ret.Results) == 0:
			w.link(slot, w.objectSlot(sig.Results().At(i)))
		case len(ret.Results) == sig.Results().Len():
			w.fill(slot, ret.Results[i], info)
		default:
			if call, ok := ret.Results[0].(*ast.CallExpr); ok {
				if fn := calledFunc(call, info); fn != nil {
					w.link(slot, fmt.Sprintf("result %s %d", fn.FullName(), i))
				}
			}
		}
	}
}

func (w *descriptionWalk) indexCall(call *ast.CallExpr, info *types.Info) {
	if tv := info.Types[call.Fun]; tv.IsType() {
		if named := namedString(tv.Type); named != "" {
			w.fill("type "+named, call.Args[0], info)
		}
		return
	}
	prefix := ""
	if fn := calledFunc(call, info); fn != nil {
		prefix = "param " + fn.FullName()
	} else if sig, ok := info.TypeOf(call.Fun).Underlying().(*types.Signature); ok {
		prefix = closureSlot(w.pkg, sig)
	}
	for i, a := range call.Args {
		w.fill(fmt.Sprintf("%s %d", prefix, i), a, info)
	}
}

// indexLiteral records a struct literal's fields. It reports true for a
// construction error, which reaches the embedder and never the wire.
func (w *descriptionWalk) indexLiteral(lit *ast.CompositeLit, info *types.Info) bool {
	typ := info.TypeOf(lit)
	if p, ok := typ.Underlying().(*types.Pointer); ok {
		typ = p.Elem()
	}
	st, ok := typ.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	values := make(map[string]ast.Expr, len(lit.Elts))
	for i, el := range lit.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			values[kv.Key.(*ast.Ident).Name] = kv.Value
		} else {
			values[st.Field(i).Name()] = el
		}
	}
	if code := values["Code"]; code != nil {
		if v := info.Types[code].Value; v != nil && v.Kind() == constant.String && constant.StringVal(v) == "configuration_error" {
			return true
		}
	}
	for name, v := range values {
		w.fill(fieldSlot(typ, name), v, info)
	}
	return false
}

func (w *descriptionWalk) indexAssign(lhs, rhs []ast.Expr, info *types.Info) {
	for i, l := range lhs {
		slot := ""
		switch l := ast.Unparen(l).(type) {
		case *ast.Ident:
			obj := info.Defs[l]
			if obj == nil {
				obj = info.Uses[l]
			}
			slot = w.objectSlot(obj)
		case *ast.SelectorExpr:
			if sel, ok := info.Selections[l]; ok {
				slot = fieldSlot(sel.Recv(), l.Sel.Name)
			}
		}
		if slot == "" {
			continue
		}
		if len(rhs) == len(lhs) {
			w.fill(slot, rhs[i], info)
			continue
		}
		if len(rhs) != 1 {
			continue
		}
		if call, ok := rhs[0].(*ast.CallExpr); ok {
			if fn := calledFunc(call, info); fn != nil {
				w.link(slot, fmt.Sprintf("result %s %d", fn.FullName(), i))
				continue
			}
		}
		w.fill(slot, rhs[0], info)
	}
}

// link records that slot receives whatever another slot does, which may not be
// indexed yet, as an identifier that resolves to it.
func (w *descriptionWalk) link(slot, from string) {
	id := &ast.Ident{Name: from}
	obj := types.NewVar(token.NoPos, nil, from, types.Typ[types.String])
	w.params[obj] = from
	w.fill(slot, id, &types.Info{
		Uses:  map[*ast.Ident]types.Object{id: obj},
		Types: map[ast.Expr]types.TypeAndValue{id: {Type: obj.Type()}},
	})
}

// loadDescriptionWalk type-checks every package under internal/ and op/ of
// the main module from source, with the compiler's export data for imports.
func loadDescriptionWalk(tb testing.TB) *descriptionWalk {
	tb.Helper()
	cmd := exec.CommandContext(tb.Context(), "go", "list", "-export", "-deps", "-json=ImportPath,Dir,GoFiles,Export", "./internal/...", "./op/...")
	cmd.Dir = repoRoot(tb)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		tb.Fatalf("go list: %v", err)
	}
	type listed struct {
		ImportPath, Dir, Export string
		GoFiles                 []string
	}
	exports := map[string]string{}
	var own []listed
	for dec := json.NewDecoder(strings.NewReader(string(out))); ; {
		var p listed
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			tb.Fatalf("decode go list: %v", err)
		}
		exports[p.ImportPath] = p.Export
		if strings.HasPrefix(p.ImportPath, modulePath) {
			own = append(own, p)
		}
	}
	w := &descriptionWalk{
		tb: tb, fset: token.NewFileSet(), sources: map[string][]source{},
		params: map[types.Object]string{}, done: map[string]bool{}, excused: map[string]bool{},
	}
	conf := types.Config{Importer: importer.ForCompiler(w.fset, "gc", func(path string) (io.ReadCloser, error) {
		return os.Open(exports[path])
	})}
	for _, p := range own {
		files := make([]*ast.File, 0, len(p.GoFiles))
		for _, name := range p.GoFiles {
			f, err := parser.ParseFile(w.fset, filepath.Join(p.Dir, name), nil, parser.SkipObjectResolution)
			if err != nil {
				tb.Fatalf("parse: %v", err)
			}
			files = append(files, f)
		}
		info := &types.Info{
			Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{},
			Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{},
		}
		if _, err := conf.Check(p.ImportPath, w.fset, files, info); err != nil {
			tb.Fatalf("type-check %s: %v", p.ImportPath, err)
		}
		w.index(files, info)
	}
	return w
}

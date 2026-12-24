package main

import (
	"go/ast"
	"go/token"
	"slices"
)

// analysis collects the findings of one file.
type analysis struct {
	src   source
	known *reads
	// in names the declaration at hand.
	in string
	// result is the named error result of the function at hand.
	result string
	out    []Finding
}

const (
	detailBranch = "the branch answers without carrying the error, so a backend that did not respond is " +
		"taken for one that did; separate the two or propagate"
	detailBoolean = "a boolean stands for the error and nothing else mentions it, so a backend that did not " +
		"respond reads as a plain no; separate the two or propagate"
	detailDropped = "nothing looks at the error, so a backend that did not respond passes unnoticed; " +
		"handle it or report it"
)

func (a *analysis) function(fn *ast.FuncType, body *ast.BlockStmt) {
	a.result = ""
	if returnsError(fn) {
		if last := fn.Results.List[len(fn.Results.List)-1]; len(last.Names) > 0 {
			a.result = last.Names[len(last.Names)-1].Name
		}
	}
	a.list(body.List, nil)
}

// list looks for reads in the statements of one block. after holds what runs
// once the block ends, the innermost enclosing block first.
func (a *analysis) list(stmts []ast.Stmt, after [][]ast.Stmt) {
	for i, s := range stmts {
		a.stmt(s, append([][]ast.Stmt{stmts[i+1:]}, after...))
	}
}

func (a *analysis) stmt(s ast.Stmt, after [][]ast.Stmt) {
	switch s := s.(type) {
	case *ast.AssignStmt:
		a.read(s, nil, after)
	case *ast.BlockStmt:
		a.list(s.List, after)
	case *ast.LabeledStmt:
		a.stmt(s.Stmt, after)
	case *ast.IfStmt:
		a.init(s.Init, s, after)
		a.list(s.Body.List, after)
		if s.Else != nil {
			a.stmt(s.Else, after)
		}
	case *ast.ForStmt:
		a.init(s.Init, s, after)
		a.list(s.Body.List, after)
	case *ast.RangeStmt:
		a.list(s.Body.List, after)
	case *ast.SwitchStmt:
		a.init(s.Init, s, after)
		a.clauses(s.Body, after)
	case *ast.TypeSwitchStmt:
		a.init(s.Init, s, after)
		a.clauses(s.Body, after)
	case *ast.SelectStmt:
		a.clauses(s.Body, after)
	}
}

func (a *analysis) clauses(body *ast.BlockStmt, after [][]ast.Stmt) {
	for _, c := range body.List {
		switch c := c.(type) {
		case *ast.CaseClause:
			a.list(c.Body, after)
		case *ast.CommClause:
			a.list(c.Body, after)
		}
	}
}

func (a *analysis) init(init, owner ast.Stmt, after [][]ast.Stmt) {
	if assign, ok := init.(*ast.AssignStmt); ok {
		a.read(assign, owner, after)
	}
}

// read follows the error an assignment takes from a storage read. owner is the
// statement the assignment is the initializer of.
func (a *analysis) read(assign *ast.AssignStmt, owner ast.Stmt, after [][]ast.Stmt) {
	if len(assign.Rhs) != 1 {
		return
	}
	call, ok := assign.Rhs[0].(*ast.CallExpr)
	if !ok {
		return
	}
	bound, ok := assign.Lhs[len(assign.Lhs)-1].(*ast.Ident)
	if !ok {
		return
	}
	if bound.Name == "_" {
		a.dropped(assign, call, len(assign.Lhs))
		return
	}
	if !looksLikeError(bound.Name) {
		return
	}
	callee, ok := a.known.callee(a.src, call, len(assign.Lhs))
	if !ok {
		return
	}

	scope := after
	if owner != nil {
		scope = [][]ast.Stmt{{withoutInit(owner)}}
		if assign.Tok == token.ASSIGN {
			scope = append(scope, after...)
		}
	} else if assign.Tok == token.DEFINE {
		scope = after[:1]
	}
	a.follow(assign, bound.Name, callee, scope)
}

// follow walks the statements that can see the error until one settles what
// became of it.
func (a *analysis) follow(assign ast.Stmt, name, callee string, scope [][]ast.Stmt) {
	var boolean ast.Node
	for _, s := range slices.Concat(scope...) {
		m := mentions{name: name, bare: name == a.result}
		m.stmt(s)
		if m.used {
			return
		}
		if len(m.branches) > 0 {
			a.answered(m.branches, callee)
			return
		}
		if boolean == nil {
			boolean = m.boolean
		}
		if rebinds(s, name) {
			a.unsettled(assign, boolean, callee)
			return
		}
	}
	if name != a.result || boolean != nil {
		a.unsettled(assign, boolean, callee)
	}
}

// answered reports the branches that answer for the error.
func (a *analysis) answered(branches []branch, callee string) {
	for _, b := range branches {
		if answers(b.body) {
			a.report(b.at, callee, detailBranch)
		}
	}
}

// unsettled reports an error nothing carried: at the boolean that stands for
// it, or at the read when there is none.
func (a *analysis) unsettled(assign ast.Stmt, boolean ast.Node, callee string) {
	if boolean != nil {
		a.report(boolean, callee, detailBoolean)
		return
	}
	a.report(assign, callee, detailDropped)
}

// dropped reports a read whose error is thrown away. A call that has no other
// result is left alone when the helper reports the error itself.
func (a *analysis) dropped(at ast.Stmt, call *ast.CallExpr, results int) {
	callee, ok := a.known.callee(a.src, call, results)
	if !ok || results <= 1 && a.known.reporting[calledName(call)] {
		return
	}
	a.report(at, callee, detailDropped)
}

func (a *analysis) report(at ast.Node, callee, detail string) {
	a.out = append(a.out, Finding{File: a.src.rel, Line: a.src.fset.Position(at.Pos()).Line, Func: a.in, Callee: callee, Detail: detail})
}

func calledName(call *ast.CallExpr) string {
	switch fun := uninstantiated(call.Fun).(type) {
	case *ast.Ident:
		return fun.Name
	case *ast.SelectorExpr:
		return fun.Sel.Name
	}
	return ""
}

// withoutInit copies a statement without its initializer, which has run.
func withoutInit(s ast.Stmt) ast.Stmt {
	switch s := s.(type) {
	case *ast.IfStmt:
		c := *s
		c.Init = nil
		return &c
	case *ast.ForStmt:
		c := *s
		c.Init = nil
		return &c
	case *ast.SwitchStmt:
		c := *s
		c.Init = nil
		return &c
	case *ast.TypeSwitchStmt:
		c := *s
		c.Init = nil
		return &c
	}
	return s
}

// rebinds reports whether a statement gives the variable another value.
func rebinds(s ast.Stmt, name string) bool {
	assign, ok := s.(*ast.AssignStmt)
	if !ok {
		return false
	}
	for _, l := range assign.Lhs {
		if id, ok := l.(*ast.Ident); ok && id.Name == name {
			return true
		}
	}
	return false
}

// branch is the block a failed read runs into, and the statement it belongs to.
type branch struct {
	at   ast.Node
	body *ast.BlockStmt
}

// mentions is what one statement does with an error variable.
type mentions struct {
	name string
	// bare marks the named result, which a bare return hands back.
	bare bool
	// used is set by any mention other than a comparison with nil.
	used bool
	// branches are the blocks entered on `err != nil`, alone or in a larger
	// condition.
	branches []branch
	// boolean is the first other comparison with nil.
	boolean ast.Node
}

// block stops at a statement that rebinds the variable: what follows speaks of
// the new value.
func (m *mentions) block(list []ast.Stmt) {
	for _, s := range list {
		m.stmt(s)
		if rebinds(s, m.name) {
			return
		}
	}
}

func (m *mentions) stmt(s ast.Stmt) {
	switch s := s.(type) {
	case nil:
	case *ast.AssignStmt:
		for _, l := range s.Lhs {
			if _, plain := l.(*ast.Ident); !plain {
				m.expr(s, l)
			}
		}
		for _, r := range s.Rhs {
			m.expr(s, r)
		}
	case *ast.ReturnStmt:
		m.used = m.used || m.bare && len(s.Results) == 0
		m.expr(s, s)
	case *ast.BlockStmt:
		m.block(s.List)
	case *ast.LabeledStmt:
		m.stmt(s.Stmt)
	case *ast.IfStmt:
		m.branching(s)
	case *ast.ForStmt, *ast.RangeStmt:
		m.loop(s)
	case *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
		m.selection(s)
	default:
		m.expr(s, s)
	}
}

func (m *mentions) branching(s *ast.IfStmt) {
	if m.init(s.Init) {
		return
	}
	m.condition(s, s.Cond, s.Body)
	m.block(s.Body.List)
	m.stmt(s.Else)
}

func (m *mentions) loop(s ast.Stmt) {
	switch s := s.(type) {
	case *ast.ForStmt:
		if m.init(s.Init) {
			return
		}
		if s.Cond != nil {
			m.expr(s, s.Cond)
		}
		m.stmt(s.Post)
		m.block(s.Body.List)
	case *ast.RangeStmt:
		m.expr(s, s.X)
		m.block(s.Body.List)
	}
}

func (m *mentions) selection(s ast.Stmt) {
	switch s := s.(type) {
	case *ast.SwitchStmt:
		if m.init(s.Init) {
			return
		}
		if s.Tag != nil {
			m.expr(s, s.Tag)
		}
		m.clauses(s.Body, s.Tag == nil)
	case *ast.TypeSwitchStmt:
		if m.init(s.Init) {
			return
		}
		m.stmt(s.Assign)
		m.clauses(s.Body, false)
	case *ast.SelectStmt:
		m.clauses(s.Body, false)
	}
}

// init reads an initializer and reports whether it rebinds the variable, which
// then is another one for the whole statement.
func (m *mentions) init(s ast.Stmt) bool {
	if s == nil {
		return false
	}
	m.stmt(s)
	return rebinds(s, m.name)
}

func (m *mentions) clauses(body *ast.BlockStmt, conditions bool) {
	for _, c := range body.List {
		switch c := c.(type) {
		case *ast.CaseClause:
			for _, e := range c.List {
				if conditions {
					m.condition(c, e, &ast.BlockStmt{List: c.Body})
				} else {
					m.expr(c, e)
				}
			}
			m.block(c.Body)
		case *ast.CommClause:
			if !m.init(c.Comm) {
				m.block(c.Body)
			}
		}
	}
}

// condition reads the condition that leads into body.
func (m *mentions) condition(at ast.Node, cond ast.Expr, body *ast.BlockStmt) {
	inner := mentions{name: m.name}
	inner.expr(at, cond)
	m.used = m.used || inner.used
	if inner.boolean == nil {
		return
	}
	if entersOnError(cond, m.name, false) {
		m.branches = append(m.branches, branch{at: at, body: body})
	} else if m.boolean == nil {
		m.boolean = at
	}
}

// entersOnError reports whether a condition holds a comparison that is true
// for a failed read, reading a negation the other way round.
func entersOnError(e ast.Expr, name string, negated bool) bool {
	switch e := e.(type) {
	case *ast.ParenExpr:
		return entersOnError(e.X, name, negated)
	case *ast.UnaryExpr:
		return e.Op == token.NOT && entersOnError(e.X, name, !negated)
	case *ast.BinaryExpr:
		if isNilTest(e, name) {
			return (e.Op == token.NEQ) != negated
		}
		return entersOnError(e.X, name, negated) || entersOnError(e.Y, name, negated)
	}
	return false
}

// expr reads an expression, or a statement that holds no block.
func (m *mentions) expr(at, e ast.Node) {
	ast.Inspect(e, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.BinaryExpr:
			if isNilTest(n, m.name) {
				if m.boolean == nil {
					m.boolean = at
				}
				return false
			}
		case *ast.SelectorExpr:
			m.expr(at, n.X)
			return false
		case *ast.KeyValueExpr:
			m.expr(at, n.Value)
			return false
		case *ast.FuncLit:
			inner := mentions{name: m.name}
			inner.block(n.Body.List)
			m.used = m.used || inner.used || len(inner.branches) > 0 || inner.boolean != nil
			return false
		case *ast.Ident:
			m.used = m.used || n.Name == m.name
		}
		return true
	})
}

// isNilTest reports whether an expression compares the variable with nil.
func isNilTest(e *ast.BinaryExpr, name string) bool {
	if e.Op != token.NEQ && e.Op != token.EQL {
		return false
	}
	x, ok := e.X.(*ast.Ident)
	y, isIdent := e.Y.(*ast.Ident)
	return ok && isIdent && x.Name == name && y.Name == "nil"
}

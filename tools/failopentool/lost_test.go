package main

import "testing"

// TestAnalyze_LostErrors covers the ways the error of a read is lost beside a
// bare `err != nil`, each next to the form that keeps it.
func TestAnalyze_LostErrors(t *testing.T) {
	t.Parallel()

	const log = `
func (d D) note(id string) error {
	_, err := d.Rows.Find(ctx, id)
	if err != nil {
		d.logger.Warn("row", "err", err)
	}
	return err
}

func (d D) quiet(id string) error {
	_, err := d.Rows.Find(ctx, id)
	return err
}
`
	for name, tc := range map[string]struct {
		body string
		want []string
	}{
		"or in the condition": {`	r, err := d.Rows.Find(ctx, id)
	if err != nil || r == nil {
		return false
	}
	return true`, []string{"Rows.Find"}},
		"or, with a stand-in returned": {`	r, err := d.Rows.Find(ctx, id)
	if r == nil || err != nil {
		return d.fallback
	}
	return r.ok`, []string{"Rows.Find"}},
		"negated and": {`	r, err := d.Rows.Find(ctx, id)
	if !(err == nil && r.ok) {
		return false
	}
	return true`, []string{"Rows.Find"}},
		"or, logged": {`	r, err := d.Rows.Find(ctx, id)
	if err != nil || r == nil {
		log(err)
		return false
	}
	return true`, nil},
		"classified in the condition": {`	_, err := d.Rows.Find(ctx, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		panic("down")
	}
	return err == nil`, nil},
		"tagless switch": {`	_, err := d.Rows.Find(ctx, id)
	switch {
	case err != nil:
		return false
	}
	return true`, []string{"Rows.Find"}},
		"boolean kept": {`	r, err := d.Rows.Find(ctx, id)
	ok := err == nil && r.ok
	if !ok {
		return false
	}
	return true`, []string{"Rows.Find"}},
		"boolean kept, logged after": {`	r, err := d.Rows.Find(ctx, id)
	ok := err == nil && r.ok
	if !ok {
		log(err)
	}
	return ok`, nil},
		"boolean returned": {`	r, err := d.Rows.Find(ctx, id)
	return err == nil && r.ok`, []string{"Rows.Find"}},
		"success branch only": {`	if r, err := d.Rows.Find(ctx, id); err == nil && r.ok {
		return true
	}
	return false`, []string{"Rows.Find"}},
		"success branch, fault in the else": {`	if r, err := d.Rows.Find(ctx, id); err == nil {
		return r.ok
	} else {
		log(err)
	}
	return false`, nil},
		"a new error of the same name": {`	r, err := d.Rows.Find(ctx, id)
	ok := err == nil && r.ok
	if err := d.other(); err != nil {
		log(err)
	}
	return ok`, []string{"Rows.Find"}},
		"overwritten": {`	_, err := d.Rows.Find(ctx, id)
	err = d.other()
	log(err)
	return true`, []string{"Rows.Find"}},
		"assigned in a branch, returned after it": {`	var err error
	if id != "" {
		_, err = d.Rows.Find(ctx, id)
	}
	log(err)
	return true`, nil},
		"blank": {`	r, _ := d.Rows.Find(ctx, id)
	return r.ok`, []string{"Rows.Find"}},
		"blank only result, helper logs": {`	_ = d.note(id)
	return true`, nil},
		"blank only result, helper does not log": {`	_ = d.quiet(id)
	return true`, []string{"d.quiet"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantCallees(t, analyzeAll(t, map[string]string{
				"internal/x/x.go": "package x\n\nfunc has(d D, id string) bool {\n" + tc.body + "\n}\n" + log,
			}), tc.want...)
		})
	}
}

// TestAnalyze_AcceptsABareReturnOfTheNamedError keeps the error a bare return
// hands back out of the report.
func TestAnalyze_AcceptsABareReturnOfTheNamedError(t *testing.T) {
	t.Parallel()
	wantCallees(t, analyze(t, `package x

func load(d D, id string) (r *R, err error) {
	r, err = d.Rows.Find(ctx, id)
	return
}
`))
}

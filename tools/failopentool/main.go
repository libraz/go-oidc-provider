// Command failopentool reports places that lose a storage failure and go on as
// if the store had answered.
//
// Five audits in a row found the same defect in a different place: a
// store read fails, the caller treats the error as "there is no such
// record", and the request proceeds as though the absent thing were
// genuinely absent. A session lookup that cannot reach the backend
// becomes "not signed in"; a grant lookup that times out becomes "no
// consent"; a delete that failed becomes a success response. Each was
// fixed on its own; nothing stopped the sixth.
//
// The gate follows the error of a storage read, or of a helper that returns
// one's error, to the end of its scope. It reports the read when nothing
// returns, wraps, classifies or logs the error, and a branch on `err != nil`
// answers for it, a boolean such as `ok := err == nil && covered` stands for it,
// or nothing looks at it. An error dropped with `_` is reported unless it is the
// call's only result and the helper logs it. A condition may hold more than the
// comparison. A call whose results are all ignored is errcheck's to report.
//
// A read is a method of op/store, an exported function of internal/lookup, or
// anything in the library that returns the error of one unchanged or wrapped,
// however many calls deep. A call that is given a function literal returning
// such an error, a transaction for example, counts as well.
//
// The gate has no types. It takes a method for a read by its name and its
// numbers of arguments and results, so a method that touches no store can be
// reported because another one has the same shape; such a branch gets a row in
// the allowlist. It does not see an error that arrives through a struct field,
// a channel, or a function value that is not a local variable. Where the
// function is an embedder's, its contract can lose the error on purpose: any
// error of an authorization detail's Validate or of ValidateMetadata refuses
// the request, and that of a CloneDetectionHandler is dropped.
//
// It does not read op/store/contract, a test harness whose discarded reads
// answer no caller.
//
// Usage:
//
//	failopentool -root <repo>
package main

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/libraz/go-oidc-provider/tools/internal/gatekit"
)

// allowlistPath is where deliberate exceptions live, relative to root.
const allowlistPath = "api/failopen.txt"

// The floors are nine tenths of what the tree holds. Fewer means the parse or
// the walk missed a part of it, not that it shrank.
const (
	minStoreMethods = 34
	minFiles        = 675
	minHelpers      = 335
)

// skippedDirs are directories the walk never descends into. op/store/contract
// is a test harness: it answers no caller, and drops errors to warm a store up.
func skippedDirs() map[string]bool {
	return gatekit.SkipDirs("vendor", "conformance", "contract")
}

func main() {
	root := flag.String("root", ".", "repository root")
	flag.Parse()
	if err := run(*root); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(root string) error {
	allowed, err := loadAllowlist(filepath.Join(root, allowlistPath))
	if err != nil {
		return err
	}

	methods, err := loadStoreMethods(root)
	if err != nil {
		return err
	}
	if len(methods) < minStoreMethods {
		return fmt.Errorf("failopentool: found %d store read methods (want at least %d): "+
			"the parse is broken, not the interfaces", len(methods), minStoreMethods)
	}

	sources, err := parseLibrary(root)
	if err != nil {
		return err
	}
	scanned := len(sources)

	if scanned < minFiles {
		return fmt.Errorf("failopentool: scanned %d library files (want at least %d): the walk is broken, not the tree",
			scanned, minFiles)
	}

	known := newReads(methods)
	known.addHelpers(sources)
	if n := known.helpers(); n < minHelpers {
		return fmt.Errorf("failopentool: found %d functions that return a storage read's error (want at least %d): "+
			"the helper search is broken, not the tree", n, minHelpers)
	}
	var findings []Finding
	for _, src := range sources {
		findings = append(findings, Analyze(src, known)...)
	}

	kept := keep(findings, allowed)
	stale := allowed.Unused()
	fmt.Printf("failopentool: %d library files scanned, %d store methods, %d helpers followed, %d allowlisted\n",
		scanned, len(methods), known.helpers(), len(allowed.Rows))
	if len(kept) == 0 && len(stale) == 0 {
		fmt.Println("failopentool: OK")
		return nil
	}
	for _, f := range kept {
		fmt.Fprintln(os.Stderr, "  - "+f.String())
	}
	for _, key := range stale {
		fmt.Fprintf(os.Stderr, "  - %s: allowlisted but nothing here answers negatively any more; drop the row — recorded reason: %s\n",
			key, allowed.Rows[key])
	}
	return fmt.Errorf("%d fail-open finding(s), %d stale allowlist row(s)", len(kept), len(stale))
}

// parseLibrary parses the library sources under root.
func parseLibrary(root string) ([]source, error) {
	var sources []source
	fset := token.NewFileSet()
	err := gatekit.ParseGoFiles(root, fset, gatekit.ParseOptions{
		SkipDirs: skippedDirs(),
		Mode:     parser.SkipObjectResolution,
		Keep:     gatekit.LibraryFile,
	}, func(f gatekit.File) error {
		sources = append(sources, newSource(f.Rel, fset, f.Syntax))
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("failopentool: walk %q: %w", root, err)
	}
	return sources, nil
}

// keep drops the allowlisted findings and orders the rest so a failure
// names the same site first on every run. A row excuses one finding: the
// second with its key asks for a row that ends in "#2".
func keep(findings []Finding, allowed *gatekit.Allowlist[string]) []Finding {
	findings = slices.Clone(findings)
	slices.SortFunc(findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line))
	})
	seen := map[string]int{}
	kept := make([]Finding, 0, len(findings))
	for _, f := range findings {
		key := f.Key()
		seen[key]++
		if n := seen[key]; n > 1 {
			key = fmt.Sprintf("%s#%d", key, n)
		}
		if !allowed.Allows(key) {
			f.Detail += " (allowlist key " + key + ")"
			kept = append(kept, f)
		}
	}
	return kept
}

// loadAllowlist reads the deliberate exceptions, one row per place, each
// carrying a reason. Each row is `<file>:<function>:<call> TAB <reason>`; a row
// without a reason is rejected, because an exception nobody had to justify is
// how this class survives a review.
//
// A row [keep] never consulted is reported as stale rather than left to
// accumulate silently; see [gatekit.Allowlist].
func loadAllowlist(path string) (*gatekit.Allowlist[string], error) {
	al, err := gatekit.LoadAllowlist(path, func(text string) (string, string, error) {
		parts := strings.SplitN(strings.TrimRight(text, " \t"), "\t", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[1]) == "" {
			return "", "", errors.New("row needs '<file>:<function>:<call> TAB <reason>'")
		}
		return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), nil
	})
	if err != nil {
		return nil, fmt.Errorf("failopentool: %w", err)
	}
	return al, nil
}

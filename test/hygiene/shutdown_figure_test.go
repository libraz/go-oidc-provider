package hygiene_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/backchannel"
	"github.com/libraz/go-oidc-provider/internal/timex"
)

// longestRequest is the most detached work one request can owe with the
// default limits: the deletion of a dynamically registered client, whose
// clean-up, logout fan-out and hooks follow one another.
const longestRequest = timex.DetachTimeout + backchannel.DefaultFanOutBudget + timex.DetachTimeout

// shutdownFigures lists where the time to allow for Provider.Shutdown is
// written down, with every form it takes there. An embedder copies it from any
// of them, so each has to follow the limits.
var shutdownFigures = map[string][]string{
	"op/op.go":                           {`Allow at least (\d+) seconds`},
	"op/doc.go":                          {`within\((\d+)\*time\.Second, srv\.Shutdown\)`, `within\((\d+)\*time\.Second, provider\.Shutdown\)`, `explains the (\d+) seconds`},
	"cmd/op-demo/main.go":                {`const shutdownTimeout = (\d+) \* time\.Second`},
	"examples/internal/serve/serve.go":   {`const shutdownTimeout = (\d+) \* time\.Second`},
	"examples/53-production-sql/main.go": {`const shutdownTimeout = (\d+) \* time\.Second`},
	"sample/main.go":                     {`const shutdownTimeout = (\d+) \* time\.Second`},
}

// TestShutdownFigure_FollowsTheLimits fails when a limit of detached work
// changes and a documented shutdown time does not.
func TestShutdownFigure_FollowsTheLimits(t *testing.T) {
	t.Parallel()

	for file, forms := range shutdownFigures {
		src, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(file)))
		if err != nil {
			t.Fatal(err)
		}
		for _, form := range forms {
			found := regexp.MustCompile(form).FindAllSubmatch(src, -1)
			if len(found) != 1 {
				t.Errorf("%s: %d matches of %q, want one", file, len(found), form)
				continue
			}
			seconds, err := strconv.Atoi(string(found[0][1]))
			if err != nil {
				t.Fatal(err)
			}
			if got := time.Duration(seconds) * time.Second; got != longestRequest {
				t.Errorf("%s says %v for %q, but one request can owe %v of work", file, got, form, longestRequest)
			}
		}
	}
}

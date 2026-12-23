package argon2id_test

import (
	"testing"

	"github.com/libraz/go-oidc-provider/internal/argon2id"
)

func TestPHCParams_CheaperThanDefault(t *testing.T) {
	t.Parallel()

	const mib = 1024
	for _, tc := range []struct {
		name              string
		memory, iteration uint32
		lanes             uint8
		want              bool
	}{
		{"default", 64 * mib, 3, 1, false},
		{"less memory", 19 * mib, 3, 1, true},
		{"fewer iterations", 64 * mib, 2, 1, true},
		{"less of both", 19 * mib, 2, 1, true},
		{"less memory, more iterations, same work", 32 * mib, 6, 1, false},
		{"less memory, more iterations, more work", 32 * mib, 8, 1, false},
		{"fewer iterations, more memory, more work", 1024 * mib, 2, 1, false},
		{"fewer iterations, more memory, less work", 80 * mib, 2, 1, true},
		{"more lanes", 64 * mib, 3, 4, false},
	} {
		p := argon2id.PHCParams{Memory: tc.memory, Iterations: tc.iteration, Parallelism: tc.lanes}
		if got := p.CheaperThan(argon2id.DefaultParams()); got != tc.want {
			t.Errorf("%s: CheaperThan = %v, want %v", tc.name, got, tc.want)
		}
	}
}

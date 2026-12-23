package op

import (
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/libraz/go-oidc-provider/internal/weburi"
)

// publishedURLRules selects what a published URL may be besides https.
type publishedURLRules struct {
	anyHTTP      bool // plain http on any host
	loopbackHTTP bool // plain http on a loopback host, for development
	fragment     bool
}

// publishedURLProblem reports why the OP may not publish raw, a URL it does not
// serve itself, as text that completes a sentence starting with the option's
// member; it is empty for a URL that may.
func publishedURLProblem(raw string, rules publishedURLRules) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || !rules.admitScheme(u) {
		return "must be " + rules.schemes()
	}
	if u.User != nil {
		return "must not contain userinfo"
	}
	if !rules.fragment && strings.Contains(raw, "#") {
		return "must not contain a fragment"
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return "must use a port between 1 and 65535"
		}
	}
	return weburi.Problem(raw)
}

func (r publishedURLRules) admitScheme(u *url.URL) bool {
	switch u.Scheme {
	case "https":
		return true
	case "http":
		return r.anyHTTP || r.loopbackHTTP && isLoopbackName(u.Hostname())
	}
	return false
}

func (r publishedURLRules) schemes() string {
	switch {
	case r.anyHTTP:
		return "an absolute http or https URL"
	case r.loopbackHTTP:
		return "an absolute https URL (http is allowed only for loopback development hosts)"
	}
	return "an absolute https URL"
}

func isLoopbackName(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

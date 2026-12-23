// Package weburi holds the rule for a URI the OP stores or publishes.
package weburi

import (
	"net/netip"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/libraz/go-oidc-provider/internal/displaytext"
	"github.com/libraz/go-oidc-provider/internal/httpx"
)

// Problem reports why raw may not be stored or published, as text that
// completes a sentence starting with the member name; it is empty for a URI
// that may. raw must not hold a character a URI cannot carry (RFC 3986,
// plus brackets in path and query), and an http or https host must read the
// same to a browser. A value that does not parse, and
// whether it is absolute, its scheme, userinfo and fragment, are left to the
// caller.
func Problem(raw string) string {
	u, err := url.Parse(raw) // decodes the host
	if err != nil {
		return ""
	}
	if displaytext.HasDirectionControl(u.Host) {
		return "host must not contain a direction control character"
	}
	if u.Host != "" && (u.Scheme == "https" || u.Scheme == "http") {
		if problem := hostProblem(u.Hostname()); problem != "" {
			return problem
		}
	}
	if !httpx.IsURI(raw) {
		return "must hold only what a URI can carry (RFC 3986, plus brackets in path and query): percent-encode every character outside ASCII and any space, quote, backslash or one of < > ^ ` { | }"
	}
	return ""
}

// hostProblem admits a canonical IP address, or ASCII labels that do not end in
// a number: a browser folds other characters and reads such a number as an IPv4
// address, so it goes to another host than the one written.
func hostProblem(host string) string {
	if strings.Contains(host, ":") {
		return ipv6Problem(host)
	}
	if strings.ContainsFunc(host, func(r rune) bool { return r >= utf8.RuneSelf }) {
		return "host must be ASCII; write it in its xn-- form"
	}
	for label := range strings.SplitSeq(strings.TrimSuffix(host, "."), ".") {
		if label == "" || strings.Trim(label, hostLabelBytes) != "" {
			return "host must be labels of ASCII letters, digits, hyphens and underscores, separated by dots"
		}
	}
	if BrowserReadsOtherHost(host) {
		return "host ends in a number, so it must be an IPv4 address of four decimal numbers"
	}
	return ""
}

func ipv6Problem(host string) string {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "host is not an IPv6 address"
	}
	if canonical := ip.WithZone("").String(); canonical != host {
		return "host must be the IPv6 address in its canonical form, without a zone: " + httpx.EchoValue("["+canonical+"]")
	}
	return ""
}

const hostLabelBytes = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"

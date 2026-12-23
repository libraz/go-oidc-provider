// Package netsec hosts the SSRF deny-list and the hardened
// [*http.Client] every outbound RP-controlled fetcher in the OP shares.
//
// The library reaches RP-controlled URLs for a client's jwks_uri, a JAR
// request_uri, a sector_identifier_uri, a client ID metadata document,
// back-channel logout delivery and Shared Signals push delivery. Every
// path converges here, through internal/securefetch, so the deny-list
// cannot drift between fetchers and a single audit can locate every
// outbound socket the OP opens against an attacker-influenced URL.
//
// # Threat model
//
// The fetchers defend against three escalations of the same SSRF
// pattern:
//
//  1. The RP registers a URL whose host is a literal private address
//     (127.0.0.1, 10.0.0.0/8, 169.254.169.254). Caught by the syntactic
//     check on [*url.URL.Hostname].
//  2. The RP registers a URL whose host is a public name that resolves
//     (at registration time) to a private address. Caught by the
//     pre-dial DNS lookup ([net.DefaultResolver.LookupIPAddr]).
//  3. The RP serves a public name whose authoritative DNS hands out a
//     public IP at lookup time and then a private IP a millisecond
//     later — the "DNS rebinding" pattern. Caught by [Dialer.Control],
//     which re-checks the resolved address at the moment the kernel
//     hands the socket to the runtime.
//
// The cloud-metadata addresses (see [IsCloudMetadataIP]) are
// rejected even when [Options.AllowPrivate] is true. The opt-in is
// scoped to lab / on-prem private networks; unrestricting metadata
// addresses would expose every cloud deployment to credential
// disclosure via SSRF, which is the opposite of the option's intent.
//
// # Opt-in width
//
// Two opt-ins release the deny-list, and they are deliberately not the
// same size. [Options.AllowPrivate] admits the whole private range for
// a deployment whose RPs genuinely live on a private LAN;
// [Options.AllowLoopback] admits loopback only, for a caller whose
// documented promise is "reaches a stub on a loopback port". A caller
// that needs the narrow promise MUST NOT reach for the wide flag: the
// gate is the only thing standing between an RP-registered URL and
// RFC 1918 space. Both flags converge on [Options.classifyAddr], so
// the URL-time, DNS-time, dial-time and redirect checks cannot drift
// into disagreeing about what an opt-in means.
//
// # Redirects
//
// [NewHTTPClient] caps redirects at [Options.MaxRedirects] (default 0)
// and re-runs the deny-list against every Location target so a peer
// cannot use a 30x to bypass the gate. A redirect to a deny-listed
// host returns a non-nil error from [http.Client.CheckRedirect] so the
// caller surfaces the rejection rather than silently following. A
// caller hook ([Options.CheckRedirect]) is layered on this check and
// can only add a veto.
//
// # Response caps
//
// [NewHTTPClient] reads at most 64 KiB of response headers, or less when
// the caller's transport sets a smaller limit. It does not cap the body:
// the right limit varies by document type, so the fetcher sets it.
package netsec

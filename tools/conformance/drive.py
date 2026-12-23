from __future__ import annotations

import html as htmllib
import os
import re
import sys
from dataclasses import dataclass
from http.cookiejar import CookieJar

from . import ofcs
from .paths import ISSUER, RENDER_DIR


@dataclass
class DriveOptions:
    user: str = "demo"
    password: str = "demo"
    runner_id: str | None = None
    cookies: CookieJar | None = None
    reject: bool = False
    double_visit: bool = False


_OFCS_CALLBACK_RE = re.compile(r"^https://localhost\.emobix\.co\.uk:8443/")


def _extract_field(html: bytes, name: str) -> str:
    pat = rf'name="{re.escape(name)}" value="([^"]*)"'
    m = re.search(pat.encode("ascii"), html)
    return m.group(1).decode("utf-8") if m else ""


def _hidden_fields(page: bytes) -> dict[str, str]:
    """Return every hidden input of a page, as a browser would submit it."""
    return {
        m.group(1).decode("utf-8"): htmllib.unescape(m.group(2).decode("utf-8"))
        for m in _HIDDEN_INPUT_RE.finditer(page)
    }


def _has_approved_scopes_input(html: bytes) -> bool:
    # The consent template renders an approved_scopes hidden input,
    # even when the value happens to be empty. Detect by name alone so
    # the empty-scope edge case still routes to the consent POST path.
    return bool(re.search(rb'name="approved_scopes"', html))


def _save_render_html(runner_id: str, kind: str, body: bytes) -> None:
    if not body:
        return
    RENDER_DIR.mkdir(parents=True, exist_ok=True)
    n = 1
    while (RENDER_DIR / f"{runner_id}-{kind}-{n}.html").exists():
        n += 1
    (RENDER_DIR / f"{runner_id}-{kind}-{n}.html").write_bytes(body)


def _forward_implicit_bridge(redirect: str, callback_html: bytes | None) -> None:
    if callback_html is None:
        sys.stdout.write(f"[drive forward] GET {redirect}\n")
        sys.stdout.flush()
        _, _, callback_html = ofcs.get_with_redirects(redirect)
    if not callback_html:
        sys.stdout.write("[drive forward] callback page empty\n")
        return
    m = re.search(rb"implicit\\?/[A-Za-z0-9]+", callback_html)
    if not m:
        sys.stdout.write("[drive forward] callback page has no implicit-bridge URL\n")
        return
    impl = m.group(0).decode("ascii").replace("\\", "")
    alias_base = re.sub(r"/callback\?.*$", "", redirect)
    if (
        "?code=" in redirect
        or "&code=" in redirect
        or "?error=" in redirect
        or "&error=" in redirect
    ):
        # Empty values for code/state without a leading "?". OFCS parses
        # the body as a raw query string so a leading "?" would corrupt
        # the first key. FAPI 2.0 conditions require callback_params.code
        # to be a string (not JsonNull); explicit empty strings keep
        # RejectAuthCodeInUrlFragment happy.
        query = "code=&state="
    else:
        query = re.sub(r"^[^?]*\?", "", redirect)
    url = f"{alias_base}/{impl}"
    sys.stdout.write(f"[drive forward] POST {url}\n")
    status, _, _ = ofcs.request(
        "POST",
        url,
        body=query,
        headers={"Content-Type": "text/plain"},
    )
    sys.stdout.write(f"[drive forward] implicit_post={status}\n")


_FORM_ACTION_RE = re.compile(rb'<form[^>]*action="([^"]+)"', re.IGNORECASE)
_HIDDEN_INPUT_RE = re.compile(rb'name="([^"]+)" value="([^"]*)"')


def _is_ofcs_form_post(body: bytes) -> bool:
    """Report whether body is a form_post response aimed at OFCS.

    Distinguishes the auto-submit document of OIDC Core Form Post
    Response Mode 1.0 from the OP's own interaction and error pages,
    which also contain forms. Only a form whose action is the OFCS
    callback is an authorization response; anything else is a page the
    driver is supposed to fill in and submit itself.
    """
    if not body:
        return False
    m = _FORM_ACTION_RE.search(body)
    if not m:
        return False
    action = m.group(1).decode("utf-8", "replace").replace("&amp;", "&")
    return bool(_OFCS_CALLBACK_RE.match(action))


def _forward_form_post(body: bytes, cookies: CookieJar) -> None:
    """Process an OIDC Core Form Post Response Mode 1.0 body.

    The OP returns 200 with a self-submitting HTML form whose action is
    the OFCS callback URL and whose hidden inputs are the authorization
    response parameters (code/state/iss for success, error/* for
    failure). A real browser auto-submits the form on load. This helper
    replays that submit programmatically so the OFCS test driver
    receives the parameters and can resume.
    """
    action_m = _FORM_ACTION_RE.search(body)
    if not action_m:
        sys.stdout.write("[drive form_post] no <form action> in body\n")
        return
    action = action_m.group(1).decode("utf-8").replace("&amp;", "&")
    if not _OFCS_CALLBACK_RE.match(action):
        sys.stdout.write(f"[drive form_post] action {action} is not an OFCS callback\n")
        return
    fields: dict[str, str] = {}
    for m in _HIDDEN_INPUT_RE.finditer(body):
        name = m.group(1).decode("utf-8")
        if name in {"approved_scopes", "state_ref", "csrf_token"}:
            continue
        value = m.group(2).decode("utf-8").replace("&amp;", "&")
        fields[name] = value
    if not fields:
        sys.stdout.write("[drive form_post] no hidden inputs found\n")
        return
    sys.stdout.write(f"[drive form_post] POST {action} fields={sorted(fields)}\n")
    status, _, callback_body = ofcs.post_form(
        action,
        fields=fields,
        cookies=cookies,
        follow_redirects=True,
    )
    sys.stdout.write(f"[drive form_post] callback_post={status}\n")
    if not callback_body:
        sys.stdout.write("[drive form_post] callback body empty\n")
        return
    # Reuse the implicit-bridge logic. The callback URL is the alias
    # base; use a pseudo-redirect that carries 'code=' so the bridge
    # POST body matches what FAPI 2.0 condition RejectAuthCodeInUrlFragment
    # expects (empty code/state pair keeps the JsonNull check happy).
    pseudo_redirect = action + "?code=" + fields.get("code", "")
    _forward_implicit_bridge(pseudo_redirect, callback_body)


def drive(auth_url: str, opts: DriveOptions) -> None:
    """Walk one OFCS authorize URL through op-demo's SSR interaction."""
    # NB: empty CookieJar is falsy (its __len__ returns 0), so `or
    # CookieJar()` would silently mint a fresh jar on the first drive
    # and lose every cookie set during it. Identity check is required.
    cookies = opts.cookies if opts.cookies is not None else CookieJar()

    if opts.double_visit and opts.runner_id:
        sys.stdout.write("[drive pre] register two browser visits for reuse-before-auth\n")
        for n in (1, 2):
            status = ofcs.browser_visit(opts.runner_id, auth_url)
            sys.stdout.write(f"[drive pre] visit#{n}={status}\n")

    sys.stdout.write(f"[drive 1/3] GET {auth_url}\n")
    # Mirror what a real browser sends so the OP picks the HTML
    # error path on pre-redirect-trust failures (invalid_request_uri,
    # invalid client_id). Without an Accept header the OP falls back
    # to the JSON envelope, which OFCS reviewers cannot meaningfully
    # render as a screenshot.
    _, final_url, body = ofcs.get_with_redirects(
        auth_url,
        cookies=cookies,
        headers={"Accept": "text/html,application/xhtml+xml"},
    )

    if opts.runner_id:
        _save_render_html(opts.runner_id, "login", body)

    if _OFCS_CALLBACK_RE.match(final_url):
        # Direct OP -> OFCS callback redirect, no SSR prompt to walk.
        # Covers both error responses (response_type missing) and
        # success responses where the OP recognised an existing session
        # (prompt=none, prompt=login on a re-authenticated cookie).
        sys.stdout.write("[drive 1/3] /authorize landed on OFCS callback (no prompt)\n")
        _forward_implicit_bridge(final_url, body)
        return

    if _is_ofcs_form_post(body):
        # The same "no prompt to walk" case as the branch above, in
        # form_post response mode. There is no redirect to recognise
        # here because a form_post response never leaves the OP's own
        # URL: /authorize answers 200 with the auto-submit document
        # that a browser would post to the callback. Without this the
        # driver falls through to the interaction-page parser, finds no
        # state_ref, and gives up — which is how prompt=none,
        # id_token_hint, and max_age re-authorization legs stall in
        # WAITING under form_post while passing in redirect mode.
        sys.stdout.write("[drive 1/3] /authorize returned a form_post response (no prompt)\n")
        _forward_form_post(body, cookies)
        return

    if b'"error":' in body or b'id="op-error"' in body:
        # Either the JSON envelope or the HTMLDriver's data-attribute
        # error page. Both signal "OP refused before redirect" — leave
        # the rendered HTML in place so review.resolve uploads it as
        # the OFCS REVIEW screenshot, then return.
        sys.stdout.write("[drive 1/3] /authorize returned a pre-redirect error; OFCS will rule via REVIEW\n")
        return

    state_ref = _extract_field(body, "state_ref")
    csrf = _extract_field(body, "csrf_token")
    if not state_ref or not csrf or not final_url:
        sys.stdout.write("[drive] failed to parse interaction state from initial prompt\n")
        return
    interaction_url = final_url
    sys.stdout.write(f"[drive 1/3] interaction_url={interaction_url}\n")

    if opts.reject:
        sys.stdout.write(f"[drive reject] DELETE {interaction_url}\n")
        # Cancelling is a state change, so the interaction endpoint holds it
        # to the same double-submit gate as the POSTs: an allowed Origin plus
        # the token the prompt issued. A DELETE carries no form body, so the
        # token travels in the header half of the pattern — the same channel
        # the SPA uses.
        status, hdrs, _ = ofcs.request(
            "DELETE",
            interaction_url,
            cookies=cookies,
            headers={"Origin": ISSUER, "X-CSRF-Token": csrf},
            follow_redirects=False,
        )
        loc = hdrs.get("Location") or ""
        sys.stdout.write(f"[drive reject] response={status} {loc}\n")
        if not loc or not _OFCS_CALLBACK_RE.match(loc):
            sys.stdout.write("[drive reject] no OFCS callback redirect; aborting\n")
            return
        _forward_implicit_bridge(loc, None)
        return

    # If the initial prompt already carries an approved_scopes hidden
    # input, the OP recognised an existing session and skipped straight
    # to consent (the second-client subtests in OFCS happy-flow / refresh
    # plans hit this — different client, same browser session). Go
    # directly to the consent POST instead of submitting credentials,
    # which would fail "consent: approved_scopes field is missing".
    initial_approved = _extract_field(body, "approved_scopes")
    if initial_approved or _has_approved_scopes_input(body):
        sys.stdout.write(
            f"[drive 2/2] POST consent (approved_scopes={initial_approved}) — session reused\n"
        )
        reuse_status, reuse_location, reuse_body = ofcs.post_form(
            interaction_url,
            fields=_hidden_fields(body),
            headers={"Origin": ISSUER},
            cookies=cookies,
        )
        sys.stdout.write(f"[drive 2/2] response={reuse_status} {reuse_location or ''}\n")
        if reuse_status == 200 and _is_ofcs_form_post(reuse_body):
            _forward_form_post(reuse_body, cookies)
            return
        if not reuse_location or not _OFCS_CALLBACK_RE.match(reuse_location):
            sys.stdout.write("[drive] no OFCS callback redirect; aborting\n")
            return
        _forward_implicit_bridge(reuse_location, None)
        return

    sys.stdout.write(f"[drive 2/3] POST credentials (user={opts.user})\n")
    pwd_status, pwd_location, pwd_body = ofcs.post_form(
        interaction_url,
        fields={
            "state_ref": state_ref,
            "csrf_token": csrf,
            "username": opts.user,
            "password": opts.password,
        },
        headers={"Origin": ISSUER},
        cookies=cookies,
    )
    if pwd_location and _OFCS_CALLBACK_RE.match(pwd_location):
        sys.stdout.write(f"[drive 2/3] OP skipped consent (silent approval) — redirect={pwd_location}\n")
        _forward_implicit_bridge(pwd_location, None)
        return
    if pwd_status == 200 and _is_ofcs_form_post(pwd_body):
        sys.stdout.write("[drive 2/3] OP skipped consent (silent approval) — form_post body\n")
        _forward_form_post(pwd_body, cookies)
        return

    if opts.runner_id:
        _save_render_html(opts.runner_id, "consent", pwd_body)

    state_ref2 = _extract_field(pwd_body, "state_ref")
    approved = _extract_field(pwd_body, "approved_scopes")
    if not state_ref2:
        sys.stdout.write("[drive] login failed; consent prompt missing state_ref\n")
        sys.stdout.write(pwd_body[:2000].decode("utf-8", "replace") + "\n")
        return

    sys.stdout.write(f"[drive 3/3] POST consent (approved_scopes={approved})\n")
    final_status, final_location, final_body = ofcs.post_form(
        interaction_url,
        fields=_hidden_fields(pwd_body),
        headers={"Origin": ISSUER},
        cookies=cookies,
    )
    sys.stdout.write(f"[drive 3/3] response={final_status} {final_location or ''}\n")
    if final_status == 200 and _is_ofcs_form_post(final_body):
        # Form Post Response Mode 1.0 — the OP returned the auto-submit
        # body instead of a redirect.
        _forward_form_post(final_body, cookies)
        return
    if not final_location or not _OFCS_CALLBACK_RE.match(final_location):
        sys.stdout.write("[drive] no OFCS callback redirect; aborting\n")
        return
    _forward_implicit_bridge(final_location, None)


def cmd_drive(auth_url: str) -> int:
    """Standalone `drive <url>` entry — used for ad-hoc invocations."""
    opts = DriveOptions(
        user=os.environ.get("OFCS_DEMO_USER", "demo"),
        password=os.environ.get("OFCS_DEMO_PASS", "demo"),
        runner_id=os.environ.get("OFCS_RUNNER_ID") or None,
        reject=os.environ.get("OFCS_DRIVE_REJECT", "0") == "1",
        double_visit=os.environ.get("OFCS_DRIVE_DOUBLE_VISIT", "0") == "1",
    )
    drive(auth_url, opts)
    return 0

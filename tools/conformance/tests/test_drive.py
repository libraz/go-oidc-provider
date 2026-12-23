from __future__ import annotations

import io
import unittest
from contextlib import redirect_stdout
from unittest import mock

from tools.conformance import drive

INTERACTION = "https://op.example/oidc/interaction/1"
CALLBACK = "https://localhost.emobix.co.uk:8443/test/a/x/callback?code=c"

LOGIN_PAGE = (
    b'<form method="post"><input type="hidden" name="state_ref" value="s1">'
    b'<input type="hidden" name="csrf_token" value="t1">'
    b'<input type="text" name="username"></form>'
)
CONSENT_PAGE = (
    b'<form method="post"><input type="hidden" name="state_ref" value="s2">'
    b'<input type="hidden" name="csrf_token" value="t2">'
    b'<input type="hidden" name="approved_scopes" value="openid">'
    b'<input type="hidden" name="another_field" value="a&amp;b"></form>'
)
CONSENT_FIELDS = {
    "state_ref": "s2",
    "csrf_token": "t2",
    "approved_scopes": "openid",
    "another_field": "a&b",
}


class ConsentSubmissionTest(unittest.TestCase):
    """The consent answer carries every hidden input the page rendered."""

    def _drive(self, first_page: bytes, answers: list[tuple]) -> list[dict[str, str]]:
        with (
            mock.patch.object(
                drive.ofcs, "get_with_redirects", return_value=(200, INTERACTION, first_page)
            ),
            mock.patch.object(drive.ofcs, "post_form", side_effect=answers) as post,
            mock.patch.object(drive, "_forward_implicit_bridge") as forward,
            redirect_stdout(io.StringIO()),
        ):
            drive.drive("https://op.example/oidc/authorize", drive.DriveOptions())
        forward.assert_called_once_with(CALLBACK, None)
        return [call.kwargs["fields"] for call in post.call_args_list]

    def test_after_login(self) -> None:
        posted = self._drive(LOGIN_PAGE, [(200, None, CONSENT_PAGE), (302, CALLBACK, b"")])
        self.assertEqual(len(posted), 2)
        self.assertEqual(posted[1], CONSENT_FIELDS)

    def test_with_a_session(self) -> None:
        posted = self._drive(CONSENT_PAGE, [(302, CALLBACK, b"")])
        self.assertEqual(posted, [CONSENT_FIELDS])


if __name__ == "__main__":
    unittest.main()

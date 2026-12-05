import unittest
import http.cookiejar
from urllib.request import Request
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
import smoke


class BrowserHarnessTest(unittest.TestCase):
    def test_email_login_and_internal_redirect(self):
        state = None
        calls = []

        def response(browser, url, form=None, headers=None):
            nonlocal state
            calls.append(url)
            if len(calls) == 1:
                state = parse_qs(urlsplit(url).query)["state"][0]
                return 302, "/realms/rc-lab/login-actions/authenticate?session=opaque", b""
            if len(calls) == 2:
                return 200, "", b'<form id="kc-form-login" action="/realms/rc-lab/login-actions/authenticate"><input type="hidden" name="execution" value="x"></form>'
            self.assertEqual(form["username"], smoke.EMAIL)
            self.assertEqual(form["password"], "synthetic")
            self.assertEqual(form["execution"], "x")
            return 302, smoke.CALLBACK + "?state=" + state + "&code=synthetic-code", b""

        with patch.object(smoke, "request", side_effect=response):
            code, verifier = smoke.authorize("synthetic")
            self.assertEqual(code, "synthetic-code")
            self.assertGreaterEqual(len(verifier), 43)
        self.assertEqual(len(calls), 3)

    def test_offsite_redirect_rejected(self):
        with patch.object(smoke, "request", return_value=(302, "https://elsewhere.invalid/", b"")) as request:
            with self.assertRaisesRegex(RuntimeError, "outside disposable issuer"):
                smoke.authorize("synthetic")
            self.assertEqual(request.call_count, 1)

    def test_error_diagnostics_redact_values(self):
        result = smoke.classify(302, smoke.CALLBACK + "?error=invalid_target&state=SECRET", b"SECRET")
        self.assertEqual(result, "HTTP 302; OAuth error=invalid_target")
        self.assertNotIn("SECRET", smoke.classify(400, "", b'<p>SECRET</p>'))

    def test_secure_cookie_only_for_fixed_lab_origin(self):
        jar = http.cookiejar.CookieJar(policy=smoke.LoopbackCookiePolicy())
        jar.set_cookie(http.cookiejar.Cookie(
            version=0, name="AUTH_SESSION_ID", value="synthetic",
            port=None, port_specified=False, domain="127.0.0.1",
            domain_specified=False, domain_initial_dot=False,
            path="/realms/rc-lab", path_specified=True, secure=True,
            expires=None, discard=True, comment=None, comment_url=None,
            rest={"HttpOnly": None}, rfc2109=False))
        for url, expected in [
            (smoke.ORIGIN + "/realms/rc-lab/login-actions/authenticate", True),
            ("http://127.0.0.1:18081/realms/rc-lab/login-actions/authenticate", False),
            ("http://127.0.0.1:18080/other", False),
            ("http://localhost:18080/realms/rc-lab/login-actions/authenticate", False),
            ("http://example.invalid/realms/rc-lab/login-actions/authenticate", False),
        ]:
            with self.subTest(url=url):
                req = Request(url)
                jar.add_cookie_header(req)
                self.assertEqual(req.get_header("Cookie") == "AUTH_SESSION_ID=synthetic", expected)

    def test_realm_maps_real_subject(self):
        config = smoke.realm("synthetic", "synthetic-secret")
        client = next(c for c in config["clients"] if c["clientId"] == smoke.CLIENT)
        subject = next(m for m in client["protocolMappers"] if m["protocolMapper"] == "oidc-sub-mapper")
        self.assertEqual(subject["config"]["access.token.claim"], "true")
        self.assertEqual(subject["config"]["introspection.token.claim"], "true")

    def test_callback_path_must_match(self):
        self.assertFalse(smoke.callback_matches(smoke.CALLBACK + "/extra?code=x", smoke.CALLBACK))
        self.assertFalse(smoke.callback_matches(smoke.CALLBACK + "#code=x", smoke.CALLBACK))


if __name__ == "__main__":
    unittest.main()

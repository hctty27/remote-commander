#!/usr/bin/env python3
"""Disposable, loopback-only Keycloak integration test. Never uses real accounts."""
import base64
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit, parse_qs, urljoin, quote_plus
from urllib.request import build_opener, HTTPCookieProcessor, HTTPRedirectHandler, Request, ProxyHandler

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "deploy" / "auth-lab"
ORIGIN = "http://127.0.0.1:18080"
ISSUER = ORIGIN + "/realms/rc-lab"
BASE = ISSUER + "/protocol/openid-connect"
RESOURCE = "https://rc-lab.example.invalid/mcp"
CALLBACK = "http://127.0.0.1:18081/callback"
CLIENT = "rc-lab-public"
USER = "rc-lab-user"
EMAIL = "lab@example.invalid"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class LoginForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.action = None
        self.inside = False
        self.fields = {}

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form" and attrs.get("id") == "kc-form-login":
            self.inside = True
            self.action = attrs.get("action")
        if self.inside and tag == "input" and attrs.get("type") == "hidden" and attrs.get("name"):
            self.fields[attrs["name"]] = attrs.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside = False


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


class LoopbackCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    """Emulate browser secure-context handling only for our fixed lab origin."""

    def return_ok_secure(self, cookie, request):
        parsed = urlsplit(request.get_full_url())
        if cookie.secure and (parsed.scheme, parsed.netloc) == ("http", "127.0.0.1:18080"):
            return True
        return super().return_ok_secure(cookie, request)


def opener():
    jar = http.cookiejar.CookieJar(policy=LoopbackCookiePolicy())
    return build_opener(ProxyHandler({}), HTTPCookieProcessor(jar), NoRedirect())


def request(browser, url, form=None, headers=None):
    # All network requests go only to the disposable local issuer.
    parsed = urlsplit(url)
    require((parsed.scheme, parsed.netloc) == ("http", "127.0.0.1:18080"), "non-lab request blocked")
    req = Request(url, data=None if form is None else urlencode(form).encode(),
                  headers=headers or {})
    try:
        response = browser.open(req, timeout=10)
    except HTTPError as err:
        response = err
    with response:
        body = response.read(1024 * 1024 + 1)
        require(len(body) <= 1024 * 1024, "oversized lab response")
        return response.code, response.headers.get("Location", ""), body


def realm(password, client_secret):
    # Only synthetic local users; no account registration or password grant.
    return {
        "realm": "rc-lab", "enabled": True, "sslRequired": "none",
        "registrationAllowed": False, "resetPasswordAllowed": False,
        "loginWithEmailAllowed": True, "duplicateEmailsAllowed": False,
        "eventsEnabled": True,
        "accessTokenLifespan": 300, "revokeRefreshToken": True, "refreshTokenMaxReuse": 0,
        "clientScopes": [
            {"name": "devices:read", "protocol": "openid-connect",
             "attributes": {"include.in.token.scope": "true"}},
        ],
        "clients": [
            {"clientId": RESOURCE, "enabled": True, "protocol": "openid-connect",
             "publicClient": False, "secret": client_secret,
             "clientAuthenticatorType": "client-secret",
             "standardFlowEnabled": False, "directAccessGrantsEnabled": False,
             "serviceAccountsEnabled": False, "attributes": {"resource_url": RESOURCE}},
            {"clientId": CLIENT, "enabled": True, "protocol": "openid-connect",
             "publicClient": True, "standardFlowEnabled": True, "implicitFlowEnabled": False,
             "directAccessGrantsEnabled": False, "serviceAccountsEnabled": False,
             "consentRequired": False, "redirectUris": [CALLBACK],
             "optionalClientScopes": ["devices:read"],
             "attributes": {"pkce.code.challenge.method": "S256"},
             "protocolMappers": [
                 {"name": "lab-subject", "protocol": "openid-connect",
                  "protocolMapper": "oidc-sub-mapper",
                  "config": {"access.token.claim": "true",
                             "introspection.token.claim": "true"}},
                 {"name": "lab-resource", "protocol": "openid-connect",
                  "protocolMapper": "oidc-audience-mapper",
                  "config": {"included.client.audience": RESOURCE,
                             "access.token.claim": "true", "id.token.claim": "false",
                             "introspection.token.claim": "true"}}
             ]},
        ],
        "users": [{"username": USER, "email": EMAIL, "emailVerified": True,
                   "enabled": True, "firstName": "Lab", "lastName": "User",
                   "credentials": [{"type": "password", "value": password, "temporary": False}]}],
    }


def same_origin(url):
    parsed = urlsplit(url)
    return (parsed.scheme, parsed.netloc) == ("http", "127.0.0.1:18080") and not parsed.fragment


def callback_matches(url, callback):
    parsed, expected = urlsplit(url), urlsplit(callback)
    return (parsed.scheme, parsed.netloc, parsed.path) == (expected.scheme, expected.netloc, expected.path) and not parsed.fragment


def classify(status, location, body):
    # Never print URLs, HTML, credentials, session identifiers or raw errors.
    allowed = {"invalid_target", "invalid_request", "access_denied",
               "invalid_scope", "unauthorized_client", "server_error",
               "login_required", "interaction_required", "invalid_grant"}
    code = parse_qs(urlsplit(location).query).get("error", [""])[0]
    if code in allowed:
        return f"HTTP {status}; OAuth error={code}"
    text = body.decode("utf-8", errors="replace").lower()
    for marker, label in [
        ("invalid username or password", "login credentials rejected"),
        ("invalid parameter: redirect_uri", "redirect URI rejected"),
        ("invalid parameter: resource", "resource rejected"),
        ("invalid target", "resource rejected"),
        ("invalid scope", "scope rejected"),
        ("cookie_not_found", "login cookie unavailable"),
        ("cookie not found", "login cookie unavailable"),
        ("kc-form-login", "login form still present"),
        ("kc-update-profile-form", "profile update required"),
        ("kc-error-message", "provider error page"),
    ]:
        if marker in text:
            return f"HTTP {status}; {label}"
    return f"HTTP {status}; response not classified"


def authorize(password, resource=RESOURCE, callback=CALLBACK):
    browser = opener()
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(24)
    query = {"client_id": CLIENT, "response_type": "code", "redirect_uri": callback,
             "scope": "openid devices:read", "state": state, "resource": resource,
             "code_challenge": challenge, "code_challenge_method": "S256"}
    current = BASE + "/auth?" + urlencode(query)
    status, location, body = request(browser, current)
    if callback != CALLBACK:
        require(status in (400, 403) and not location, "unregistered callback not rejected")
        return None
    submitted = False
    for _ in range(8):
        if status in (302, 303):
            target = urljoin(current, location)
            if callback_matches(target, CALLBACK):
                location = target
                break
            require(same_origin(target), "unexpected redirect outside disposable issuer")
            current = target
            status, location, body = request(browser, current)
            continue
        if status == 200 and not submitted:
            parser = LoginForm()
            parser.feed(body.decode("utf-8"))
            if parser.action:
                current = urljoin(current, parser.action)
                require(same_origin(current), "unexpected login form destination")
                fields = dict(parser.fields, username=EMAIL, password=password)
                submitted = True
                status, location, body = request(browser, current, fields,
                                                 {"Origin": ORIGIN})
                continue
        break
    if resource != RESOURCE:
        if status in (400, 403):
            return None
        result = parse_qs(urlsplit(location).query)
        if result.get("code"):
            # Diagnose whether the provider also accepts the code at the token
            # endpoint; still fail the authorization-endpoint conformance gate.
            require(callback_matches(location, CALLBACK) and result.get("state") == [state]
                    and len(result["code"]) == 1 and not result.get("error"),
                    "invalid unknown-resource callback")
            exchange_status, _, _ = exchange(result["code"][0], verifier, resource)
            print(f"Unknown resource code exchange: HTTP {exchange_status}", flush=True)
            raise RuntimeError("provider issued authorization code for unknown resource")
        require(status in (302, 303) and callback_matches(location, CALLBACK)
                and result.get("state") == [state]
                and result.get("error") == ["invalid_target"],
                "unknown resource was not rejected as invalid_target: " + classify(status, location, body))
        return None
    require(status in (302, 303) and callback_matches(location, CALLBACK),
            "authorization did not reach expected callback: " + classify(status, location, body))
    result = parse_qs(urlsplit(location).query)
    require(result.get("state") == [state] and len(result.get("code", [])) == 1 and not result.get("error"),
            "missing code or invalid state: " + classify(status, location, body))
    return result["code"][0], verifier


def exchange(code, verifier, resource=RESOURCE):
    return request(opener(), BASE + "/token", {
        "grant_type": "authorization_code", "client_id": CLIENT, "code": code,
        "redirect_uri": CALLBACK, "code_verifier": verifier, "resource": resource})


def introspect(token, secret):
    basic = base64.b64encode((quote_plus(RESOURCE) + ":" + quote_plus(secret)).encode()).decode()
    return request(opener(), BASE + "/token/introspect",
                   {"token": token, "token_type_hint": "access_token"},
                   {"Authorization": "Basic " + basic})


def run():
    password, client_secret = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    with tempfile.TemporaryDirectory(prefix="rc-auth-lab-") as work:
        path = Path(work) / "rc-lab-realm.json"
        path.write_text(json.dumps(realm(password, client_secret)), encoding="utf-8")
        # The container runs as a different UID. Only ephemeral synthetic lab
        # credentials are mounted, in a private temporary directory.
        path.chmod(0o644)
        env = dict(os.environ, LAB_REALM_FILE=str(path),
                   LAB_DB_PASSWORD=secrets.token_urlsafe(32),
                   LAB_ADMIN_USER="lab-admin", LAB_ADMIN_PASSWORD=secrets.token_urlsafe(32))
        project = "rc-auth-smoke-" + secrets.token_hex(5)
        compose = ["docker", "compose", "-p", project,
                   "-f", str(LAB / "compose.yaml"), "-f", str(LAB / "compose.ci.yaml")]
        try:
            subprocess.run(compose + ["config", "--quiet"], env=env, check=True)
            subprocess.run(compose + ["up", "-d"], env=env, check=True)
            for _ in range(120):
                try:
                    status, _, body = request(opener(), ISSUER + "/.well-known/openid-configuration")
                    if status == 200 and json.loads(body).get("issuer") == ISSUER:
                        break
                except (URLError, OSError, ValueError):
                    pass
                time.sleep(2)
            else:
                raise RuntimeError("Keycloak realm discovery did not become ready")
            print("PASS: imported realm and issuer discovery", flush=True)

            code, verifier = authorize(password)
            status, _, raw = exchange(code, verifier)
            require(status == 200, "authorization code exchange failed: " + classify(status, "", raw))
            tokens = json.loads(raw)
            access = tokens.get("access_token")
            require(isinstance(access, str) and 0 < len(access) <= 8192, "missing access token")
            status, _, raw = introspect(access, client_secret)
            require(status == 200, f"resource client introspection failed: HTTP {status}")
            claims = json.loads(raw)
            audience = claims.get("aud")
            checks = {
                "active": claims.get("active") is True,
                "issuer": claims.get("iss") == ISSUER,
                "audience": audience == RESOURCE or isinstance(audience, list) and RESOURCE in audience,
                "subject": isinstance(claims.get("sub"), str) and bool(claims["sub"]),
                "scope": isinstance(claims.get("scope"), str) and "devices:read" in claims["scope"].split(),
                "expiry": isinstance(claims.get("exp"), (int, float)) and claims["exp"] > time.time(),
            }
            print("Provider claim checks: " + ", ".join(f"{key}={'PASS' if ok else 'FAIL'}" for key, ok in checks.items()), flush=True)
            require(all(checks.values()), "provider claims violate Remote Commander policy")
            print("PASS: real authorization code + S256 + resource audience + introspection", flush=True)
            # Independent login must map to the same immutable subject.
            second_code, second_verifier = authorize(password)
            second_status, _, second_raw = exchange(second_code, second_verifier)
            require(second_status == 200, "second login exchange failed")
            second_access = json.loads(second_raw).get("access_token")
            require(isinstance(second_access, str) and bool(second_access), "second access token missing")
            second_status, _, second_raw = introspect(second_access, client_secret)
            require(second_status == 200 and json.loads(second_raw).get("sub") == claims["sub"],
                    "subject is not stable across independent logins")
            print("PASS: stable subject across independent logins", flush=True)

            # Check the actual Go middleware, not just a duplicate assertion.
            test_env = dict(os.environ, RC_LAB_ACCESS_TOKEN=access, RC_LAB_CLIENT_SECRET=client_secret)
            subprocess.run(["go", "test", "./internal/server", "-run", "^TestRealOAuthLabMiddleware$", "-count=1"],
                           cwd=ROOT, env=test_env, check=True)
            require(exchange(code, verifier)[0] == 400, "authorization code replay accepted")
            bad_code, _ = authorize(password)
            require(exchange(bad_code, secrets.token_urlsafe(48))[0] == 400, "wrong PKCE verifier accepted")
            bad_code, bad_verifier = authorize(password)
            require(exchange(bad_code, bad_verifier, "https://wrong.example.invalid/mcp")[0] == 400,
                    "changed resource at token exchange accepted")
            authorize(password, resource="https://wrong.example.invalid/mcp")
            authorize(password, callback="http://127.0.0.1:18082/unregistered")
            require(introspect(access, secrets.token_urlsafe(32))[0] in (400, 401, 403),
                    "invalid introspection client secret accepted")
            print("PASS: code replay, PKCE mismatch, resource mismatch, callback and client authentication", flush=True)
        finally:
            # Only our random project and synthetic volume are removed.
            subprocess.run(compose + ["down", "-v", "--remove-orphans"], env=env, check=True)


if __name__ == "__main__":
    run()

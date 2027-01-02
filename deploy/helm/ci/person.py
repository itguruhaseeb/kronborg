"""A person's steps without a browser, for deploy/helm/ci/newer.py: sign in to the console at the company's
Keycloak, and connect an account at an API whose sign-in is another Keycloak realm. Every step is an HTTP
request as a browser would send it, and Keycloak's sign-in form is filled in from its HTML."""
import html
import json
import re
import urllib.error
import urllib.parse
import urllib.request


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Person:
    def __init__(self, gateway):
        self.gateway = gateway.rstrip("/")
        # Cookies are kept by hand, for each origin: the gateway and Keycloak mark theirs Secure, which a browser
        # accepts on this machine's own address over plain HTTP and Python's cookie jar does not.
        self.kept = {}
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), Stay())

    @property
    def cookies(self):
        return self.kept.get(self.gateway, {})

    @staticmethod
    def origin(url):
        u = urllib.parse.urlsplit(url)
        return f"{u.scheme}://{u.netloc}"

    def send(self, url, data=None, headers=None, method=None):
        headers = dict(headers or {})
        mine = self.kept.setdefault(self.origin(url), {})
        if mine:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in mine.items())
        try:
            r = self.opener.open(urllib.request.Request(url, data, headers, method=method), timeout=30)
        except urllib.error.HTTPError as e:
            r = e
        for line in r.headers.get_all("Set-Cookie") or []:
            name, _, value = line.split(";")[0].partition("=")
            if value and "max-age=0" not in line.lower().replace(" ", ""):
                mine[name.strip()] = value
            else:
                mine.pop(name.strip(), None)
        return r.status, r.headers.get("Location", ""), r.read().decode(errors="replace")

    def follow(self, url, user, password):
        """Follows redirects from `url`; where Keycloak shows its form, fills it in. Returns the last answer of the gateway."""
        for _ in range(12):
            status, location, text = self.send(url)
            if status in (301, 302, 303, 307):
                url = urllib.parse.urljoin(url, location)
                continue
            form = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', text)
            if status == 200 and form:
                fields = urllib.parse.urlencode({"username": user, "password": password, "credentialId": ""}).encode()
                status, location, text = self.send(html.unescape(form.group(1)), fields, {"Content-Type": "application/x-www-form-urlencoded"})
                if status not in (302, 303):
                    raise SystemExit(f"Keycloak did not take the sign-in of {user}: {status} {text[:300]}")
                url = urllib.parse.urljoin(url, location)
                continue
            return status, url, text
        raise SystemExit(f"too many redirects, last {url}")

    def api(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        status, _, text = self.send(f"{self.gateway}/api{path}", data, {"Content-Type": "application/json", "Accept": "application/json"}, method)
        try:
            return status, json.loads(text) if text else None
        except ValueError:
            return status, text

    def sign_in(self, user):
        """A console session for `user`, through the company's realm. Returns what the console knows of them."""
        self.follow(f"{self.gateway}/api/session/start", user, f"{user}-password")
        status, me = self.api("GET", "/me")
        if status != 200 or not me.get("through_provider"):
            raise SystemExit(f"{user} was not signed in to the console: {status} {str(me)[:300]}")
        self.console = me.get("console", "")
        return me

    def connect(self, service, account):
        """Connects `account` of the API's own sign-in at the service with this identifier. Returns the address the person ends at."""
        status, _, text = self.send(f"{self.gateway}/api/connections/start", json.dumps({"service": service}).encode(),
                                    {"Content-Type": "application/json", "X-Kronborg-Console": self.console}, "POST")
        if status != 200:
            return status, text
        return self.follow(json.loads(text)["url"], account, f"{account}-password")[:2]

    def mine(self, service):
        """This person's connection at the service, as the console's one page for them shows it."""
        status, answer = self.api("GET", "/connections/mine")
        found = [s for s in (answer.get("services", []) if isinstance(answer, dict) else []) if s.get("service") == service]
        return found[0] if found else {"connected": False, "status": status}

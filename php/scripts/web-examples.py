"""Run the loopback examples against disposable local test data."""
import contextlib
import http.client
import json
import os
import secrets
import subprocess
import time
from urllib.parse import urlsplit


@contextlib.contextmanager
def service(port, *args):
    env = dict(os.environ, IDP_ADMIN_TOKEN=secrets.token_urlsafe(32))
    with subprocess.Popen(["php", *args], stdout=subprocess.PIPE, env=env) as child:
        try:
            for _ in range(100):
                if child.poll() is not None:
                    raise RuntimeError(f"Example failed to start on port {port}")
                try:
                    request(port, "/")
                    break
                except ConnectionRefusedError:
                    time.sleep(0.05)
            else:
                raise TimeoutError(f"Example was unavailable on port {port}")
            yield
        finally:
            child.terminate()


def request(port, path, status=None, headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        fields = dict(headers or {})
        if port == 8000:
            fields["Host"] = "localhost:8000"
        conn.request("GET" if body is None else "POST", path, body, fields)
        response = conn.getresponse()
        data = response.read()
        if status is not None and response.status != status:
            raise AssertionError(f"{port} {path.split('?')[0]} returned {response.status}, expected {status}")
        return response, data
    finally:
        conn.close()


def local_redirect(response, port):
    location = urlsplit(response.getheader("Location"))
    if location.netloc != f"127.0.0.1:{port}":
        raise AssertionError("Unexpected example origin")
    return location.path + "?" + location.query


with service(9000, "bin/udibo-oauth2", "idp", "dev"):
    with service(8081, "examples/api-service/serve.php"):
        request(8081, "/api/public", 200)
        request(8081, "/api/private", 401)
        _, raw = request(9000, "/token", 200,
                         {"Content-Type": "application/x-www-form-urlencoded"},
                         "grant_type=client_credentials&client_id=dev-client&client_secret=dev-secret&scope=profile")
        auth = {"Authorization": "Bearer " + json.loads(raw)["access_token"]}
        request(8081, "/api/private", 200, auth)
        request(8081, "/api/admin", 403, auth)
        request(8081, "/api/write", 403, auth)
    with service(8000, "examples/app-with-external-auth/serve.php"):
        request(8000, "/", 200)
        start, _ = request(8000, "/auth/login", 302)
        request(9000, local_redirect(start, 9000), 200)

with service(8080, "examples/app-with-own-auth/serve.php"):
    request(8080, "/", 200)
    request(8080, "/session.js", 200)
    start, _ = request(8080, "/auth/login", 302)
    login = start.getheader("Set-Cookie").split(";", 1)[0]
    approved, _ = request(8080, local_redirect(start, 8080), 302)
    result, _ = request(8080, local_redirect(approved, 8080), 302, {"Cookie": login})
    session = next(v.split(";", 1)[0] for k, v in result.getheaders()
                   if k.lower() == "set-cookie" and v.startswith("oauth2_session="))
    _, data = request(8080, "/auth/session", 200, {"Cookie": session, "x-csrf": "1"})
    if not json.loads(data)["isAuthenticated"]:
        raise AssertionError("The test application did not establish a session")
    request(8080, "/auth/logout", 303, {"Cookie": session, "x-csrf": "1"}, "")
    _, data = request(8080, "/auth/session", 200, {"Cookie": session, "x-csrf": "1"})
    if json.loads(data)["isAuthenticated"]:
        raise AssertionError("The test application did not end the session")
print("All three loopback applications passed")

"""Exercise the installed development server with a real React listener."""
import json
import os
import secrets
import selectors
import subprocess
import unittest
from urllib.request import Request, build_opener, ProxyHandler


class DevelopmentServer(unittest.TestCase):
    def test_options(self):
        for args in (["--port", "65536"], ["--port", "0", "--port", "0"],
                     ["--hostname", "0.0.0.0"], ["--issuer"], ["--other"],
                     ["--issuer", "bad"], ["--config", "/missing"], ["--admin-token", "short"]):
            result = subprocess.run(["php", "bin/udibo-oauth2", "idp", "dev", *args],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("short", result.stderr + result.stdout)

    def test_real_server(self):
        admin = secrets.token_hex(24)
        env = dict(os.environ, IDP_ADMIN_TOKEN=admin, IDP_SIGNING_KEY="")
        command = ["php", "bin/udibo-oauth2", "idp", "dev", "--port", "0"]
        with subprocess.Popen(command, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as process:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    self.assertTrue(selector.select(timeout=15))
                banner = os.read(process.stdout.fileno(), 4096).decode()
                self.assertNotIn(admin, banner)
                self.assertNotIn("dev-secret", banner)
                self.assertNotIn("password", banner)
                url = banner.split("Listening on ")[1].splitlines()[0]
                self.assertRegex(url, r"^http://127\.0\.0\.1:[1-9][0-9]*$")
                client = build_opener(ProxyHandler({}))
                with client.open(url + "/.well-known/openid-configuration", timeout=5) as response:
                    self.assertEqual(json.load(response)["issuer"], url)
                request = Request(url + "/__admin/state", headers={"X-Admin-Token": admin})
                with client.open(request, timeout=5) as response:
                    self.assertEqual(json.load(response)["sessions"], 0)
            finally:
                process.terminate()
                process.wait(timeout=10)

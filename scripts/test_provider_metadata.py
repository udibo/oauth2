"""Offline checks for provider_metadata.py."""

import json
import unittest

from provider_metadata import DOCUMENTS, SNAPSHOT, alerts, select


class DiscoveryTest(unittest.TestCase):
    def test_two_consecutive_failures_per_document(self):
        self.assertEqual(alerts({}, {"apple"}, set()), {})
        self.assertEqual(alerts({}, {"google"}, {"apple"}), {})
        self.assertEqual(alerts({}, set(), {"apple"}), {})
        drift = {"google": ["issuer"]}
        self.assertEqual(alerts(drift, {"apple"}, set()), drift)
        self.assertEqual(alerts(drift, {"apple"}, {"apple"}),
                         {**drift, "apple": ["unreachable"]})

    def test_baseline_and_drift(self):
        baseline = json.loads(SNAPSHOT.read_text(encoding="utf8"))
        self.assertEqual(set(DOCUMENTS), set(baseline))
        for name, document in baseline.items():
            with self.subTest(provider=name):
                new = dict(document, scopes_supported=["unrelated"])
                new["token_endpoint_auth_methods_supported"] = list(
                    reversed(document["token_endpoint_auth_methods_supported"])
                )
                self.assertEqual(select(name, new), document)
                new["authorization_response_iss_parameter_supported"] = not document.get(
                    "authorization_response_iss_parameter_supported", True
                )
                self.assertNotEqual(select(name, new), document)
                del new["token_endpoint"]
                with self.assertRaises(KeyError):
                    select(name, new)

    def test_unadvertised_issuer_support_is_distinct_from_false(self):
        apple = json.loads(SNAPSHOT.read_text(encoding="utf8"))["apple"]
        key = "authorization_response_iss_parameter_supported"
        absent = {k: v for k, v in apple.items() if k != key}
        self.assertNotEqual(select("apple", absent), select("apple", {**absent, key: False}))
        with self.assertRaises(ValueError):
            select("apple", {**apple, key: "true"})


if __name__ == "__main__":
    unittest.main()

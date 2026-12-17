import base64
import json
import unittest

import fetch_key


MODERN_BLOB = "AAECAwQFBgcICQoLT/EDwR8VfuucDdTpTgpke5I60cp+DTgzR1ZtVI3yKI3WUqifhClc30Dgxi++GsoeoZBD0HyjPEJBZYR5a4tkVGIG3YEjY35HT88lulUU1Chekf40eb3E/cs+eN+aMC+n23fU7A=="
LEGACY_BLOB = "AAECAwQFBgcICQoLILI7epmQTxL/SqcOdW+tW4G34JenyB7xLZQbnBiMjmYJzoYAKwt9jTx0TR+vIZe+sT5c7fOGedkgI3PgBVjVMMhgB8NETHFFnd20fsQ1IA=="


class FetchKeyTests(unittest.TestCase):
    def test_derivations_match_published_vectors(self):
        self.assertEqual(
            fetch_key.modern_key("  Abandon  Ability\nABLE able ").hex(),
            "552875c7c5a4545607d15b226867ed7f8cc109a3946647bdd131ac7c13229785",
        )
        self.assertEqual(
            fetch_key.legacy_key("abandon ability able able").hex(),
            "99d5ac5481ccaedd7bb845d58d10ac2cd3f1258678f89220325f52ef9510c4a3",
        )

    def test_live_nested_v1_envelope_opens_with_legacy_key(self):
        envelope = json.dumps({"cipherText": LEGACY_BLOB, "version": 1}).encode()
        response = {"ok": True, "blob": base64.b64encode(envelope).decode()}
        blob, version = fetch_key.unwrap_recovery(response)
        self.assertEqual(version, 1)
        self.assertEqual(blob, base64.b64decode(LEGACY_BLOB))
        proof, secret, name = fetch_key.open_proof_secret(blob, "abandon ability able able", version)
        self.assertEqual((proof, secret, name), ("PROOF-legacy1", "SECRET-legacy2", "legacy"))

    def test_modern_blob_still_opens(self):
        proof, secret, name = fetch_key.open_proof_secret(
            base64.b64decode(MODERN_BLOB), "abandon ability able able"
        )
        self.assertEqual((proof, secret, name), ("PROOF-abc123", "SECRET-xyz789", "modern"))

    def test_v1_envelope_also_accepts_modern_derivation(self):
        envelope = json.dumps({"cipherText": MODERN_BLOB, "version": 1}).encode()
        response = {"ok": True, "blob": base64.b64encode(envelope).decode()}
        blob, version = fetch_key.unwrap_recovery(response)
        self.assertEqual(version, 1)
        proof, secret, name = fetch_key.open_proof_secret(blob, "abandon ability able able", version)
        self.assertEqual((proof, secret, name), ("PROOF-abc123", "SECRET-xyz789", "modern"))

    def test_token_parser_requires_exact_108_bytes(self):
        token = bytes(range(108))
        response = {"signature": base64.b64encode(bytes(64)).decode(), "token": base64.b64encode(token).decode()}
        self.assertEqual(fetch_key.find_token(response), token)
        self.assertIsNone(fetch_key.find_token({"signature": base64.b64encode(bytes(64)).decode()}))

    def test_error_detail_redacts_long_values(self):
        body = json.dumps({"message": "failed " + "x" * 100}).encode()
        self.assertEqual(fetch_key.error_detail(body), "failed [redacted]")


if __name__ == "__main__":
    unittest.main()

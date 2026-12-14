"""End-to-end integration tests for CryptoLab Python algorithms, service, and HTTP API."""

from __future__ import annotations

import base64
import json
import secrets
import sys
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import crypto_service as cs  # noqa: E402
import server  # noqa: E402


class CryptoLabIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = server.create_server("127.0.0.1", 0)
        cls.port = cls.httpd.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _get(self, path: str) -> tuple[int, dict | str]:
        with urllib.request.urlopen(self.base_url + path, timeout=5) as resp:
            body = resp.read().decode("utf-8")
            ctype = resp.headers.get("Content-Type", "")
            return resp.status, json.loads(body) if "json" in ctype else body

    def _post(self, path: str, payload: dict) -> tuple[int, dict]:
        raw = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.base_url + path,
            data=raw,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_frontend_and_health(self) -> None:
        status, html = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("<title>CryptoLab</title>", html)
        status, health = self._get("/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(health["ok"])
        self.assertEqual(len(health["algorithms"]), 9)

    def test_des_parity_with_module(self) -> None:
        import des as mod_des

        for _ in range(10):
            blk = secrets.token_bytes(8)
            key = secrets.token_bytes(8)
            fast_hex = cs._des_block_bytes(blk, cs._des_round_keys_int(key)).hex()
            slow_hex = mod_des.encrypt(blk.hex(), key.hex()).lower()
            self.assertEqual(fast_hex, slow_hex)

    def test_preview_and_sources(self) -> None:
        import hashlib

        status, prev = self._post("/api/preview", {"text": "Hello Lab"})
        self.assertEqual(status, 200)
        rows = dict(prev["rows"])
        self.assertEqual(rows["DES (first 8 bytes)"], "886d699ad8f531ac")
        self.assertEqual(rows["MD5"], hashlib.md5(b"Hello Lab").hexdigest())
        self.assertEqual(rows["SHA-1"], hashlib.sha1(b"Hello Lab").hexdigest())
        for algo_id in cs.RUNNERS:
            s_code, src = self._get(f"/api/source/{algo_id}")
            self.assertEqual(s_code, 200)
            self.assertIn("def ", src["code"])

    def test_keygen_and_roundtrips(self) -> None:
        for algo_id in ("sdes", "des", "vig", "rsa", "hyb", "dh", "dss"):
            st, kg = self._post("/api/keygen", {"id": algo_id})
            self.assertEqual(st, 200)
            self.assertTrue(kg["keys"])

    def test_playground_algorithms_roundtrip(self) -> None:
        # S-DES Encrypt + Decrypt
        st, enc = self._post("/api/run", {"id": "sdes", "op": "Encrypt", "values": {"pt": "10010111", "key": "1010000010"}})
        self.assertEqual(st, 200)
        cipher_bits = enc["out"][2][1]
        st, dec = self._post("/api/run", {"id": "sdes", "op": "Decrypt", "values": {"pt": cipher_bits, "key": "1010000010"}})
        self.assertEqual(st, 200)
        self.assertEqual(dec["out"][2][1], "10010111")

        # DES Encrypt + Decrypt (NIST standard vector)
        st, enc = self._post("/api/run", {"id": "des", "op": "Encrypt", "values": {"pt": "0123456789abcdef", "key": "133457799bbcdff1"}})
        self.assertEqual(st, 200)
        self.assertEqual(enc["out"][0][1], "85e813540f0ab405")
        st, dec = self._post("/api/run", {"id": "des", "op": "Decrypt", "values": {"pt": "85e813540f0ab405", "key": "133457799bbcdff1"}})
        self.assertEqual(dec["out"][0][1], "0123456789abcdef")

        # Vigenere
        st, enc = self._post("/api/run", {"id": "vig", "op": "Encrypt", "values": {"t": "Hello Lab", "key": "LEMON"}})
        self.assertEqual(st, 200)
        st, dec = self._post("/api/run", {"id": "vig", "op": "Decrypt", "values": {"t": enc["out"][0][1], "key": "LEMON"}})
        self.assertEqual(dec["out"][0][1], "Hello Lab")

        # RSA Encrypt / Decrypt & Sign / Verify
        st, rsa_enc = self._post("/api/run", {"id": "rsa", "op": "Encrypt / Decrypt", "values": {"p": "61", "q": "53", "e": "17", "m": "65"}})
        self.assertEqual(st, 200)
        self.assertEqual(rsa_enc["out"][2][1], "2790")
        self.assertEqual(rsa_enc["out"][3][1], "65")
        st, rsa_sig = self._post("/api/run", {"id": "rsa", "op": "Sign / Verify", "values": {"p": "61", "q": "53", "e": "17", "m": "65"}})
        self.assertEqual(rsa_sig["out"][1][1], "Valid")

        # Hybrid DES+RSA+SHA-1
        st, hyb_enc = self._post("/api/run", {
            "id": "hyb",
            "op": "Encrypt",
            "values": {"pt": "Hi", "key": "0123456789abcdef", "wk": "133457799bbcdff1", "p": "61", "q": "53", "e": "17"},
        })
        self.assertEqual(st, 200)
        st, hyb_dec = self._post("/api/run", {
            "id": "hyb",
            "op": "Decrypt",
            "values": {
                "key": "0123456789abcdef",
                "wk": "133457799bbcdff1",
                "p": "61",
                "q": "53",
                "e": "17",
                "c": hyb_enc["fields"]["c"],
                "h": hyb_enc["fields"]["h"],
            },
        })
        self.assertEqual(st, 200)
        self.assertEqual(hyb_dec["out"][0][1], "Hi")

        # DH
        st, dh_res = self._post("/api/run", {"id": "dh", "op": "Exchange keys", "values": {"p": "23", "g": "5", "a": "6", "b": "15"}})
        self.assertEqual(st, 200)
        self.assertEqual(dh_res["out"][2][1], "2")
        self.assertEqual(dh_res["out"][3][1], "Yes")

        # MD5 & SHA-1
        st, md5_res = self._post("/api/run", {"id": "md5", "op": "Hash", "values": {"t": "hello"}})
        self.assertEqual(md5_res["out"][0][1], "5d41402abc4b2a76b9719d911017c592")
        st, sha1_res = self._post("/api/run", {"id": "sha1", "op": "Hash", "values": {"t": "hello"}})
        self.assertEqual(sha1_res["out"][0][1], "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d")

        # DSS Sign + Verify
        st, dss_s = self._post("/api/run", {"id": "dss", "op": "Sign", "values": {"msg": "hello", "x": "24", "k": "15"}})
        self.assertEqual(st, 200)
        st, dss_v = self._post("/api/run", {"id": "dss", "op": "Verify", "values": {"msg": "hello", **dss_s["fields"]}})
        self.assertEqual(dss_v["out"][0][1], "Valid")

    def test_pipeline_and_tamper_detection(self) -> None:
        for chain in (["des", "sha1"], ["sha1", "dss"], ["dh", "des", "rsa"], ["vig", "des", "md5", "dss"]):
            st, run_res = self._post("/api/pipeline/run", {
                "chain": chain,
                "plaintext": "Pipeline Test 123",
                "desKey": "133457799bbcdff1",
                "vigKey": "LEMON",
            })
            self.assertEqual(st, 200)
            st, ok_res = self._post("/api/pipeline/verify", {"pipelineState": run_res["pipelineState"], "tamper": False})
            self.assertEqual(st, 200)
            self.assertTrue(ok_res["ok"])

            st, bad_res = self._post("/api/pipeline/verify", {"pipelineState": run_res["pipelineState"], "tamper": True})
            self.assertEqual(st, 200)
            self.assertFalse(bad_res["ok"])

    def test_all_file_modes_roundtrip(self) -> None:
        st, keys = self._post("/api/files/keys", {})
        self.assertEqual(st, 200)
        sample = b"CryptoLab binary \x00\xff test payload!"
        b64_sample = base64.b64encode(sample).decode("ascii")

        for mode in ("hybrid", "des", "dh", "sdes", "hyb", "vig", "dss"):
            st, enc_res = self._post("/api/files/encrypt", {
                "name": "sample.bin",
                "mode": mode,
                "data": b64_sample,
                "keys": keys,
                "sign": True,
            })
            self.assertEqual(st, 200, f"encrypt failed for {mode}: {enc_res}")
            pkg = enc_res["package"]

            st, dec_res = self._post("/api/files/decrypt", {"package": pkg, "keys": keys})
            self.assertEqual(st, 200, f"decrypt failed for {mode}: {dec_res}")
            self.assertEqual(base64.b64decode(dec_res["data"]), sample)

            # Tamper test
            bad_pkg = dict(pkg)
            raw_d = bytearray(base64.b64decode(pkg["data"]))
            raw_d[0] ^= 1
            bad_pkg["data"] = base64.b64encode(bytes(raw_d)).decode("ascii")
            st_bad, _ = self._post("/api/files/decrypt", {"package": bad_pkg, "keys": keys})
            self.assertEqual(st_bad, 400)

        st, h_res = self._post("/api/files/hash", {"data": b64_sample, "mode": "md5"})
        self.assertEqual(st, 200)
        self.assertIn("MD5:", h_res["text"])

    def test_quiz_and_challenges(self) -> None:
        for lv in ("e", "m", "h"):
            st, q = self._post("/api/quiz/generate", {"level": lv})
            self.assertEqual(st, 200)
            self.assertEqual(len(q["question"][2]), 4)

        for idx in range(6):
            st, ch = self._post("/api/challenges/generate", {"index": idx})
            self.assertEqual(st, 200)
            st, sol = self._post("/api/challenges/verify", {"token": ch["token"], "reveal": True})
            self.assertEqual(st, 200)
            st, chk = self._post("/api/challenges/verify", {"token": ch["token"], "answer": sol["a"]})
            self.assertEqual(st, 200)
            self.assertTrue(chk["correct"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

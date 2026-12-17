#!/usr/bin/env python3

import base64
import getpass
import json
import os
import ssl
import subprocess
import sys
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlparse
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ROOT = Path(__file__).resolve().parent
PRIVATE = ROOT / "private"
AUTH = "auth.beeai-services.com"
RECOVERY_PATHS = ["/encryption/recovery", "/encryption/recovery-blob", "/users/me/recovery", "/encryption/recovery-key"]


def normalize(passphrase):
    return " ".join(passphrase.strip().lower().split())


def pbkdf2(passphrase, salt, iterations, length, digest):
    return PBKDF2HMAC(
        algorithm=digest,
        length=length,
        salt=salt.encode(),
        iterations=iterations,
    ).derive(normalize(passphrase).encode())


def modern_key(passphrase):
    seed = pbkdf2(passphrase, "bee-mnemonic-seed-v2", 210_000, 64, hashes.SHA512())
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"bee-hkdf-salt-v2",
        info=b"bee-aes-key-v2",
    ).derive(seed)


def legacy_key(passphrase):
    return pbkdf2(passphrase, "bee-mnemonic-seed-v1", 120_000, 32, hashes.SHA256())


def base64_bytes(value):
    compact = "".join(value.split()).replace("-", "+").replace("_", "/")
    return base64.b64decode(compact + "=" * ((-len(compact)) % 4), validate=True)


def unwrap_recovery(value, depth=0):
    if depth > 4:
        return None, None
    if isinstance(value, dict):
        version = value.get("version") if isinstance(value.get("version"), int) else None
        for key in ("cipherText", "ciphertext", "blob", "recovery", "data"):
            if key in value:
                raw, nested_version = unwrap_recovery(value[key], depth + 1)
                if raw is not None:
                    return raw, version if version is not None else nested_version
        return None, version
    if isinstance(value, str):
        try:
            decoded = base64_bytes(value)
        except Exception:
            return None, None
        if len(decoded) <= 28:
            return None, None
        try:
            nested = json.loads(decoded)
        except ValueError:
            return decoded, None
        return unwrap_recovery(nested, depth + 1)
    return None, None


def open_proof_secret(blob, passphrase, version=None):
    # The envelope version does not reliably identify the KDF. Always try both;
    # the owner's v1 envelope opens with the modern derivation.
    keys = [("modern", modern_key), ("legacy", legacy_key)]
    last_error = None
    for name, derive in keys:
        try:
            plaintext = AESGCM(derive(passphrase)).decrypt(blob[:12], blob[12:], None)
            obj = json.loads(plaintext)
            proof = obj["x-bee-proof"].strip()
            secret = obj["x-bee-secret"].strip()
            if proof and secret:
                return proof, secret, name
        except Exception as error:
            last_error = error
    raise ValueError("Recovery passphrase did not unlock the recovery data") from last_error


def find_token(value):
    if isinstance(value, dict):
        for child in value.values():
            found = find_token(child)
            if found is not None:
                return found
    elif isinstance(value, list):
        for child in value:
            found = find_token(child)
            if found is not None:
                return found
    elif isinstance(value, str):
        candidates = []
        compact = "".join(value.split())
        if len(compact) % 2 == 0:
            try:
                candidates.append(bytes.fromhex(compact))
            except ValueError:
                pass
        try:
            candidates.append(base64_bytes(compact))
        except Exception:
            pass
        for raw in candidates:
            if len(raw) == 110 and raw[:2] == b"\x18\xc0":
                raw = raw[2:]
            if len(raw) == 108:
                return raw
    elif isinstance(value, bytes) and len(value) == 108:
        return value
    return None


def error_detail(data):
    try:
        obj = json.loads(data)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    for key in ("message", "error", "detail", "code"):
        value = obj.get(key)
        if isinstance(value, (str, int, float)):
            words = [word if len(word) <= 64 else "[redacted]" for word in str(value).split()]
            return " ".join(words)[:180]
    return None


class BeeClient:
    def __init__(self):
        context = ssl.create_default_context()
        packaged_ca = ROOT / "ca"
        source_ca = ROOT.parent / "BeeDecode" / "App" / "Resources"
        ca_directory = packaged_ca if packaged_ca.is_dir() else source_ca
        for name in ("BeeCA1.pem", "BeeCA2.pem"):
            context.load_verify_locations(cafile=str(ca_directory / name))

        class NoRedirect(HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        self.opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect)

    @staticmethod
    def allowed(host):
        host = host.lower()
        return host == AUTH or host.endswith(".ce-beeai-services.com") or host.endswith(".ce.bee.amazon.dev")

    def call(self, host, path, method="GET", headers=None, body=None):
        if not self.allowed(host):
            raise ValueError("Unapproved Bee host")
        request = Request(
            f"https://{host.lower()}{path}",
            method=method,
            headers={"Accept": "application/json", **(headers or {})},
            data=body,
        )
        try:
            with self.opener.open(request, timeout=15) as response:
                return response.status, response.read(4_000_000)
        except HTTPError as error:
            return error.code, error.read(4_000_000)


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: fetch_key.py <16-hex-character Eclipse device ID>")
    device_id = sys.argv[1].lower()
    if len(device_id) != 16:
        raise SystemExit("The Eclipse device ID must contain exactly 16 hexadecimal characters")
    try:
        device_bytes = bytes.fromhex(device_id)
    except ValueError as error:
        raise SystemExit("The Eclipse device ID must be hexadecimal") from error

    try:
        session_token = (PRIVATE / "session-token.txt").read_text().strip()
    except FileNotFoundError as error:
        raise SystemExit("No session token found. Run Tools/start.sh first, then retry.") from error
    passphrase = getpass.getpass("Bee recovery passphrase (input hidden): ")
    client = BeeClient()

    status, data = client.call(
        AUTH, "/users/sessions/token", method="POST",
        headers={"x-bee-token": session_token, "Content-Type": "application/json"}, body=b"{}",
    )
    print(f"session exchange: HTTP {status}")
    if not 200 <= status < 300:
        raise SystemExit(1)
    ephemeral = json.loads(data)["token"]

    hosts = []
    status, data = client.call(AUTH, "/endpoints", headers={"x-bee-ephemeral-token": ephemeral})
    if 200 <= status < 300:
        for endpoint in json.loads(data).get("endpoints", []):
            if endpoint.get("type") == "api":
                host = urlparse(endpoint.get("url", "")).hostname
                if host and client.allowed(host):
                    hosts.append(host.lower())
    hosts.extend(["api-3.ce-beeai-services.com", AUTH])
    hosts = list(dict.fromkeys(hosts))

    blob = version = None
    for host in hosts:
        for path in RECOVERY_PATHS:
            status, data = client.call(host, path, headers={"x-bee-ephemeral-token": ephemeral})
            if 200 <= status < 300:
                try:
                    response = json.loads(data)
                except ValueError:
                    response = data
                blob, version = unwrap_recovery(response)
                if blob is not None:
                    print(f"recovery data: {host}{path}, version {version}")
                    break
        if blob is not None:
            break
    if blob is None:
        raise SystemExit("No recovery data found")

    try:
        proof, secret, format_name = open_proof_secret(blob, passphrase, version)
    except ValueError as error:
        raise SystemExit(str(error)) from error
    print(f"recovery opened with {format_name} derivation")
    passphrase = ""

    for host in hosts:
        headers = {
            "x-bee-ephemeral-token": ephemeral,
            "x-bee-proof": proof,
            "x-bee-secret": secret,
            "Content-Type": "application/json; charset=utf-8",
        }
        status, _ = client.call(host, "/encryption/verify", method="POST", headers=headers, body=b"{}")
        print(f"verify {host}: HTTP {status}")
        body = json.dumps({"device_id": device_id}).encode()
        status, data = client.call(host, "/ble/secure-key", method="POST", headers=headers, body=body)
        print(f"secure-key {host}: HTTP {status}")
        if not 200 <= status < 300:
            detail = error_detail(data)
            if detail:
                print(f"server detail: {detail}")
            continue
        try:
            response = json.loads(data)
        except ValueError:
            response = data
        token = find_token(response)
        if token is None:
            print("response had no 108-byte token")
            continue
        if token[4:12] != device_bytes:
            print("token was issued for a different device; rejected")
            continue
        PRIVATE.mkdir(mode=0o700, parents=True, exist_ok=True)
        destination = PRIVATE / "eclipse-key-token.txt"
        destination.write_text(token.hex() + "\n")
        os.chmod(destination, 0o600)
        subprocess.run(["pbcopy"], input=(token.hex() + "\n").encode(), check=True)
        print("108-byte Eclipse key token saved and copied to the Mac clipboard")
        return
    raise SystemExit("No usable Eclipse key token returned")


if __name__ == "__main__":
    main()

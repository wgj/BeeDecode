"""Capture only an accepted Bee mobile session token; ignore everything else."""

import ipaddress
import os
from pathlib import Path

from mitmproxy import ctx, http


def output_path() -> Path:
    return Path(os.environ["BEE_TOKEN_CAPTURE_FILE"])


def client_connected(client) -> None:
    """Allow loopback and the configured local network, even with public-looking IPs."""
    address = ipaddress.ip_address(client.peername[0])
    network = ipaddress.ip_network(os.environ["BEE_PROXY_CLIENT_NETWORK"], strict=False)
    if not address.is_loopback and address not in network:
        client.error = "Client is outside the allowed capture network."
        ctx.log.warn("Rejected a proxy client outside the allowed capture network.")


def request(flow: http.HTTPFlow) -> None:
    flow.metadata["bee_session_candidate"] = (
        flow.request.method == "POST"
        and flow.request.host.lower() == "auth.beeai-services.com"
        and flow.request.path == "/users/sessions/token"
        and bool(flow.request.headers.get("x-bee-token", "").strip())
    )


def response(flow: http.HTTPFlow) -> None:
    if not flow.metadata.get("bee_session_candidate"):
        return

    status = flow.response.status_code if flow.response else 0
    if not 200 <= status < 300:
        ctx.log.info(f"Bee session exchange returned HTTP {status}; no token saved.")
        return

    token = flow.request.headers["x-bee-token"].strip()
    if not token or len(token) > 16_384 or "\r" in token or "\n" in token:
        ctx.log.info("Bee session header was empty or malformed; no token saved.")
        return

    destination = output_path()
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(destination.parent, 0o700)
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(token)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(destination, 0o600)
    ctx.log.info("Accepted Bee mobile session token saved with owner-only permissions.")
    ctx.master.shutdown()

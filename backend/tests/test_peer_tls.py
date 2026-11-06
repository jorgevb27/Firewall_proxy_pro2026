"""The HA peer channel: agent API over TLS with the peer's self-signed certificate pinned."""

import datetime as dt
import socket
import threading
import time
from ipaddress import IPv4Address

import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from fwpro.agent.api import create_agent_app
from fwpro.agent.client import AgentClient, AgentUnavailable
from fwpro.agent.service import AgentService
from fwpro.agent.store import EventLog, StateStore
from tests.fakes import FakeKernel

TOKEN = "p" * 40


def self_signed(tmp, name: str):
    """Same shape as install.sh (`openssl req -x509` -> CA:TRUE, SAN = sync IP)."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256()))
    crt, k = tmp / f"{name}.crt", tmp / f"{name}.key"
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return crt, k


@pytest.fixture
def peer(tmp_path):
    crt, key = self_signed(tmp_path, "fwpro-secondary")
    svc = AgentService(FakeKernel(), StateStore(tmp_path / "st"), EventLog(tmp_path / "e.jsonl"), bind_probes=False)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(create_agent_app(svc, TOKEN), host="127.0.0.1", port=port, log_level="warning",
                                           ssl_certfile=str(crt), ssl_keyfile=str(key)))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield f"https://127.0.0.1:{port}", crt
    server.should_exit = True


def test_pinned_certificate_accepted(peer):
    url, crt = peer
    assert "version" in AgentClient(url, TOKEN, 5, ca_file=str(crt)).status()


def test_other_certificate_or_public_ca_rejected(peer, tmp_path):
    url, _ = peer
    other, _ = self_signed(tmp_path, "attacker")
    with pytest.raises(AgentUnavailable, match="CERTIFICATE_VERIFY_FAILED|certificate verify failed"):
        AgentClient(url, TOKEN, 5, ca_file=str(other)).status()
    with pytest.raises(AgentUnavailable):
        AgentClient(url, TOKEN, 5).status()  # system CAs do not trust a self-signed peer


def test_wrong_token_rejected(peer):
    url, crt = peer
    with pytest.raises(AgentUnavailable, match="401"):
        AgentClient(url, "x" * 40, 5, ca_file=str(crt)).status()

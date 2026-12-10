"""Cryptographic secret generation, Ed25519 FRP PKI, and X25519 Rathole keypairs."""

from __future__ import annotations

import base64
import datetime
import ipaddress
import re
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from peerhost.server.admin_auth import _default_is_placeholder as _is_admin_placeholder
from peerhost.server.config import (
    MIN_API_KEY_LENGTH,
    MIN_SECRET_KEY_LENGTH,
    _is_placeholder_secret,
)
from peerhost.setup._fs import (
    ensure_safe_dir,
    harden_existing_file,
    safe_atomic_write_bytes,
    safe_read_bytes,
)
from peerhost.setup.models import GeneratedSecrets, SetupPlan

_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f-\x9f]")
# Reject shell, Compose, systemd, and TOML metacharacters on reused secrets so
# `deploy/.env`, `run-coordinator.sh`, and TOML/YAML renders remain injection-free.
_FORBIDDEN_ENV_CHARS = frozenset({"$", "`", "'", '"', "\\", ";", "#"})
_FORBIDDEN_TOML_CHARS = frozenset({"\r", "\n", '"', "[", "]", "\\", "{", "}"})
_CA_VALIDITY_DAYS = 3650
_SERVER_CERT_VALIDITY_DAYS = 825
_RENEW_THRESHOLD_DAYS = 30


@dataclass(frozen=True)
class FrpPkiResult:
    """Paths, in-memory public CA PEM, and regeneration flags for FRP PKI."""

    ca_key_path: Path
    ca_cert_path: Path
    server_cert_path: Path
    server_key_path: Path
    regenerated_ca: bool
    regenerated_server_cert: bool
    ca_cert_pem: bytes = b""


def _is_usable_secret(
    value: str | None,
    *,
    min_length: int,
    forbid_toml_chars: bool = False,
    check_admin_placeholder: bool = False,
) -> bool:
    if not value or not isinstance(value, str):
        return False
    cleaned = value.strip()
    if len(cleaned) < min_length:
        return False
    if _CONTROL_OR_SPACE_RE.search(cleaned):
        return False
    if any(ch in _FORBIDDEN_ENV_CHARS for ch in cleaned):
        return False
    if _is_placeholder_secret(cleaned):
        return False
    if check_admin_placeholder and _is_admin_placeholder(cleaned):
        return False
    return not (forbid_toml_chars and any(ch in _FORBIDDEN_TOML_CHARS for ch in cleaned))


def _is_valid_x25519_pair(priv_b64: str | None, pub_b64: str | None) -> bool:
    if not priv_b64 or not pub_b64:
        return False
    try:
        priv_raw = base64.b64decode(priv_b64.strip(), validate=True)
        pub_raw = base64.b64decode(pub_b64.strip(), validate=True)
        if len(priv_raw) != 32 or len(pub_raw) != 32:
            return False
        derived = (
            X25519PrivateKey.from_private_bytes(priv_raw)
            .public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        return derived == pub_raw
    except (ValueError, TypeError):
        return False


def generate_rathole_keypair() -> tuple[str, str]:
    """Generate a Noise NK X25519 keypair matching ``rathole --genkey`` base64 format."""
    private_key = X25519PrivateKey.generate()
    priv_raw = private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return (
        base64.b64encode(priv_raw).decode("ascii"),
        base64.b64encode(pub_raw).decode("ascii"),
    )


def _new_distinct_hex(nbytes: int, forbidden: set[str]) -> str:
    while True:
        candidate = secrets.token_hex(nbytes)
        if candidate not in forbidden:
            forbidden.add(candidate)
            return candidate


def generate_secrets(
    plan: SetupPlan,
    existing: Mapping[str, str] | None = None,
    *,
    rotate: bool = False,
) -> GeneratedSecrets:
    """Generate or safely reuse all required cryptographic secrets for ``plan``."""
    src = {} if (rotate or existing is None) else dict(existing)
    reused: list[str] = []
    used_primary: set[str] = set()

    def _pick(
        env_key: str,
        *,
        min_length: int,
        nbytes: int,
        distinct_from_primary: bool = False,
        forbid_toml_chars: bool = False,
        check_admin_placeholder: bool = False,
    ) -> str:
        candidate = src.get(env_key, "").strip()
        if (
            _is_usable_secret(
                candidate,
                min_length=min_length,
                forbid_toml_chars=forbid_toml_chars,
                check_admin_placeholder=check_admin_placeholder,
            )
            and (not distinct_from_primary or candidate not in used_primary)
        ):
            if distinct_from_primary:
                used_primary.add(candidate)
            reused.append(env_key)
            return candidate
        generated = _new_distinct_hex(nbytes, used_primary if distinct_from_primary else set())
        if distinct_from_primary:
            used_primary.add(generated)
        return generated

    secret_key = _pick(
        "PEERHOST_SECRET_KEY",
        min_length=MIN_SECRET_KEY_LENGTH,
        nbytes=32,
        distinct_from_primary=True,
    )
    api_key = _pick(
        "PEERHOST_API_KEY",
        min_length=MIN_API_KEY_LENGTH,
        nbytes=32,
        distinct_from_primary=True,
    )
    admin_key = (
        _pick(
            "PEERHOST_ADMIN_KEY",
            min_length=MIN_API_KEY_LENGTH,
            nbytes=32,
            distinct_from_primary=True,
            check_admin_placeholder=True,
        )
        if plan.enable_admin
        else ""
    )

    velocity_secret = (
        _pick(
            "PEERHOST_VELOCITY_SECRET",
            min_length=24,
            nbytes=24,
            forbid_toml_chars=True,
        )
        if plan.uses_velocity_forwarding
        else ""
    )

    frps_token = (
        _pick(
            "PEERHOST_FRPS_TOKEN",
            min_length=24,
            nbytes=32,
            forbid_toml_chars=True,
        )
        if (plan.anti_kick and plan.tunnel_provider == "frp")
        else ""
    )
    rathole_token = (
        _pick(
            "PEERHOST_RATHOLE_TOKEN",
            min_length=24,
            nbytes=32,
            forbid_toml_chars=True,
        )
        if (plan.anti_kick and plan.tunnel_provider == "rathole")
        else ""
    )
    rathole_priv = ""
    rathole_pub = ""

    if plan.anti_kick and plan.tunnel_provider == "rathole":
        existing_priv = src.get("PEERHOST_RATHOLE_PRIVATE_KEY", "").strip()
        existing_pub = src.get("PEERHOST_RATHOLE_PUBLIC_KEY", "").strip()
        if _is_valid_x25519_pair(existing_priv, existing_pub):
            rathole_priv, rathole_pub = existing_priv, existing_pub
            reused.extend(["PEERHOST_RATHOLE_PRIVATE_KEY", "PEERHOST_RATHOLE_PUBLIC_KEY"])
        else:
            rathole_priv, rathole_pub = generate_rathole_keypair()

    return GeneratedSecrets(
        secret_key=secret_key,
        api_key=api_key,
        admin_key=admin_key,
        velocity_secret=velocity_secret,
        frps_token=frps_token,
        rathole_token=rathole_token,
        rathole_private_key=rathole_priv,
        rathole_public_key=rathole_pub,
        reused_keys=tuple(reused),
    )


def read_cert_sans(cert_path: Path) -> tuple[frozenset[str], frozenset[str]]:
    """Return ``(dns_names, ip_addresses)`` extracted from a PEM X.509 certificate."""
    cert = x509.load_pem_x509_certificate(safe_read_bytes(cert_path))
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return frozenset(), frozenset()
    dns_names = frozenset(name.lower() for name in san.get_values_for_type(x509.DNSName))
    ip_addrs = frozenset(str(addr) for addr in san.get_values_for_type(x509.IPAddress))
    return dns_names, ip_addrs


def _normalize_san_inputs(
    dns_names: Sequence[str],
    ip_addrs: Sequence[str],
) -> tuple[list[str], list[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    dns_set: set[str] = {"localhost"}
    ip_set: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = {
        ipaddress.IPv4Address("127.0.0.1")
    }
    for raw_dns in dns_names:
        cleaned = raw_dns.strip().lower().rstrip(".")
        if not cleaned:
            continue
        try:
            ip_set.add(ipaddress.ip_address(cleaned))
        except ValueError:
            dns_set.add(cleaned)
    for raw_ip in ip_addrs:
        cleaned_ip = raw_ip.strip()
        if not cleaned_ip:
            continue
        ip_set.add(ipaddress.ip_address(cleaned_ip))
    return sorted(dns_set), sorted(ip_set, key=str)


def _ed25519_pub_matches(private_key: Ed25519PrivateKey, cert: x509.Certificate) -> bool:
    cert_pub = cert.public_key()
    if not isinstance(cert_pub, Ed25519PublicKey):
        return False
    return private_key.public_key().public_bytes_raw() == cert_pub.public_bytes_raw()


def _load_valid_ca(
    ca_key_path: Path,
    ca_cert_path: Path,
    *,
    now: datetime.datetime,
) -> tuple[Ed25519PrivateKey, x509.Certificate, bytes] | None:
    if not (ca_key_path.is_file() and ca_cert_path.is_file()):
        return None
    try:
        loaded_key = load_pem_private_key(safe_read_bytes(ca_key_path), password=None)
        if not isinstance(loaded_key, Ed25519PrivateKey):
            return None
        ca_cert_pem = safe_read_bytes(ca_cert_path)
        ca_cert = x509.load_pem_x509_certificate(ca_cert_pem)
        if ca_cert.not_valid_after_utc <= now + datetime.timedelta(days=_RENEW_THRESHOLD_DAYS):
            return None
        if not _ed25519_pub_matches(loaded_key, ca_cert):
            return None
        return loaded_key, ca_cert, ca_cert_pem
    except (OSError, ValueError):
        return None


def _server_cert_matches(
    server_cert_path: Path,
    server_key_path: Path,
    ca_cert: x509.Certificate,
    *,
    expected_dns: frozenset[str],
    expected_ips: frozenset[str],
    now: datetime.datetime,
) -> bool:
    if not (server_cert_path.is_file() and server_key_path.is_file()):
        return False
    try:
        srv_key = load_pem_private_key(safe_read_bytes(server_key_path), password=None)
        if not isinstance(srv_key, Ed25519PrivateKey):
            return False
        srv_cert = x509.load_pem_x509_certificate(safe_read_bytes(server_cert_path))
        if srv_cert.not_valid_after_utc <= now + datetime.timedelta(days=_RENEW_THRESHOLD_DAYS):
            return False
        if not _ed25519_pub_matches(srv_key, srv_cert):
            return False
        ca_pub = ca_cert.public_key()
        if not isinstance(ca_pub, Ed25519PublicKey):
            return False
        ca_pub.verify(srv_cert.signature, srv_cert.tbs_certificate_bytes)
        dns_sans, ip_sans = read_cert_sans(server_cert_path)
        return expected_dns <= dns_sans and expected_ips <= ip_sans
    except Exception:
        return False


def ensure_frp_pki(
    certs_dir: Path,
    secrets_dir: Path,
    *,
    dns_names: Sequence[str],
    ip_addrs: Sequence[str],
    force: bool = False,
    target_uid: int | None = None,
    target_gid: int | None = None,
) -> FrpPkiResult:
    """Create or reuse an Ed25519 private CA and SAN-matched TLS server cert for ``frps``.

    Security boundaries:
    - ``ca.key`` lives exclusively inside ``secrets_dir`` (``0o700``), never in ``certs_dir``.
    - All directory/file creation, ``fchmod``, and ``fchown`` operations reject symlinks via
      ``O_NOFOLLOW`` and pin ownership on the temp file FD before ``os.replace``.
    """
    if secrets_dir.is_symlink() or certs_dir.is_symlink():
        raise ValueError("Refusing symlink for FRP PKI secrets_dir or certs_dir.")

    safe_secrets_dir = ensure_safe_dir(
        secrets_dir.parent,
        secrets_dir.name,
        mode=0o700,
        uid=target_uid,
        gid=target_gid,
    )
    safe_certs_dir = ensure_safe_dir(
        certs_dir.parent,
        certs_dir.name,
        mode=0o700,
        uid=target_uid,
        gid=target_gid,
    )

    ca_key_path = safe_secrets_dir / "ca.key"
    ca_cert_path = safe_certs_dir / "ca.crt"
    server_cert_path = safe_certs_dir / "server.crt"
    server_key_path = safe_certs_dir / "server.key"

    now = datetime.datetime.now(datetime.UTC)
    norm_dns, norm_ips = _normalize_san_inputs(dns_names, ip_addrs)
    expected_dns = frozenset(norm_dns)
    expected_ips = frozenset(str(addr) for addr in norm_ips)

    loaded_ca = None if force else _load_valid_ca(ca_key_path, ca_cert_path, now=now)
    regenerated_ca = loaded_ca is None

    if loaded_ca is None:
        ca_key = Ed25519PrivateKey.generate()
        ca_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PeerHost-FRP-CA")])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_subject)
            .issuer_name(ca_subject)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=_CA_VALIDITY_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                critical=False,
            )
            .sign(private_key=ca_key, algorithm=None)
        )
        ca_cert_pem = ca_cert.public_bytes(Encoding.PEM)
        safe_atomic_write_bytes(
            safe_secrets_dir,
            "ca.key",
            ca_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
            mode=0o600,
            uid=target_uid,
            gid=target_gid,
        )
        safe_atomic_write_bytes(
            safe_certs_dir,
            "ca.crt",
            ca_cert_pem,
            mode=0o644,
            uid=target_uid,
            gid=target_gid,
        )
    else:
        ca_key, ca_cert, ca_cert_pem = loaded_ca
        harden_existing_file(ca_key_path, mode=0o600, uid=target_uid, gid=target_gid)
        harden_existing_file(ca_cert_path, mode=0o644, uid=target_uid, gid=target_gid)

    need_server_cert = force or regenerated_ca or not _server_cert_matches(
        server_cert_path,
        server_key_path,
        ca_cert,
        expected_dns=expected_dns,
        expected_ips=expected_ips,
        now=now,
    )

    if need_server_cert:
        server_key = Ed25519PrivateKey.generate()
        primary_cn = next((d for d in norm_dns if d != "localhost"), None) or str(norm_ips[0])
        san_entries: list[x509.GeneralName] = [x509.DNSName(d) for d in norm_dns]
        san_entries.extend(x509.IPAddress(addr) for addr in norm_ips)
        server_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, primary_cn)]))
            .issuer_name(ca_cert.subject)
            .public_key(server_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=_SERVER_CERT_VALIDITY_DAYS))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .sign(private_key=ca_key, algorithm=None)
        )
        safe_atomic_write_bytes(
            safe_certs_dir,
            "server.key",
            server_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
            mode=0o600,
            uid=target_uid,
            gid=target_gid,
        )
        safe_atomic_write_bytes(
            safe_certs_dir,
            "server.crt",
            server_cert.public_bytes(Encoding.PEM),
            mode=0o644,
            uid=target_uid,
            gid=target_gid,
        )
    else:
        harden_existing_file(server_key_path, mode=0o600, uid=target_uid, gid=target_gid)
        harden_existing_file(server_cert_path, mode=0o644, uid=target_uid, gid=target_gid)

    return FrpPkiResult(
        ca_key_path=ca_key_path,
        ca_cert_path=ca_cert_path,
        server_cert_path=server_cert_path,
        server_key_path=server_key_path,
        regenerated_ca=regenerated_ca,
        regenerated_server_cert=need_server_cert,
        ca_cert_pem=ca_cert_pem,
    )

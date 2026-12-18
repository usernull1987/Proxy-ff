"""
Root CA & Dynamic Leaf Certificate Manager for HTTPS MITM.
Uses `cryptography` to generate a local Root CA (embedded into .mobileconfig)
and sign per-hostname TLS certificates on the fly for CONNECT interception.
"""

from __future__ import annotations

import datetime
import ipaddress
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


class CertAuthority:
    def __init__(self, cert_dir: Path) -> None:
        self.cert_dir = cert_dir
        self.cert_dir.mkdir(parents=True, exist_ok=True)
        self.ca_cert_path = self.cert_dir / "ca.crt"
        self.ca_key_path = self.cert_dir / "ca.key"
        self._host_ctx_cache: dict[str, ssl.SSLContext] = {}
        self._ensure_ca()

    def _ensure_ca(self) -> None:
        if self.ca_cert_path.exists() and self.ca_key_path.exists():
            self.ca_cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
            self.ca_key = serialization.load_pem_private_key(
                self.ca_key_path.read_bytes(), password=None
            )
            return

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "TH"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Proxy-FF Lab"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Proxy-FF Root CA"),
            ]
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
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
            .sign(key, hashes.SHA256())
        )
        self.ca_key_path.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        self.ca_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self.ca_cert = cert
        self.ca_key = key

    def ca_der_bytes(self) -> bytes:
        return self.ca_cert.public_bytes(serialization.Encoding.DER)

    def get_server_ssl_context(self, hostname: str) -> ssl.SSLContext:
        if hostname in self._host_ctx_cache:
            return self._host_ctx_cache[hostname]

        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
        now = datetime.datetime.now(datetime.timezone.utc)

        try:
            san_entry: x509.GeneralName = x509.IPAddress(ipaddress.ip_address(hostname))
        except ValueError:
            san_entry = x509.DNSName(hostname)

        leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.ca_cert.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([san_entry]), critical=False)
            .sign(self.ca_key, hashes.SHA256())
        )

        host_safe = hostname.replace(":", "_")
        crt_file = self.cert_dir / f"leaf_{host_safe}.crt"
        key_file = self.cert_dir / f"leaf_{host_safe}.key"
        crt_file.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
        key_file.write_bytes(
            leaf_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(crt_file), keyfile=str(key_file))
        self._host_ctx_cache[hostname] = ctx
        return ctx

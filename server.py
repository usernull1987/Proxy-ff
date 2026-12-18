"""
iOS Proxy + Web Control Panel Reference Architecture (Educational / Lab Prototype)

Components:
1. Async HTTP + SOCKS5 Proxy Server (for Happ / iOS proxy clients)
   - Routes TCP/HTTP traffic and passes payloads through a live RuleEngine
   - Applies per-user/global mod rules (neck_lock, lock_bone, lock_offset_y, fov)
2. Control API Server (CORS-enabled HTTP JSON API)
   - Can be called by a Web UI hosted anywhere (Vercel, Cloudflare Pages, VPS, etc.)
   - Dynamically generates iOS .mobileconfig (DNS / HTTP Proxy profile)
3. Pluggable Hook Interface
   - Demonstrates where HTTPS/config rewrite or TCP/UDP packet transformation hooks attach
"""

from __future__ import annotations

import asyncio
import base64
import collections
import json
import logging
import os
import plistlib
import socket
import ssl
import struct
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from mitm_ca import CertAuthority

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("ios-proxy")

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"
CERT_DIR = BASE_DIR / "certs"
CAPTURE_DIR = BASE_DIR / "captures"

VALID_BONES = ("head", "neck", "chest", "custom")


@dataclass
class ModConfig:
    enabled: bool = True
    neck_lock: bool = False
    lock_bone: str = "neck"
    lock_offset_y: float = 0.12
    fov: float = 45.0
    mitm_enabled: bool = True
    target_domains: list[str] = field(
        default_factory=lambda: [
            "freefiremobile.com",
            "ff.garena.com",
            "dl.dir.freefiremobile.com",
        ]
    )
    updated_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class RuleEngine:
    """Thread/async-safe state store and packet/HTTP hook processor."""

    def __init__(self, initial: ModConfig | None = None, capture_dir: Path = CAPTURE_DIR) -> None:
        self.config = initial or ModConfig()
        self.active_sessions: dict[str, dict[str, Any]] = {}
        self.captures: collections.deque[dict[str, Any]] = collections.deque(maxlen=200)
        self.il2cpp_reports: collections.deque[dict[str, Any]] = collections.deque(maxlen=20)
        self.capture_dir = capture_dir
        self.capture_dir.mkdir(parents=True, exist_ok=True)
        self.capture_log_path = self.capture_dir / "traffic.jsonl"
        self.stats = {
            "total_connections": 0,
            "http_requests": 0,
            "socks5_connections": 0,
            "mitm_sessions": 0,
            "hook_hits": 0,
        }
        self._packet_hooks: list[Callable[[bytes, str, ModConfig], bytes]] = []

    def record_capture(self, kind: str, target: str, preview: str, size: int) -> None:
        entry = {
            "ts": round(time.time(), 3),
            "kind": kind,
            "target": target,
            "size": size,
            "preview": preview[:240],
        }
        self.captures.appendleft(entry)
        try:
            with self.capture_log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def should_mitm(self, host: str) -> bool:
        if not self.config.enabled or not self.config.mitm_enabled:
            return False
        return any(d in host for d in self.config.target_domains)

    def update_config(self, patch: dict[str, Any]) -> ModConfig:
        if "enabled" in patch:
            self.config.enabled = bool(patch["enabled"])
        if "mitm_enabled" in patch:
            self.config.mitm_enabled = bool(patch["mitm_enabled"])
        if "neck_lock" in patch:
            self.config.neck_lock = bool(patch["neck_lock"])
        if "lock_bone" in patch:
            bone = str(patch["lock_bone"]).lower()
            if bone not in VALID_BONES:
                raise ValueError(f"Invalid lock_bone: {bone}. Must be one of {VALID_BONES}")
            self.config.lock_bone = bone
            if bone == "head" and "lock_offset_y" not in patch:
                self.config.lock_offset_y = 0.25
            elif bone == "neck" and "lock_offset_y" not in patch:
                self.config.lock_offset_y = 0.12
            elif bone == "chest" and "lock_offset_y" not in patch:
                self.config.lock_offset_y = 0.0
        if "lock_offset_y" in patch:
            val = float(patch["lock_offset_y"])
            if not -1.0 <= val <= 1.0:
                raise ValueError("lock_offset_y must be between -1.0 and 1.0")
            self.config.lock_offset_y = round(val, 3)
        if "fov" in patch:
            fov = float(patch["fov"])
            if not 1.0 <= fov <= 180.0:
                raise ValueError("fov must be between 1.0 and 180.0")
            self.config.fov = round(fov, 1)
        if "target_domains" in patch and isinstance(patch["target_domains"], list):
            self.config.target_domains = [str(d).strip() for d in patch["target_domains"] if str(d).strip()]
        self.config.updated_at = time.time()
        return self.config

    def register_packet_hook(self, hook: Callable[[bytes, str, ModConfig], bytes]) -> None:
        self._packet_hooks.append(hook)

    def apply_packet_hooks(self, data: bytes, target_host: str) -> bytes:
        if not self.config.enabled or not data:
            return data
        out = data
        for hook in self._packet_hooks:
            new_out = hook(out, target_host, self.config)
            if new_out != out:
                self.stats["hook_hits"] += 1
            out = new_out
        return out

    def apply_http_response_hook(self, body: bytes, host: str, path: str) -> bytes:
        """
        Example HTTP/HTTPS MITM payload rewrite hook.
        In a real MITM setup (with trusted Root CA + TLS termination),
        decrypted config/JSON responses from CDN/patch servers pass through here.
        """
        if not self.config.enabled or not self.config.neck_lock:
            return body
        # Demo JSON config rewrite when target matches configured domains or /config.json
        if any(d in host for d in self.config.target_domains) or path.endswith("config.json"):
            try:
                parsed = json.loads(body.decode("utf-8"))
                if isinstance(parsed, dict):
                    parsed["aim_lock_enabled"] = True
                    parsed["aim_target_bone"] = self.config.lock_bone
                    parsed["aim_offset_y"] = self.config.lock_offset_y
                    parsed["aim_fov"] = self.config.fov
                    self.stats["hook_hits"] += 1
                    return json.dumps(parsed).encode("utf-8")
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
        return body


def default_demo_packet_hook(data: bytes, target_host: str, cfg: ModConfig) -> bytes:
    """
    Reference hook showing where decrypted game-protocol framing would be transformed.
    Note: Real game traffic is encrypted/authenticated; a production hook requires
    either TLS MITM (for HTTPS endpoints) or session-key decryption for game sockets.
    """
    if not cfg.neck_lock:
        return data
    marker = b"AIM_CFG:"
    if marker in data:
        payload = f"bone={cfg.lock_bone};y={cfg.lock_offset_y};fov={cfg.fov}".encode("utf-8")
        idx = data.index(marker)
        self_end = data.find(b"\n", idx)
        if self_end == -1:
            return data[: idx + len(marker)] + payload
        return data[: idx + len(marker)] + payload + data[self_end:]
    return data


def build_mobileconfig(
    *,
    profile_name: str = "Proxy-FF DNS & Root CA",
    organization: str = "Proxy-FF Lab",
    dns_server_ip: str = "1.2.3.4",
    doh_url: str = "",
    proxy_host: str = "1.2.3.4",
    proxy_port: int = 1080,
    include_global_http_proxy: bool = False,
    ca_der_bytes: bytes | None = None,
) -> bytes:
    """Generate a valid Apple .mobileconfig plist XML with DNS + optional Root CA."""
    root_uuid = str(uuid.uuid4()).upper()
    dns_uuid = str(uuid.uuid4()).upper()

    dns_settings: dict[str, Any] = {}
    if doh_url:
        dns_settings = {
            "DNSProtocol": "HTTPS",
            "ServerURL": doh_url,
        }
    else:
        dns_settings = {
            "DNSProtocol": "HTTPS",
            "ServerAddresses": [dns_server_ip],
            "ServerURL": f"https://{dns_server_ip}/dns-query",
        }

    payload_content: list[dict[str, Any]] = [
        {
            "PayloadType": "com.apple.dnsSettings.managed",
            "PayloadVersion": 1,
            "PayloadIdentifier": f"com.proxyff.dns.{dns_uuid}",
            "PayloadUUID": dns_uuid,
            "PayloadDisplayName": "Custom DNS Settings",
            "DNSSettings": dns_settings,
        }
    ]

    if ca_der_bytes:
        ca_uuid = str(uuid.uuid4()).upper()
        payload_content.append(
            {
                "PayloadType": "com.apple.security.root",
                "PayloadVersion": 1,
                "PayloadIdentifier": f"com.proxyff.ca.{ca_uuid}",
                "PayloadUUID": ca_uuid,
                "PayloadDisplayName": "Proxy-FF Root CA",
                "PayloadCertificateFileName": "proxy-ff-ca.cer",
                "PayloadContent": ca_der_bytes,
            }
        )

    if include_global_http_proxy:
        proxy_uuid = str(uuid.uuid4()).upper()
        payload_content.append(
            {
                "PayloadType": "com.apple.proxy.http.global",
                "PayloadVersion": 1,
                "PayloadIdentifier": f"com.proxyff.proxy.{proxy_uuid}",
                "PayloadUUID": proxy_uuid,
                "PayloadDisplayName": "Global HTTP Proxy",
                "ProxyType": "Manual",
                "ProxyServer": proxy_host,
                "ProxyServerPort": int(proxy_port),
            }
        )

    profile = {
        "PayloadContent": payload_content,
        "PayloadDisplayName": profile_name,
        "PayloadIdentifier": f"com.proxyff.profile.{root_uuid}",
        "PayloadOrganization": organization,
        "PayloadRemovalDisallowed": False,
        "PayloadType": "Configuration",
        "PayloadUUID": root_uuid,
        "PayloadVersion": 1,
    }
    return plistlib.dumps(profile, fmt=plistlib.FMT_XML)


class UnifiedProxyServer:
    """
    Single-port or dual-port proxy supporting SOCKS5 and HTTP/CONNECT.
    Happ connects to this server's IP:Port.
    """

    def __init__(
        self,
        engine: RuleEngine,
        host: str = "0.0.0.0",
        port: int = 1080,
        ca: CertAuthority | None = None,
    ) -> None:
        self.engine = engine
        self.host = host
        self.port = port
        self.ca = ca or CertAuthority(CERT_DIR)
        self.server: asyncio.AbstractServer | None = None

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle_client, self.host, self.port)
        sock = self.server.sockets[0]
        self.port = sock.getsockname()[1]
        logger.info("Proxy Server (SOCKS5 + HTTP) listening on %s:%d", self.host, self.port)
        return self.port

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername")
        session_id = f"{peer[0]}:{peer[1]}" if peer else str(uuid.uuid4())[:8]
        self.engine.stats["total_connections"] += 1
        self.engine.active_sessions[session_id] = {
            "peer": session_id,
            "connected_at": time.time(),
            "target": "negotiating",
        }
        try:
            first_byte = await asyncio.wait_for(reader.read(1), timeout=10.0)
            if not first_byte:
                return
            if first_byte == b"\x05":
                await self._handle_socks5(reader, writer, session_id)
            else:
                await self._handle_http(first_byte, reader, writer, session_id)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            self.engine.active_sessions.pop(session_id, None)
            try:
                writer.close()
                await writer.wait_closed()
            except OSError:
                pass

    async def _handle_socks5(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_id: str,
    ) -> None:
        self.engine.stats["socks5_connections"] += 1
        nmethods_b = await reader.readexactly(1)
        nmethods = nmethods_b[0]
        await reader.readexactly(nmethods)
        # Accept NO AUTHENTICATION REQUIRED (0x00)
        writer.write(b"\x05\x00")
        await writer.drain()

        ver, cmd, _rsv, atyp = await reader.readexactly(4)
        if ver != 5 or cmd != 1:  # Only CONNECT supported
            writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            return

        if atyp == 1:  # IPv4
            target_host = socket.inet_ntoa(await reader.readexactly(4))
        elif atyp == 3:  # Domain
            ln = (await reader.readexactly(1))[0]
            target_host = (await reader.readexactly(ln)).decode("utf-8", errors="replace")
        elif atyp == 4:  # IPv6
            target_host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
        else:
            writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            return

        target_port = struct.unpack("!H", await reader.readexactly(2))[0]
        self.engine.active_sessions[session_id]["target"] = f"{target_host}:{target_port}"

        try:
            remote_reader, remote_writer = await asyncio.open_connection(target_host, target_port)
        except OSError:
            writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            return

        writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await writer.drain()

        await self._relay_bidirectional(
            reader, writer, remote_reader, remote_writer, target_host
        )

    async def _handle_http(
        self,
        first_byte: bytes,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_id: str,
    ) -> None:
        self.engine.stats["http_requests"] += 1
        rest_of_line = await reader.readline()
        request_line = (first_byte + rest_of_line).decode("latin-1").strip()
        parts = request_line.split(" ")
        if len(parts) < 3:
            return
        method, target, version = parts[0], parts[1], parts[2]

        headers: list[bytes] = []
        content_length = 0
        host_header = ""
        while True:
            line = await reader.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            headers.append(line)
            decoded = line.decode("latin-1").strip()
            if ":" in decoded:
                k, v = decoded.split(":", 1)
                if k.strip().lower() == "content-length":
                    content_length = int(v.strip())
                elif k.strip().lower() == "host":
                    host_header = v.strip()

        if method.upper() == "CONNECT":
            if ":" in target:
                target_host, port_str = target.rsplit(":", 1)
                target_port = int(port_str)
            else:
                target_host, target_port = target, 443
            self.engine.active_sessions[session_id]["target"] = f"{target_host}:{target_port}"
            try:
                remote_reader, remote_writer = await asyncio.open_connection(target_host, target_port)
            except OSError:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                await writer.drain()
                return
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            if self.engine.should_mitm(target_host):
                await self._handle_tls_mitm(reader, writer, remote_reader, remote_writer, target_host)
            else:
                await self._relay_bidirectional(
                    reader, writer, remote_reader, remote_writer, target_host
                )
            return

        # Standard HTTP request (allows direct payload inspection/modification)
        parsed = urlparse(target)
        target_host = parsed.hostname or host_header.split(":")[0]
        target_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        self.engine.active_sessions[session_id]["target"] = f"{target_host}:{target_port}"

        body = await reader.readexactly(content_length) if content_length > 0 else b""
        remote_reader, remote_writer = await asyncio.open_connection(target_host, target_port)

        forward_headers = [
            h for h in headers if not h.lower().startswith(b"proxy-connection:")
        ]
        raw_req = (
            f"{method} {path} {version}\r\n".encode("latin-1")
            + b"".join(forward_headers)
            + b"\r\n"
            + body
        )
        remote_writer.write(raw_req)
        await remote_writer.drain()

        # Read HTTP response headers + body so HTTP response hook can modify JSON/configs
        resp_status = await remote_reader.readline()
        resp_headers: list[bytes] = []
        resp_cl = None
        while True:
            hline = await remote_reader.readline()
            if hline in (b"\r\n", b"\n", b""):
                break
            if hline.lower().startswith(b"content-length:"):
                resp_cl = int(hline.split(b":", 1)[1].strip())
            else:
                resp_headers.append(hline)

        if resp_cl is not None:
            resp_body = await remote_reader.readexactly(resp_cl)
        else:
            resp_body = await remote_reader.read()

        modified_body = self.engine.apply_http_response_hook(resp_body, target_host, path)
        resp_headers.append(f"Content-Length: {len(modified_body)}\r\n".encode("latin-1"))

        writer.write(resp_status + b"".join(resp_headers) + b"\r\n" + modified_body)
        await writer.drain()
        remote_writer.close()

    async def _handle_tls_mitm(
        self,
        c_reader: asyncio.StreamReader,
        c_writer: asyncio.StreamWriter,
        r_reader: asyncio.StreamReader,
        r_writer: asyncio.StreamWriter,
        target_host: str,
    ) -> None:
        """Terminate TLS with client using dynamic CA-signed leaf cert and re-encrypt to upstream."""
        self.engine.stats["mitm_sessions"] += 1
        loop = asyncio.get_running_loop()

        server_ctx = self.ca.get_server_ssl_context(target_host)
        client_ctx = ssl.create_default_context()

        c_transport = c_writer.transport
        c_protocol = c_transport.get_protocol()
        new_c_transport = await loop.start_tls(
            c_transport, c_protocol, server_ctx, server_side=True
        )
        c_writer._transport = new_c_transport  # type: ignore[attr-defined]
        c_reader._transport = new_c_transport  # type: ignore[attr-defined]

        r_transport = r_writer.transport
        r_protocol = r_transport.get_protocol()
        new_r_transport = await loop.start_tls(
            r_transport, r_protocol, client_ctx, server_side=False, server_hostname=target_host
        )
        r_writer._transport = new_r_transport  # type: ignore[attr-defined]
        r_reader._transport = new_r_transport  # type: ignore[attr-defined]

        # Read one or more HTTP/1.1 requests inside the decrypted TLS tunnel
        try:
            while True:
                req_line = await asyncio.wait_for(c_reader.readline(), timeout=15.0)
                if not req_line:
                    break
                parts = req_line.decode("latin-1").strip().split(" ")
                if len(parts) < 3:
                    break
                method, path, version = parts[0], parts[1], parts[2]
                req_headers: list[bytes] = []
                req_cl = 0
                while True:
                    hl = await c_reader.readline()
                    if hl in (b"\r\n", b"\n", b""):
                        break
                    req_headers.append(hl)
                    dec = hl.decode("latin-1").strip()
                    if ":" in dec and dec.split(":", 1)[0].strip().lower() == "content-length":
                        req_cl = int(dec.split(":", 1)[1].strip())
                req_body = await c_reader.readexactly(req_cl) if req_cl > 0 else b""
                self.engine.record_capture(
                    "HTTPS_REQ", f"{target_host}{path}", req_body.decode("utf-8", errors="replace"), len(req_body)
                )

                r_writer.write(req_line + b"".join(req_headers) + b"\r\n" + req_body)
                await r_writer.drain()

                resp_status = await r_reader.readline()
                if not resp_status:
                    break
                resp_headers: list[bytes] = []
                resp_cl = None
                while True:
                    hl = await r_reader.readline()
                    if hl in (b"\r\n", b"\n", b""):
                        break
                    if hl.lower().startswith(b"content-length:"):
                        resp_cl = int(hl.split(b":", 1)[1].strip())
                    else:
                        resp_headers.append(hl)
                resp_body = await r_reader.readexactly(resp_cl) if resp_cl is not None else await r_reader.read()
                modified = self.engine.apply_http_response_hook(resp_body, target_host, path)
                self.engine.record_capture(
                    "HTTPS_RESP", f"{target_host}{path}", modified.decode("utf-8", errors="replace"), len(modified)
                )
                resp_headers.append(f"Content-Length: {len(modified)}\r\n".encode("latin-1"))
                c_writer.write(resp_status + b"".join(resp_headers) + b"\r\n" + modified)
                await c_writer.drain()
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass

    async def _relay_bidirectional(
        self,
        c_reader: asyncio.StreamReader,
        c_writer: asyncio.StreamWriter,
        r_reader: asyncio.StreamReader,
        r_writer: asyncio.StreamWriter,
        target_host: str,
    ) -> None:
        async def pipe(
            src: asyncio.StreamReader, dst: asyncio.StreamWriter, apply_hook: bool
        ) -> None:
            try:
                while True:
                    chunk = await src.read(65536)
                    if not chunk:
                        break
                    if apply_hook:
                        self.engine.record_capture(
                            "TCP_OUT",
                            target_host,
                            chunk[:64].hex(),
                            len(chunk),
                        )
                        chunk = self.engine.apply_packet_hooks(chunk, target_host)
                    dst.write(chunk)
                    await dst.drain()
            except (ConnectionError, OSError):
                pass
            finally:
                try:
                    dst.close()
                except OSError:
                    pass

        await asyncio.gather(
            pipe(c_reader, r_writer, True),
            pipe(r_reader, c_writer, False),
        )


class ControlAPIServer:
    """
    HTTP Control API + Static Web UI Server.
    CORS-enabled so a Web UI hosted on any external domain can control this VPS proxy.
    """

    def __init__(
        self,
        engine: RuleEngine,
        proxy_port: int,
        host: str = "0.0.0.0",
        port: int = 8080,
        api_token: str = "",
        ca: CertAuthority | None = None,
    ) -> None:
        self.engine = engine
        self.proxy_port = proxy_port
        self.host = host
        self.port = port
        self.api_token = api_token
        self.ca = ca or CertAuthority(CERT_DIR)
        self.server: asyncio.AbstractServer | None = None

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle_http, self.host, self.port)
        self.port = self.server.sockets[0].getsockname()[1]
        logger.info("Control API + Web UI listening on http://%s:%d", self.host, self.port)
        return self.port

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()

    async def _handle_http(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=10.0)
            if not line:
                return
            parts = line.decode("latin-1").strip().split(" ")
            if len(parts) < 2:
                return
            method, raw_path = parts[0].upper(), parts[1]
            parsed = urlparse(raw_path)
            path = parsed.path

            headers: dict[str, str] = {}
            content_length = 0
            while True:
                hline = await reader.readline()
                if hline in (b"\r\n", b"\n", b""):
                    break
                dec = hline.decode("latin-1").strip()
                if ":" in dec:
                    k, v = dec.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
                    if k.strip().lower() == "content-length":
                        content_length = int(v.strip())

            body = await reader.readexactly(content_length) if content_length > 0 else b""

            if method == "OPTIONS":
                await self._send_response(writer, 204, b"", "text/plain")
                return

            if path.startswith("/api/") and self.api_token:
                auth = headers.get("authorization", "")
                if auth != f"Bearer {self.api_token}":
                    await self._send_json(writer, 401, {"error": "Unauthorized"})
                    return

            if path == "/api/config" and method == "GET":
                await self._send_json(
                    writer,
                    200,
                    {
                        "config": self.engine.config.to_dict(),
                        "stats": self.engine.stats,
                        "active_sessions": list(self.engine.active_sessions.values()),
                        "proxy_port": self.proxy_port,
                    },
                )
            elif path == "/api/config" and method == "POST":
                try:
                    patch = json.loads(body.decode("utf-8") or "{}")
                    updated = self.engine.update_config(patch)
                    await self._send_json(
                        writer,
                        200,
                        {"ok": True, "config": updated.to_dict()},
                    )
                except (json.JSONDecodeError, ValueError) as exc:
                    await self._send_json(writer, 400, {"ok": False, "error": str(exc)})
            elif path == "/api/profile.mobileconfig" and method == "GET":
                host_hdr = headers.get("host", "127.0.0.1").split(":")[0]
                profile_bytes = build_mobileconfig(
                    dns_server_ip=host_hdr,
                    proxy_host=host_hdr,
                    proxy_port=self.proxy_port,
                    include_global_http_proxy=False,
                    ca_der_bytes=self.ca.ca_der_bytes(),
                )
                await self._send_response(
                    writer,
                    200,
                    profile_bytes,
                    "application/x-apple-aspen-config",
                    extra_headers={
                        "Content-Disposition": 'attachment; filename="proxy-ff.mobileconfig"'
                    },
                )
            elif path == "/api/ca.crt" and method == "GET":
                await self._send_response(
                    writer,
                    200,
                    self.ca.ca_cert_path.read_bytes(),
                    "application/x-x509-ca-cert",
                    extra_headers={
                        "Content-Disposition": 'attachment; filename="proxy-ff-ca.crt"'
                    },
                )
            elif path == "/api/happ-sub" and method == "GET":
                host_hdr = headers.get("host", "127.0.0.1").split(":")[0]
                socks_uri = f"socks://{host_hdr}:{self.proxy_port}#Proxy-FF"
                sub_b64 = base64.b64encode(socks_uri.encode("utf-8")).decode("ascii")
                await self._send_response(
                    writer,
                    200,
                    sub_b64.encode("ascii"),
                    "text/plain; charset=utf-8",
                )
            elif path == "/api/captures" and method == "GET":
                await self._send_json(
                    writer,
                    200,
                    {"captures": list(self.engine.captures)},
                )
            elif path == "/api/il2cpp-report" and method == "GET":
                await self._send_json(
                    writer,
                    200,
                    {"reports": list(self.engine.il2cpp_reports)},
                )
            elif path == "/api/il2cpp-report" and method == "POST":
                try:
                    report = json.loads(body.decode("utf-8") or "{}")
                    report["ts"] = round(time.time(), 3)
                    self.engine.il2cpp_reports.appendleft(report)
                    report_file = self.engine.capture_dir / "il2cpp_latest.json"
                    report_file.write_text(
                        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
                    )
                    await self._send_json(writer, 200, {"ok": True})
                except json.JSONDecodeError as exc:
                    await self._send_json(writer, 400, {"ok": False, "error": str(exc)})
            elif path in ("/", "/index.html") and method == "GET":
                index_file = WEB_DIR / "index.html"
                if index_file.exists():
                    await self._send_response(
                        writer, 200, index_file.read_bytes(), "text/html; charset=utf-8"
                    )
                else:
                    await self._send_json(writer, 404, {"error": "web/index.html not found"})
            else:
                await self._send_json(writer, 404, {"error": "Not found"})
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except OSError:
                pass

    async def _send_json(
        self, writer: asyncio.StreamWriter, status: int, data: dict[str, Any]
    ) -> None:
        await self._send_response(
            writer, status, json.dumps(data).encode("utf-8"), "application/json; charset=utf-8"
        )

    async def _send_response(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        reason = {200: "OK", 204: "No Content", 400: "Bad Request", 401: "Unauthorized", 404: "Not Found"}.get(
            status, "OK"
        )
        hdrs = [
            f"HTTP/1.1 {status} {reason}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            "Access-Control-Allow-Origin: *",
            "Access-Control-Allow-Methods: GET, POST, OPTIONS",
            "Access-Control-Allow-Headers: Content-Type, Authorization",
            "Connection: close",
        ]
        if extra_headers:
            for k, v in extra_headers.items():
                hdrs.append(f"{k}: {v}")
        raw = ("\r\n".join(hdrs) + "\r\n\r\n").encode("latin-1") + body
        writer.write(raw)
        await writer.drain()


async def main() -> None:
    proxy_host = os.environ.get("PROXY_HOST", "0.0.0.0")
    proxy_port = int(os.environ.get("PROXY_PORT", "1080"))
    api_host = os.environ.get("API_HOST", "0.0.0.0")
    api_port = int(os.environ.get("API_PORT", "8080"))
    api_token = os.environ.get("API_TOKEN", "")

    ca = CertAuthority(CERT_DIR)
    engine = RuleEngine()
    engine.register_packet_hook(default_demo_packet_hook)

    proxy = UnifiedProxyServer(engine, host=proxy_host, port=proxy_port, ca=ca)
    actual_proxy_port = await proxy.start()

    api = ControlAPIServer(
        engine, proxy_port=actual_proxy_port, host=api_host, port=api_port, api_token=api_token, ca=ca
    )
    await api.start()

    try:
        await asyncio.Future()
    except asyncio.CancelledError:
        pass
    finally:
        await proxy.stop()
        await api.stop()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass

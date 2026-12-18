import asyncio
import json
import plistlib
import socket
import struct
import unittest
import urllib.request

from pathlib import Path
import tempfile

from ff_crypto import aes_cbc_decrypt, aes_cbc_encrypt, decode_protobuf_wire
from mitm_ca import CertAuthority
from server import (
    ControlAPIServer,
    ModConfig,
    RuleEngine,
    UnifiedProxyServer,
    build_mobileconfig,
    default_demo_packet_hook,
)


class TestRuleEngineAndMobileConfig(unittest.TestCase):
    def test_update_config_and_bone_presets(self) -> None:
        engine = RuleEngine()
        cfg = engine.update_config({"neck_lock": True, "lock_bone": "head"})
        self.assertTrue(cfg.neck_lock)
        self.assertEqual(cfg.lock_bone, "head")
        self.assertEqual(cfg.lock_offset_y, 0.25)

        cfg = engine.update_config({"lock_bone": "chest"})
        self.assertEqual(cfg.lock_offset_y, 0.0)

        cfg = engine.update_config({"lock_bone": "custom", "lock_offset_y": 0.18, "fov": 60})
        self.assertEqual(cfg.lock_offset_y, 0.18)
        self.assertEqual(cfg.fov, 60.0)

        with self.assertRaises(ValueError):
            engine.update_config({"lock_bone": "invalid_bone"})

    def test_aes_cbc_and_protobuf_wire(self) -> None:
        key = b"0123456789abcdef"
        iv = b"fedcba9876543210"
        # Protobuf wire: field 1 varint 150 (08 96 01), field 2 string "neck" (12 04 6e 65 63 6b)
        proto_raw = bytes.fromhex("08960112046e65636b")
        enc = aes_cbc_encrypt(proto_raw, key, iv)
        dec = aes_cbc_decrypt(enc, key, iv)
        self.assertEqual(dec, proto_raw)
        decoded = decode_protobuf_wire(dec)
        self.assertEqual(decoded[0], {"field": 1, "type": "varint", "value": 150})
        self.assertEqual(decoded[1], {"field": 2, "type": "string/bytes", "value": "neck"})

    def test_mobileconfig_valid_plist_with_root_ca(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ca = CertAuthority(Path(tmp))
            xml_bytes = build_mobileconfig(
                dns_server_ip="192.168.1.50",
                proxy_port=1080,
                ca_der_bytes=ca.ca_der_bytes(),
            )
            parsed = plistlib.loads(xml_bytes)
            self.assertEqual(parsed["PayloadType"], "Configuration")
            self.assertEqual(parsed["PayloadContent"][0]["PayloadType"], "com.apple.dnsSettings.managed")
            self.assertEqual(parsed["PayloadContent"][0]["DNSSettings"]["ServerAddresses"], ["192.168.1.50"])
            self.assertEqual(parsed["PayloadContent"][1]["PayloadType"], "com.apple.security.root")
            self.assertEqual(parsed["PayloadContent"][1]["PayloadContent"], ca.ca_der_bytes())


class TestLiveProxyAndAPI(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.engine = RuleEngine()
        self.engine.register_packet_hook(default_demo_packet_hook)

        self.proxy = UnifiedProxyServer(self.engine, host="127.0.0.1", port=0)
        self.proxy_port = await self.proxy.start()

        self.api = ControlAPIServer(
            self.engine, proxy_port=self.proxy_port, host="127.0.0.1", port=0
        )
        self.api_port = await self.api.start()

    async def asyncTearDown(self) -> None:
        await self.proxy.stop()
        await self.api.stop()

    async def test_api_toggle_and_mobileconfig_endpoint(self) -> None:
        def _req(path: str, data: dict | None = None) -> tuple[int, bytes]:
            url = f"http://127.0.0.1:{self.api_port}{path}"
            if data is not None:
                req = urllib.request.Request(
                    url,
                    data=json.dumps(data).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
            else:
                req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read()

        status, raw = await asyncio.to_thread(
            _req, "/api/config", {"neck_lock": True, "lock_bone": "neck", "fov": 55}
        )
        self.assertEqual(status, 200)
        body = json.loads(raw.decode("utf-8"))
        self.assertTrue(body["ok"])
        self.assertTrue(body["config"]["neck_lock"])
        self.assertEqual(body["config"]["fov"], 55.0)

        status, prof = await asyncio.to_thread(_req, "/api/profile.mobileconfig")
        self.assertEqual(status, 200)
        parsed = plistlib.loads(prof)
        self.assertEqual(parsed["PayloadType"], "Configuration")

        status, rep_res = await asyncio.to_thread(
            _req,
            "/api/il2cpp-report",
            {"classes": [{"namespace": "COW.GamePlay", "class": "Player", "fields": [{"name": "HeadTF", "offset": "0x120"}]}]},
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(rep_res.decode("utf-8"))["ok"])

        status, rep_get = await asyncio.to_thread(_req, "/api/il2cpp-report")
        self.assertEqual(status, 200)
        reports = json.loads(rep_get.decode("utf-8"))["reports"]
        self.assertEqual(reports[0]["classes"][0]["class"], "Player")

        status, sub_raw = await asyncio.to_thread(_req, "/api/happ-sub")
        self.assertEqual(status, 200)
        import base64
        decoded_sub = base64.b64decode(sub_raw).decode("utf-8")
        self.assertEqual(decoded_sub, f"socks://127.0.0.1:{self.proxy_port}#Proxy-FF")

    async def test_socks5_relay_with_packet_hook(self) -> None:
        # Start mock TCP echo server
        async def echo_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            data = await r.read(1024)
            w.write(data)
            await w.drain()
            w.close()

        echo_srv = await asyncio.start_server(echo_handler, "127.0.0.1", 0)
        echo_port = echo_srv.sockets[0].getsockname()[1]

        try:
            self.engine.update_config({"neck_lock": True, "lock_bone": "head", "fov": 70})

            reader, writer = await asyncio.open_connection("127.0.0.1", self.proxy_port)
            # SOCKS5 greeting: ver=5, nmethods=1, method=0 (no auth)
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            self.assertEqual(await reader.readexactly(2), b"\x05\x00")

            # SOCKS5 CONNECT 127.0.0.1:echo_port
            req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", echo_port)
            writer.write(req)
            await writer.drain()
            resp = await reader.readexactly(10)
            self.assertEqual(resp[:2], b"\x05\x00")

            # Send payload containing hook marker
            writer.write(b"PKT|AIM_CFG:default\n")
            await writer.drain()
            echoed = await reader.read(1024)
            self.assertIn(b"AIM_CFG:bone=head;y=0.25;fov=70.0\n", echoed)
            writer.close()
        finally:
            echo_srv.close()
            await echo_srv.wait_closed()

    async def test_http_proxy_response_hook(self) -> None:
        # Mock HTTP server serving /config.json
        async def http_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            await r.readuntil(b"\r\n\r\n")
            payload = json.dumps({"aim_lock_enabled": False, "version": 1}).encode("utf-8")
            w.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(payload)}\r\n\r\n".encode("latin-1")
                + payload
            )
            await w.drain()
            w.close()

        http_srv = await asyncio.start_server(http_handler, "127.0.0.1", 0)
        http_port = http_srv.sockets[0].getsockname()[1]

        try:
            self.engine.update_config({"neck_lock": True, "lock_bone": "neck", "lock_offset_y": 0.14})
            reader, writer = await asyncio.open_connection("127.0.0.1", self.proxy_port)
            req = (
                f"GET http://127.0.0.1:{http_port}/config.json HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{http_port}\r\n\r\n"
            ).encode("latin-1")
            writer.write(req)
            await writer.drain()

            raw_resp = await reader.read(4096)
            _, body_bytes = raw_resp.split(b"\r\n\r\n", 1)
            parsed = json.loads(body_bytes.decode("utf-8"))
            self.assertTrue(parsed["aim_lock_enabled"])
            self.assertEqual(parsed["aim_target_bone"], "neck")
            self.assertEqual(parsed["aim_offset_y"], 0.14)
            writer.close()
        finally:
            http_srv.close()
            await http_srv.wait_closed()


if __name__ == "__main__":
    unittest.main()

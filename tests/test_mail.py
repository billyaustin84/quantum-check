import asyncio
import contextlib
import ssl
import subprocess
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

import dns.name

from app import checks

PLAIN = [b"250-mx.example\r\n250 SIZE 1000\r\n"]
STARTTLS = [b"250-mx.example\r\n250-SIZE 1000\r\n250 STARTTLS\r\n"]
GREETING = b"220-mx.example\r\n220 ready\r\n"


def server_context():
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-subj", "/CN=mx.example",
                        "-keyout", f"{d}/key", "-out", f"{d}/cert"], capture_output=True, check=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(f"{d}/cert", f"{d}/key")
        return ctx


@contextlib.asynccontextmanager
async def smtp(banner=GREETING, ehlo=PLAIN, silent=False, stall=False, tls=None):
    """A fake mail server on 127.0.0.1. `ehlo` lists the replies to successive connections; the last one repeats."""
    tasks, count = set(), 0

    async def serve(reader, writer):
        nonlocal count
        tasks.add(asyncio.current_task())
        reply = ehlo[min(count, len(ehlo) - 1)]
        count += 1
        try:
            if silent:
                await asyncio.sleep(60)
            writer.write(banner)
            while banner.startswith(b"220") and (line := await reader.readline()):
                if line.startswith(b"EHLO"):
                    writer.write(reply)
                elif line.startswith(b"STARTTLS") and b"STARTTLS" in reply:
                    writer.write(b"220 go ahead\r\n")
                    if not tls:
                        break
                    await writer.start_tls(tls)
                elif stall:
                    await asyncio.sleep(60)
                else:
                    writer.write(b"502 what?\r\n")
        except (OSError, ValueError, asyncio.CancelledError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        server.close()
        for t in tasks:
            t.cancel()


class Mail(unittest.IsolatedAsyncioTestCase):
    async def check(self, ports):
        """Run check_mail() against hosts whose port 25 is really a local port."""
        real = checks.handshake

        async def handshake(host, ip, port, *args, **kwargs):
            self.assertEqual((ip, port), ("127.0.0.1", 25))
            return await real(host, ip, ports[host], *args, **kwargs)

        mx = [SimpleNamespace(preference=i, exchange=dns.name.from_text(h)) for i, h in enumerate(ports)]
        with (mock.patch.object(checks, "lookup", mock.AsyncMock(return_value=mx)),
              mock.patch.object(checks, "address", mock.AsyncMock(return_value="127.0.0.1")),
              mock.patch.object(checks, "handshake", handshake), mock.patch.object(checks, "TIMEOUT", 2)):
            [f] = await checks.check_mail("example.com")
        return f

    async def item_status(self, **server):
        async with smtp(**server) as port:
            f = await self.check({"mx.example": port})
        self.assertEqual(f["status"], f["items"][0]["status"])
        return f["status"]

    async def test_plaintext_server(self):
        for stall in (False, True):  # a stalled server must not turn into a timeout
            async with smtp(stall=stall) as port:
                f = await self.check({"mx.example": port})
            self.assertEqual((f["status"], f["items"][0]["status"]), ("act", "act"))
            self.assertEqual(f["title"], "Mail delivery is not encrypted")
            self.assertIn("unencrypted", f["detail"])
            self.assertIn("another network", f["detail"])
            self.assertLess(f["fix"].index("STARTTLS"), f["fix"].index("X25519MLKEM768"))

    async def test_turned_away(self):
        for banner in (b"554 no service\r\n", b"421-busy\r\n421 later\r\n"):
            self.assertEqual(await self.item_status(banner=banner), "unknown", banner)
        for ehlo in (b"550 no\r\n", b"421 later\r\n", b"", b"250-endless\r\n" * 200, b"250 " + b"x" * 5000 + b"\r\n"):
            self.assertEqual(await self.item_status(ehlo=[ehlo]), "unknown", ehlo[:20])

    async def test_no_answer(self):
        start = time.monotonic()
        self.assertEqual(await self.item_status(silent=True), "unknown")
        self.assertLess(time.monotonic() - start, 6)
        async with smtp() as port:
            pass
        self.assertEqual((await self.check({"mx.example": port}))["status"], "unknown")

    async def test_starttls_offered(self):
        self.assertEqual(await self.item_status(ehlo=STARTTLS), "unknown")  # offered, but TLS fails
        self.assertEqual(await self.item_status(ehlo=PLAIN + STARTTLS), "unknown")  # the two connections disagree
        self.assertEqual(await self.item_status(ehlo=STARTTLS, tls=server_context()), "ok")

    async def test_one_good_server_hides_nothing(self):
        async with smtp(ehlo=STARTTLS, tls=server_context()) as good, smtp() as plain, smtp(banner=b"554 no\r\n") as gone:
            f = await self.check({"good.example": good, "plain.example": plain, "gone.example": gone})
        self.assertEqual([i["status"] for i in f["items"]], ["ok", "act", "unknown"])
        self.assertEqual((f["status"], f["title"]), ("act", "Some mail servers don't offer encryption"))

    async def test_finding_status(self):
        pq, weak = ({"group": g, "protocol": "TLSv1.3"} for g in ("X25519MLKEM768", "X25519"))
        gone, plain = checks.Unreachable("gone"), checks.NoStartTLS("plain")
        for results, status, title in (
                ([pq, weak, gone], "act", "Mail delivery lacks post-quantum key exchange"),
                ([pq, weak, plain], "act", "Some mail servers don't offer encryption"),
                ([plain, plain], "act", "Mail delivery is not encrypted"),
                ([pq, pq], "ok", "Mail delivery uses post-quantum key exchange"),
                ([pq, gone, gone], "unknown", "Some mail servers could not be tested"),
                ([gone, gone], "unknown", "Mail servers could not be tested")):
            hosts = {f"mx{i}.example": r for i, r in enumerate(results)}
            mx = [SimpleNamespace(preference=i, exchange=dns.name.from_text(h)) for i, h in enumerate(hosts)]
            with (mock.patch.object(checks, "lookup", mock.AsyncMock(return_value=mx)),
                  mock.patch.object(checks, "address", mock.AsyncMock(return_value="127.0.0.1")),
                  mock.patch.object(checks, "handshake", mock.AsyncMock(side_effect=results))):
                [f] = await checks.check_mail("example.com")
            self.assertEqual((f["status"], f["title"]), (status, title))
            self.assertEqual("None of them" in f["detail"], title == "Mail servers could not be tested")


if __name__ == "__main__":
    unittest.main()

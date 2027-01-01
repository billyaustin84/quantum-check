import json
import unittest
from unittest import mock

from aiohttp.test_utils import TestClient, TestServer

from app import checks, main
from app.store import Store

NASTY = "<script>alert(1)</script>"


async def fake_scan(target):
    if target == "bad":
        raise checks.BadTarget("No such thing.")
    if target == "boom":
        raise RuntimeError("bug")
    status = "ok" if target == "good.example" else "act"
    return target, [checks.finding("Web · " + target, "secrecy", status, "Title " + NASTY, "Detail", "Fix",
                                   [checks.item(NASTY, "bücher 日本", status, "note")])]


class App(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.client = TestClient(TestServer(main.create_app(Store(":memory:"))))
        await self.client.start_server()
        patch = mock.patch.object(checks, "scan_domain", fake_scan)
        patch.start()
        self.addCleanup(patch.stop)
        self.addAsyncCleanup(self.client.close)

    async def check(self, targets, kind="domain"):
        r = await self.client.post("/api/check", json={"kind": kind, "targets": targets})
        return [json.loads(x) for x in (await r.text()).splitlines()]

    async def test_list_history_pdf_delete(self):
        with mock.patch("traceback.print_exc"):
            lines = await self.check("good.example, weak.example\nbad;boom, GOOD.example")
        self.assertEqual([x["total"] for x in lines[:-1]], [4, 4, 4, 4])
        report = lines[-1]["report"]
        self.assertEqual([r["target"] for r in report["results"]], ["GOOD.example", "weak.example", "bad", "boom"])
        self.assertEqual(report["overall"], "act")
        self.assertEqual([("error" in r) for r in report["results"]], [False, False, True, True])

        url = f"/api/history/{report['id']}"
        self.assertEqual((await (await self.client.get("/api/history")).json())[0]["targets"], 4)
        self.assertEqual(await (await self.client.get(url)).json(), report)
        pdf = await self.client.get(url + "/report.pdf")
        self.assertEqual((pdf.status, (await pdf.read())[:5]), (200, b"%PDF-"))
        self.assertNotIn(NASTY, main.pdf.to_html(report))
        self.assertEqual((await self.client.delete(url)).status, 200)
        self.assertEqual((await self.client.get(url)).status, 404)

    async def test_failures_are_not_saved(self):
        self.assertEqual(await self.check("bad"), [{"done": 1, "total": 1}, {"error": "No such thing."}])
        for text in (" , ", ",".join(f"d{i}.com" for i in range(51))):
            self.assertIn("error", (await self.check(text))[0])
        self.assertEqual(await (await self.client.get("/api/history")).json(), [])

    async def test_older_reports(self):
        store = self.client.app[main.STORE]
        for i in range(205):
            store.add({"created_at": main.now(), "kind": "domain", "title": f"r{i}", "overall": "act",
                       "results": [main.result("x", [checks.finding("A", "identity", "act", "T", "D")])]})

        async def page(query=""):
            return [r["title"] for r in await (await self.client.get("/api/history" + query)).json()]
        first = await (await self.client.get("/api/history")).json()
        self.assertEqual((len(first), first[-1]["title"]), (200, "r5"))
        last = first[-1]["id"]
        self.assertEqual((await self.client.delete(f"/api/history/{last}")).status, 200)
        self.assertEqual(await page(f"?before={last}"), ["r4", "r3", "r2", "r1", "r0"])  # none skipped
        oldest = f"/api/history/{last - 5}"
        self.assertEqual((await (await self.client.get(oldest)).json())["title"], "r0")
        self.assertEqual((await self.client.delete(oldest)).status, 200)
        self.assertEqual(await page(f"?before={last}"), ["r4", "r3", "r2", "r1"])
        self.assertEqual(await page("?before=1"), [])
        for bad in ("", "x", "-1", "1" * 13):
            self.assertEqual((await self.client.get(f"/api/history?before={bad}")).status, 400)

    async def test_other_sites_blocked(self):
        r = await self.client.get("/api/history", headers={"Host": "evil.example"})
        self.assertEqual(r.status, 403)
        r = await self.client.post("/api/check", data="{}")
        self.assertEqual(r.status, 415)
        self.assertIn("Content-Security-Policy", r.headers)


if __name__ == "__main__":
    unittest.main()

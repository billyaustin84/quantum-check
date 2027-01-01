import json
import tempfile
import unittest
from unittest import mock

from aiohttp.test_utils import TestClient, TestServer

from app import accounts, checks, main
from app.store import Store

from .test_keys import ssh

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

    async def test_failed_target_is_not_ready(self):
        report = (await self.check("good.example, bad"))[-1]["report"]
        self.assertEqual((report["overall"], report["headline"]),
                         ("unknown", "No problems found, but not everything was checked"))
        self.assertIn("1 of 2 targets couldn't be checked", report["subline"])
        self.assertEqual((await (await self.client.get("/api/history")).json())[0]["overall"], "unknown")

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


def findings(*statuses):
    return [checks.finding("Area", "identity", s, "Title", "Detail") for s in statuses]


class Overall(unittest.TestCase):
    TABLE = ((("act", "interim", "ok", "unknown"), "act", "1 thing to act on now"),
             (("interim", "ok", "unknown"), "interim", "Fine for now, not finished"),
             (("ok", "unknown"), "unknown", "No problems found, but not everything was checked"),
             (("ok", "ok", "info"), "ok", "Ready for post-quantum"),
             (("unknown", "info"), "unknown", "Nothing to rate"), (("info",), "unknown", "Nothing to rate"))

    def test_one_target(self):
        for statuses, overall, headline in self.TABLE:
            r = main.result("x", findings(*statuses))
            self.assertEqual((r["overall"], r["headline"]), (overall, headline))
            self.assertEqual("couldn't be completed" in r["subline"], "unknown" in statuses)

    def test_list(self):
        for statuses, overall, headline in self.TABLE:
            r = main.summarise([main.result("x", findings(s)) for s in statuses])
            self.assertEqual(r["overall"], overall)
            self.assertTrue(r["headline"].startswith(headline), r)

    def test_partly_rated(self):
        """ "Nothing to rate" would be wrong when a finding is unknown only because of some of its items."""
        pq, p384 = ssh("ssh-mldsa44-ed25519", b"x" * 1344), ssh("ecdsa-sha2-nistp384", b"nistp384", b"x" * 97)
        unreadable = "ssh-rsa AAAAnotakey"
        everything, some = "Everything we could rate uses post-quantum", "Some of what we could rate isn't post-quantum"

        def paste(*lines):
            return accounts.scan_paste("\n".join(lines))

        def account(*lines):
            return [accounts.ssh_finding("SSH login keys", [(x, "") for x in lines], "github", "login"),
                    accounts.gpg_finding([])]
        for scan in (paste, account):
            for lines, line in (((pq, unreadable), everything), ((p384, unreadable), some), ((pq, p384, unreadable), some)):
                one = main.result("x", scan(*lines))
                failed = {"target": "z", "error": "No."}
                for r in (one, main.summarise([one, main.result("y", findings("unknown"))]), main.summarise([one, failed]),
                          main.summarise([one, main.result("y", findings("ok"))])):
                    self.assertEqual((r["overall"], r["headline"]), ("unknown", "Not everything could be rated"))
                    self.assertTrue(r["subline"].startswith(line), r)
            r = main.result("x", scan(unreadable, unreadable))
            self.assertEqual((r["overall"], r["headline"]), ("unknown", "Nothing to rate"))

    def test_failed_targets_count_as_unknown(self):
        failed = {"target": "y", "error": "No."}
        for status, overall in (("act", "act"), ("interim", "interim"), ("ok", "unknown"), ("info", "unknown")):
            r = main.summarise([main.result("x", findings(status)), failed, failed])
            self.assertEqual(r["overall"], overall)
            self.assertIn("2 of 3 targets couldn't be checked", r["subline"])


class OldReports(unittest.TestCase):
    def test_overall_is_corrected(self):
        with tempfile.TemporaryDirectory() as d:
            path = f"{d}/history.db"
            store = Store(path)

            def target(*statuses):  # as saved by earlier versions
                return {"target": "x", "overall": "ok", "headline": "Ready for post-quantum", "subline": "",
                        "findings": findings(*statuses)}
            for results in ([target("ok")], [target("ok", "unknown")], [target("ok"), {"target": "y", "error": "No."}]):
                store.add({"created_at": main.now(), "kind": "domain", "title": "t", "overall": "ok", "results": results})
            store.db.close()

            store = Store(path)
            main.create_app(store)
            self.assertEqual([r["overall"] for r in store.list()], ["unknown", "unknown", "ok"])
            for row in store.list():
                report = main.with_verdict(store.get(row["id"]))
                self.assertEqual(report["overall"], row["overall"])
                self.assertEqual("Ready" in report["headline"], row["overall"] == "ok")
                self.assertIn(report["headline"], main.pdf.to_html(report))
            self.assertEqual(main.with_verdict(store.get(2))["results"][0]["overall"], "unknown")
            store.db.close()


if __name__ == "__main__":
    unittest.main()

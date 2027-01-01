"""Lookups that fail and keys that can't be read must show up in the report."""
import base64
import subprocess
import unittest
from types import SimpleNamespace
from unittest import mock

import dns.exception

from app import accounts, checks

from .test_keys import GNUPG_ED448


def rsa(bits):
    private = subprocess.run(["openssl", "genrsa", str(bits)], capture_output=True, check=True).stdout
    der = subprocess.run(["openssl", "rsa", "-pubout", "-outform", "DER"], input=private, capture_output=True,
                         check=True).stdout
    return "v=DKIM1; k=rsa; p=" + base64.b64encode(der).decode()


class DKIM(unittest.IsolatedAsyncioTestCase):
    async def check(self, records, default=()):
        async def lookup(name, _):
            answer = records.get(name.split(".")[0], default)
            if answer is None:
                raise dns.exception.Timeout
            return [SimpleNamespace(strings=[t.encode()]) for t in answer]
        with mock.patch.object(checks, "lookup", lookup):
            return await checks.check_dkim("x.example")

    async def test_nothing_found(self):
        self.assertEqual(await self.check({}), [])
        self.assertEqual(await self.check({"google": ["v=DKIM1; p="], "k1": ["v=spf1 -all"]}), [])
        self.assertEqual(await self.check({}, default=["v=DMARC1; p=reject"]), [])  # a wildcard record

    async def test_lookups_failed(self):
        for records, default, n in (({}, None, len(checks.DKIM_SELECTORS)), ({"google": None}, (), 1)):
            [f] = await self.check(records, default)
            self.assertEqual((f["status"], f["title"]), ("unknown", "Could not check DKIM keys"))
            self.assertIn(f"{n} of {len(checks.DKIM_SELECTORS)} DNS lookups failed", f["detail"])

    async def test_some_lookups_failed(self):
        for bits, alone, status in ((2048, "interim", "unknown"), (1024, "act", "act")):
            key = rsa(bits)
            self.assertEqual((await self.check({"google": [key]}))[0]["status"], alone)
            [f] = await self.check({"google": [key], "k1": None})
            self.assertEqual((f["status"], len(f["items"])), (status, 1))
            self.assertIn("lookups failed", f["detail"])
            self.assertNotIn("stopgap", f["title"])

    async def test_unreadable_key(self):
        for bad in ("v=DKIM1; p=AAAA", "p=not*base64"):
            [f] = await self.check({"google": [bad], "k1": [rsa(2048)]})
            self.assertEqual((f["status"], f["title"]), ("unknown", "1 of 2 DKIM keys could not be rated"))
            self.assertEqual((f["items"][0]["name"], f["items"][0]["value"]), ("Selector google", "unreadable"))


class GPG(unittest.IsolatedAsyncioTestCase):
    async def gitlab(self, gpg):
        class Reply:
            status = 200

            def __init__(self, text):
                self.body = text

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                pass

            async def text(self):
                return self.body
        session = SimpleNamespace(get=lambda url, **_: Reply(gpg if url.endswith(".gpg") else ""))
        return (await accounts.gitlab(session, "someone"))[1]

    async def test_gitlab_unreadable_key_is_shown(self):
        bad = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"
        for text in (bad, bad[:45], "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n-----END PGP PUBLIC KEY BLOCK-----\n"):
            f = await self.gitlab(text)
            self.assertEqual((f["status"], f["title"]), ("unknown", "1 of 1 GPG key could not be rated"))
            f = await self.gitlab(text + "\n" + GNUPG_ED448)
            self.assertEqual((f["status"], [i["value"] for i in f["items"]]), ("act", ["unreadable", "Ed448", "X448"]))

    async def test_gitlab_without_keys(self):
        self.assertEqual((await self.gitlab("\n"))["title"], "No GPG keys")


if __name__ == "__main__":
    unittest.main()

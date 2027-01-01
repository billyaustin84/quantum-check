"""A key that couldn't be rated must never be hidden by the others in its group."""
import unittest
from types import SimpleNamespace
from unittest import mock

import dns.name

from app import accounts, checks, keys

LABELS = {"ok": "PQ", "interim": "RSA-3072", "act": "Ed25519", "unknown": "???"}
# What the group gets, and whether the detail must mention what wasn't rated.
CASES = ((("ok", "unknown"), "unknown"), (("interim", "unknown"), "unknown"), (("act", "unknown"), "act"),
         (("ok", "interim"), "interim"), (("ok", "ok"), "ok"), (("unknown", "unknown"), "unknown"))


def rated(status, **extra):
    return keys.key(LABELS[status], status) | extra


class Unknown(unittest.IsolatedAsyncioTestCase):
    def check(self, f, statuses, want):
        self.assertEqual(f["status"], want, (f["title"], statuses))
        n = statuses.count("unknown")
        self.assertEqual("could not be rated" in f["detail"], n > 0, f)
        if n:
            self.assertIn(f"{n} of 2 ", f["detail"])
        if want == "unknown":
            self.assertIn("rated", f["title"])
            self.assertNotIn("post-quantum", f["title"])

    def test_ssh_keys(self):
        for statuses, want in CASES:
            with mock.patch.object(keys, "ssh_public_key", lambda s: rated(s, fingerprint="SHA256:x")):
                self.check(accounts.ssh_finding("SSH", [(s, "") for s in statuses], "github", "login"), statuses, want)
        f = accounts.ssh_finding("SSH", [("nonsense", "")], "gitlab", "login")
        self.assertEqual((f["status"], f["title"]), ("unknown", "1 of 1 SSH login key could not be rated"))

    def test_gpg_keys(self):
        for statuses, want in CASES:
            groups = [([rated(s, key_id="", primary=True, encrypts=False)], "", {}) for s in statuses]
            expired = ([rated("unknown", key_id="", primary=True, encrypts=False)], "expired", {})
            self.check(accounts.gpg_finding([*groups, expired]), statuses, want)

    def test_pasted_keys(self):
        for statuses, want in CASES:
            with mock.patch.object(keys, "scan_text", lambda _: ([rated(s, name="k") for s in statuses], 0)):
                [f] = accounts.scan_paste("")
            self.check(f, statuses, want)

    async def test_certificate_chain(self):
        for error in (None, "expired"):
            for statuses, want in CASES:
                certs = [rated(s, subject="s", issuer="i", self_signed=False, expires="") for s in statuses]
                with (mock.patch.object(checks, "fetch_chain", lambda *_: ([b""] * 2, error)),
                      mock.patch.object(keys, "certificate", mock.Mock(side_effect=certs))):
                    f = await checks.tls_certificate("Web", "x.example", "192.0.2.1", 443)
                self.assertNotIn("whole chain uses post-quantum" if "unknown" in statuses else "\0", f["detail"])
                if error:
                    self.assertEqual(f["status"], "act")
                else:
                    self.check(f, statuses, want)

    async def test_dkim(self):
        for statuses, want in CASES:
            async def lookup(name, _):
                i = {"google": 0, "selector1": 1}.get(name.split(".")[0])
                return [] if i is None else [SimpleNamespace(strings=[b"p=AAAA"])]
            with (mock.patch.object(checks, "lookup", lookup),
                  mock.patch.object(keys, "spki", mock.Mock(side_effect=[rated(s) for s in statuses]))):
                [f] = await checks.check_dkim("x.example")
            self.check(f, statuses, want)

    async def test_dnssec(self):
        async def zone_for_name(name, resolver):
            return name
        zone = dns.name.from_text("x.example")
        for parent in ("ok", "act"):
            for statuses, want in CASES:
                async def lookup(name, *_, **__):
                    return [SimpleNamespace(flags=256, s=s) for s in (statuses if name == zone else [parent])]
                with (mock.patch.object(dns.asyncresolver, "zone_for_name", zone_for_name),
                      mock.patch.object(checks, "lookup", lookup),
                      mock.patch.object(checks, "rate_dnskey", lambda r: rated(r.s))):
                    [f] = await checks.check_dnssec("x.example")
                # A weak parent zone lowers "act" to "interim", which must not hide an unrated key either.
                self.check(f, statuses, "unknown" if (parent, want) == ("act", "act") else want)


if __name__ == "__main__":
    unittest.main()

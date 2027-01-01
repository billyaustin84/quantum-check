import json
import re
import subprocess
import unittest
from unittest import mock

from aiohttp.test_utils import TestClient, TestServer

from app import accounts, keys, main
from app.store import Store

from .test_keys import GNUPG_ED448, rsa_line, ssh

MLDSA = ssh("ssh-mldsa44-ed25519", b"x" * 1344)
ED25519 = ssh("ssh-ed25519", b"x" * 32)
P384 = ssh("ecdsa-sha2-nistp384", b"nistp384", b"x" * 97)
BARE = ED25519.removesuffix(" me@host")
PRINT = keys.ssh_public_key(BARE)["fingerprint"][:23] + "…"


def rsa_pem(bits):
    private = subprocess.run(["openssl", "genrsa", str(bits)], capture_output=True, check=True).stdout
    return subprocess.run(["openssl", "rsa", "-RSAPublicKey_out"], input=private, capture_output=True,
                          check=True).stdout.decode()


def block(kind, body="AAAA"):
    return f"-----BEGIN {kind}-----\n{body}\n-----END {kind}-----\n"


def paste(*lines):
    [f] = accounts.scan_paste("\n".join(lines))
    return f


class Limits(unittest.TestCase):
    def test_last_key_is_read(self):
        f = paste(*[MLDSA] * 200, ED25519)
        self.assertEqual((f["status"], f["title"], len(f["items"])), ("act", "1 of 201 keys should be replaced", 201))

    def test_keys_left_out_are_reported(self):
        with mock.patch.object(keys, "MAX_KEYS", 5):
            for line, status in ((MLDSA, "unknown"), (P384, "unknown"), (ED25519, "act")):
                f = paste(*[line] * 7)
                self.assertEqual((f["status"], len(f["items"])), (status, 5))
                self.assertIn("2 more keys were not checked", f["detail"])
            self.assertEqual(paste(*[MLDSA] * 6)["title"], "1 key was not checked")
            self.assertEqual(paste(*[MLDSA] * 5)["status"], "ok")
            self.assertEqual(paste(*["@revoked h " + ED25519] * 6)["status"], "unknown")
            self.assertIn("1 more key was not checked", paste(GNUPG_ED448 * 3)["detail"])

    def test_pem_has_its_own_limit(self):
        with mock.patch.object(keys, "MAX_PEM", 2), mock.patch.object(keys, "spki", lambda _: keys.key("PQ", "ok")):
            f = paste(block("PUBLIC KEY") * 3, MLDSA)
        self.assertEqual((f["status"], f["title"], len(f["items"])), ("unknown", "1 key was not checked", 3))

    def test_real_limit(self):
        f = paste(*[ssh("ssh-mldsa87-p384", b"x")] * (keys.MAX_KEYS + 3))
        self.assertEqual((f["status"], len(f["items"])), ("unknown", keys.MAX_KEYS))
        self.assertIn("3 more keys", f["detail"])


class Formats(unittest.TestCase):
    def test_rsa_public_key(self):
        for bits, status in ((1024, "act"), (2048, "interim")):
            f = paste(rsa_pem(bits), MLDSA)
            self.assertEqual((f["status"], f["items"][0]["value"]), (status, f"RSA-{bits}"))

    def test_unsupported_blocks_are_shown(self):
        ssh2 = '---- BEGIN SSH2 PUBLIC KEY ----\nComment: "x"\nAAAA\n---- END SSH2 PUBLIC KEY ----\n'
        for text, name in ((block("CERTIFICATE REQUEST"), "CERTIFICATE REQUEST"), (ssh2, "SSH2 PUBLIC KEY"),
                           ("-----BEGIN CERTIFICATE-----\nAAAA\n", "CERTIFICATE"),  # cut short
                           ("-----BEGIN PGP PUBLIC KEY BLOCK-----\n", "PGP PUBLIC KEY BLOCK")):
            f = paste(text, MLDSA)
            self.assertEqual((f["status"], [i["name"] for i in f["items"]]), ("unknown", [name, "me@host"]))
            self.assertEqual(paste(text, ED25519)["status"], "act")

    def test_pgp_is_not_reported_twice(self):
        self.assertEqual([i["value"] for i in paste(GNUPG_ED448)["items"]], ["Ed448", "X448"])

    def test_private_keys_refused(self):
        script = (main.STATIC / "app.js").read_text()
        self.assertIn(keys.PRIVATE_RE.pattern, script)  # the page uses the same pattern
        for kind in ("RSA PRIVATE KEY", "PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "PGP PRIVATE KEY BLOCK"):
            with self.assertRaises(PermissionError):
                keys.scan_text(block(kind) + MLDSA)
        with self.assertRaises(PermissionError):
            keys.scan_text("---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nAAAA")


class BrokenLines(unittest.TestCase):
    def names(self, *lines):
        found, _ = keys.scan_text("\n".join(lines))
        for k in found:
            self.assertNotIn("secret", json.dumps(k))
        return [k["name"] for k in found if k["status"] == "unknown"]

    def test_wrapped_after_type(self):
        kind, data, comment = ED25519.split(" ", 2)
        for before in ("", "secret.example ", 'command="/opt/secret \\"run\\" ssh-rsa",no-pty ', "no-pty,restrict ",
                       "@cert-authority *.secret.example ", 'command="secret never closed ', '  from="secret" '):
            f = paste(f"{before}{kind}", f"{data} {comment}", MLDSA)
            self.assertEqual((f["status"], f["title"]), ("unknown", "1 of 2 keys could not be rated"), before)
            self.assertEqual(f["items"][0]["name"], "ssh-ed25519")
            self.assertEqual(self.names(f"{before}{kind}", f"{data} secret"), ["ssh-ed25519"], before)

    def test_unknown_types(self):
        data = "AAAA" + "B" * 60
        for kind in ("x509v3-ssh-rsa", "x509v3-sign-rsa", "x509v3-ecdsa-sha2-nistp256", "x509v3-rsa2048-sha256",
                     "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"):
            for line in (f"{kind} {data} secret", f"{kind} MIIB secret", f'command="secret",no-pty {kind} {data} secret'):
                self.assertEqual(self.names(line, MLDSA), [kind], line)
                self.assertEqual(paste(line, MLDSA)["status"], "unknown")
        self.assertEqual(self.names(f"new-secret-type {data}"), ["SSH key"])  # not a type we know, so not shown

    def test_damaged_key_data(self):
        self.assertEqual(self.names("ssh-rsa <secret>", "host.example ssh-rsa          " + "AAAA" * 9), ["ssh-rsa"] * 2)

    def test_ordinary_lines_are_ignored(self):
        self.assertEqual(self.names(
            "# ssh-rsa", "  # old x509v3-ssh-rsa AAAABBBBBBBBBBBBBBBBBBBBBBBBBBBB", "", "These are my old ssh-rsa keys",
            "ssh-keygen -t ed25519", "ssh-key for the server", MLDSA + " was ssh-rsa", P384, 'echo "x ssh-rsa"'), [])

    def test_counted_with_the_limit(self):
        with mock.patch.object(keys, "MAX_KEYS", 2):
            self.assertIn("1 more key was not checked", paste(*["ssh-rsa"] * 3)["detail"])


class Names(unittest.TestCase):
    def name(self, line):
        [k], _ = keys.scan_text("# a comment\n" + line + "\n")
        return k["name"], k["status"]

    def test_known_hosts(self):
        for prefix, name in (("server.example", "server.example"), ("server.example,192.0.2.1", "server.example, 192.0.2.1"),
                             ("[server.example]:2222", "[server.example]:2222"), ("2001:db8::1", "2001:db8::1"),
                             ("*.example,!bad.example", "*.example, !bad.example"),
                             ("|1|F1E1KeoE/eEWhi10WpGv4OdiO6Y=|3988QV0VE8wmZL7suNrYQLITLCg=", "hashed host " + PRINT),
                             ("@cert-authority *.example", "*.example (certificate authority)")):
            self.assertEqual(self.name(f"{prefix} {BARE}"), (name, "act"))
        self.assertEqual(self.name(f"server.example {ED25519}")[0], "server.example")  # not the comment
        self.assertEqual(self.name(f"@revoked server.example {BARE}"), ("server.example (revoked)", "info"))

    def test_hashed_by_ssh_keygen(self):
        """Made with ssh-keygen -H and a throwaway key."""
        line = ("|1|FRtAlAyyQw3LfCT0rI1Gz7+chsI=|vveh8Buyjpcp1Vs61u9tG6s016c= ssh-ed25519 "
                "AAAAC3NzaC1lZDI1NTE5AAAAIF+2wv1KnXAywlnDs6ayJH6fJz4idz6cvNPf7Qkkhdsw")
        self.assertRegex(self.name(line)[0], r"^hashed host SHA256:.{16}…$")

    def test_authorized_keys_options_stay_private(self):
        for options in ('command="/opt/secret run",no-pty', 'command="secret"', "restrict", "no-pty,restrict",
                        "cert-authority", 'from="10.0.0.1,secret.example"', 'environment="TOKEN=secret"', "secret@host",
                        'command="a secret.example', "X" * 2000 + " secret.example", "some secret.example"):
            self.assertEqual(self.name(f"{options} {ED25519}")[0], "me@host", options)
            self.assertEqual(self.name(f"{options} {BARE}")[0], PRINT, options)
            self.assertNotIn("secret", json.dumps(paste(f"{options} {BARE}")))

    def test_revoked_keys_are_not_rated(self):
        f = paste("@revoked a.example " + BARE)
        self.assertEqual((f["status"], f["title"]), ("info", "Only revoked keys"))
        f = paste("@revoked a.example " + BARE, MLDSA)
        self.assertEqual((f["status"], f["title"]), ("ok", "All keys are post-quantum"))
        self.assertEqual(paste("@revoked a.example " + BARE, rsa_line(1024))["title"], "1 of 1 key should be replaced")


class Web(unittest.IsolatedAsyncioTestCase):
    async def test_size_limit(self):
        async with TestClient(TestServer(main.create_app(Store(":memory:")))) as client:
            for bits in (2048, 4096):
                key = rsa_line(bits).removesuffix(" me@host")
                text = "\n".join(f"server{i}.example {key}" for i in range(keys.MAX_KEYS))
                r = await client.post("/api/check", json={"kind": "paste", "targets": text})
                [finding] = (await r.json(content_type=None))["report"]["results"][0]["findings"]
                self.assertEqual((r.status, finding["status"], len(finding["items"])), (200, "interim", keys.MAX_KEYS))
            r = await client.post("/api/check", json={"kind": "paste", "targets": "x" * (main.MAX_MB * 1024 * 1024)})
            self.assertEqual((r.status, r.content_type), (413, "application/json"))
            self.assertIn("The limit is 2 MB", (await r.json())["error"])

    async def test_errors_are_still_400(self):
        async with TestClient(TestServer(main.create_app(Store(":memory:")))) as client:
            for text, error in ((block("PRIVATE KEY"), "private key"), ("hello", "No public keys found")):
                r = await client.post("/api/check", json={"kind": "paste", "targets": text})
                self.assertEqual(r.status, 400)
                self.assertRegex((await r.json())["error"], re.escape(error))
            r = await client.post("/api/check", json={"kind": "paste", "targets": f"server.example {BARE}"})
            self.assertEqual((await r.json(content_type=None))["report"]["overall"], "act")


if __name__ == "__main__":
    unittest.main()

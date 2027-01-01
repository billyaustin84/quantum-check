import base64
import subprocess
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from app import checks, keys

# A throwaway key made with: gpg --compliance=gnupg --quick-gen-key a@example.invalid ed448, plus a cv448 subkey.
GNUPG_ED448 = """-----BEGIN PGP PUBLIC KEY BLOCK-----

mEkFazf0yRYAAAA/AytlcQHInqyaH5slQHjXBruE2ckXfaGWi0opcWNZ0nso/yC/
ErZ74mRug2pg1afrVOkvAHeNbongb2F6G+WAtBFhQGV4YW1wbGUuaW52YWxpZIjH
BRMWCgBHIiEFFGqyOw+XZ8ox2u2lJe/IZOb5D4Yz35Zc8OzKXV3vwJwFAms39MkC
GwMFCwkIBwICIgIGFQoJCAsCBBYCAwECHgcCF4AAAOdmAcip85j62qLsT3X6E4UT
lFE2HMwNPeoWsPgK2wtd032jNjUhvYDXb9teqxl6YnRMkAdyxaSpd65KuAAByN5x
luJy1Fq2Vt7m9OeZSK4WpLk0eZUHrC2CFm17nS4o/S1YQh+5olkHCyalNRIvKmql
G7H2oU8oALhMBWs39MkSAAAAQgMrZW8BvjVTjuGtfV/Zx3PZSNCLFHMQjwzIyb3V
xSQQfP5yB+/0RUaJPUfwpoyI60fl2rabizgYd6tkt6EFAwEKCYisBRgWCgAsIiEF
FGqyOw+XZ8ox2u2lJe/IZOb5D4Yz35Zc8OzKXV3vwJwFAms39MkCGwwAAKzqAcdB
s7pX8xoCdBSaJNokN3S70gZqviyooQ1xzf2BF0RMNKzThACNkK7Je8xS2vA+jtl2
6gd1GgJsYIABxRphJ+KK1aFNCO4w4pi8MVDPd/YX8qxZ4y2ZVObd16MACCR+9Xe5
KN1QmNLMUu3XjKFEXrJvjFUTAA==
=qIen
-----END PGP PUBLIC KEY BLOCK-----"""


def blob(*parts):
    return base64.b64encode(b"".join(len(p).to_bytes(4) + p for p in parts)).decode()


def ssh(name, *parts):
    return f"{name} {blob(name.encode(), *parts)} me@host"


def rsa_line(bits):
    return ssh("ssh-rsa", b"\x01\x00\x01", b"\x00" + (1 << (bits - 1) | 1).to_bytes(bits // 8))


class SSH(unittest.TestCase):
    def check(self, line, label, status):
        k = keys.ssh_public_key(line)
        self.assertEqual((k["label"], k["status"]), (label, status))

    def test_ratings(self):
        self.check(ssh("ssh-ed25519", b"x" * 32), "Ed25519", "act")
        self.check(ssh("ecdsa-sha2-nistp256", b"nistp256", b"x" * 65), "ECDSA P-256", "act")
        self.check(ssh("ecdsa-sha2-nistp384", b"nistp384", b"x" * 97), "ECDSA P-384", "interim")
        self.check(ssh("sk-ssh-ed25519@openssh.com", b"x" * 32, b"ssh:"), "Ed25519 (hardware key)", "act")
        self.check(ssh("ssh-mldsa44-ed25519", b"x" * 1344), "ML-DSA-44 + Ed25519", "ok")
        self.check(ssh("ssh-mldsa87-p384", b"x" * 2689), "ML-DSA-87 + P-384", "ok")
        self.check(ssh("ssh-mldsa44-ed25519@openssh.com", b"x" * 1344), "ML-DSA-44 + Ed25519 (experimental)", "act")
        self.check(ssh("ssh-ed448", b"x" * 57), "Ed448", "act")
        self.check(ssh("ecdsa-sha2-nistp521", b"nistp521", b"x" * 133), "ECDSA P-521", "interim")
        self.check(ssh("sk-ecdsa-sha2-nistp384@openssh.com", b"nistp384", b"x" * 97, b"ssh:"),
                   "ECDSA P-384 (hardware key)", "interim")
        for bits, status in ((1024, "act"), (2048, "interim"), (4096, "interim")):
            self.check(rsa_line(bits), f"RSA-{bits}", status)

    def test_mismatched_type_rejected(self):
        with self.assertRaises(ValueError):
            keys.ssh_public_key("ssh-mldsa44-ed25519 " + blob(b"ssh-ed25519", b"x" * 32))


class Paste(unittest.TestCase):
    def test_mixed_text(self):
        text = "\n".join(["# my keys", 'command="x",no-pty ' + ssh("ssh-ed25519", b"x" * 32),
                          "host.example " + rsa_line(3072), "ssh-rsa AAAAnotakey"])
        self.assertEqual([k["status"] for k in keys.scan_text(text)[0]], ["act", "interim", "unknown"])

    def test_private_key_refused(self):
        for text in ("-----BEGIN OPENSSH PRIVATE KEY-----\nabc", "PuTTY-User-Key-File-3: ssh-ed25519\nabc"):
            with self.assertRaises(PermissionError):
                keys.scan_text(text)

    def test_hostile_text_is_fast(self):
        for chunk in ("BEGIN ", "-----BEGIN PUBLIC KEY-----a", "-----BEGIN PGP PUBLIC KEY BLOCK-----a", "ssh-", "ssh-a ",
                      "-----BEGIN PGP PUBLIC KEY BLOCK------a", "-----BEGIN ", "-----BEGIN X-----", "---- BEGIN SSH2 ",
                      "@revoked h ssh-rsa AAAAB ", "a," * 600 + " ssh-rsa AAAAB\n", "ssh-rsa AAAAB\n",
                      "ssh-rsa\n", "ssh-rsa ", '"', '\\"', '" ssh-rsa ', "a AAAA" + "B" * 20 + " ", "x509v3-", "@a "):
            start = time.monotonic()
            keys.scan_text(chunk * (400_000 // len(chunk)))
            self.assertLess(time.monotonic() - start, 2, chunk)

    def test_certificates(self):
        for args, label, status in ((["ec", "-pkeyopt", "ec_paramgen_curve:P-256"], "ECDSA P-256", "act"),
                                    (["ec", "-pkeyopt", "ec_paramgen_curve:P-384"], "ECDSA P-384", "interim"),
                                    (["ec", "-pkeyopt", "ec_paramgen_curve:P-521"], "ECDSA P-521", "interim"),
                                    (["ec", "-pkeyopt", "ec_paramgen_curve:brainpoolP384r1"], "brainpoolP384r1", "act"),
                                    (["rsa:3072"], "RSA-3072", "interim"), (["ed25519"], "Ed25519", "act"),
                                    (["ed448"], "Ed448", "act"),
                                    (["ML-DSA-65"], "ML-DSA-65", "ok")):
            pem = subprocess.run(["openssl", "req", "-x509", "-nodes", "-keyout", "/dev/null", "-subj", "/CN=a, b",
                                  "-newkey", *args], capture_output=True, text=True, check=True).stdout
            [k], _ = keys.scan_text(pem)
            self.assertEqual((k["label"], k["status"], k["name"]), (label, status, "a, b"))


    def test_public_keys(self):
        def ec(name):
            return ["EC", "-pkeyopt", f"ec_paramgen_curve:{name}"]
        for args, label, status in ((["X25519"], "X25519", "act"), (["X448"], "X448", "act"),
                                    (["ED25519"], "Ed25519", "act"), (["ED448"], "Ed448", "act"),
                                    (ec("P-256"), "ECDSA P-256", "act"), (ec("P-384"), "ECDSA P-384", "interim"),
                                    (ec("P-521"), "ECDSA P-521", "interim"),
                                    (ec("brainpoolP384r1"), "brainpoolP384r1", "act"),
                                    (ec("brainpoolP512r1"), "brainpoolP512r1", "act"),
                                    (["ML-DSA-87"], "ML-DSA-87", "ok")):
            private = subprocess.run(["openssl", "genpkey", "-algorithm", *args], capture_output=True, check=True).stdout
            pem = subprocess.run(["openssl", "pkey", "-pubout"], input=private, capture_output=True, check=True).stdout
            [k], _ = keys.scan_text(pem.decode())
            self.assertEqual((k["label"], k["status"]), (label, status))


class DNSSEC(unittest.TestCase):
    def test_curves(self):
        for alg, label, status in ((13, "ECDSA P-256", "act"), (14, "ECDSA P-384", "interim"), (15, "Ed25519", "act"),
                                   (16, "Ed448", "act")):
            k = checks.rate_dnskey(SimpleNamespace(algorithm=alg, key=b"x" * 64))
            self.assertEqual((k["label"], k["status"]), (label, status))


class PGP(unittest.TestCase):
    def test_real_gnupg_key(self):
        self.assertEqual([(k["label"], k["status"]) for k in keys.scan_text(GNUPG_ED448)[0]],
                         [("Ed448", "act"), ("X448", "act")])

    def test_curves(self):
        def rate(algo, oid=""):
            oid = bytes.fromhex(oid)
            k = keys._pgp_key(b"\x04" + bytes(4) + bytes([algo, len(oid)]) + oid + b"k")
            return k["label"], k["status"]
        for algo, oid, label, status in (
                (19, "2b81040022", "ECDSA P-384", "interim"), (18, "2b81040022", "ECDH P-384", "interim"),
                (19, "2b81040023", "ECDSA P-521", "interim"), (19, "2a8648ce3d030107", "ECDSA P-256", "act"),
                (19, "2b240303020801010b", "ECDSA Brainpool P-384", "act"),
                (18, "2b240303020801010d", "ECDH Brainpool P-512", "act"),
                (22, "2b6571", "Ed448", "act"), (18, "2b656f", "X448", "act"), (19, "2b00", "unknown curve", "unknown")):
            self.assertEqual(rate(algo, oid), (label, status))
        for algo, label, status in ((25, "X25519", "act"), (26, "X448", "act"), (27, "Ed25519", "act"),
                                    (28, "Ed448", "act"), (31, "ML-DSA-87 + Ed448", "ok"),
                                    (36, "ML-KEM-1024 + X448", "ok")):
            self.assertEqual(rate(algo), (label, status))

    def test_packets(self):
        def packet(tag, body):
            return bytes([0xC0 | tag, len(body)]) + body
        v4 = b"\x04" + bytes(4)
        data = (packet(6, v4 + bytes([22, 9]) + bytes.fromhex("2b06010401da470f01") + b"k")
                + packet(13, b"a user id") + packet(14, v4 + bytes([35]) + b"k"))
        a, b = keys.pgp_keys(data)
        self.assertEqual((a["label"], a["status"], a["primary"]), ("Ed25519", "act", True))
        self.assertEqual((b["label"], b["status"], b["encrypts"]), ("ML-KEM-768 + X25519", "ok", True))
        armour = ("-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: a-b -- c\n\n" + base64.b64encode(data).decode()
                  + "\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n")
        self.assertEqual([k["label"] for k in keys.scan_text(armour * 2)[0]], ["Ed25519", "ML-KEM-768 + X25519"] * 2)


class Targets(unittest.TestCase):
    def test_accepts(self):
        for text, want in {"https://Example.com/a?b": ("example.com", None), "example.com:8443": ("example.com", 8443),
                           "bücher.example": ("xn--bcher-kva.example", None), "1.1.1.1": ("1.1.1.1", None),
                           "[2606:4700::1]:443": ("2606:4700::1", 443)}.items():
            self.assertEqual(checks.parse_target(text), want)

    def test_rejects(self):
        for text in ("", "localhost", "-connect.com", "a b.com", "x.com;id", "example.com:99999", "a\nb.com"):
            with self.assertRaises(checks.BadTarget, msg=text):
                checks.parse_target(text)


class Private(unittest.IsolatedAsyncioTestCase):
    async def test_private_addresses_blocked(self):
        for ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "::ffff:127.0.0.1"):
            with self.assertRaises(checks.BadTarget, msg=ip):
                await checks.address(ip)

    async def test_wrapped_private_addresses_blocked(self):
        for ip in ("64:ff9b::127.0.0.1", "64:ff9b::7f00:1", "64:ff9b::10.0.0.1", "64:ff9b::169.254.169.254",
                   "64:ff9b::224.0.0.1", "64:ff9b:1::8.8.8.8", "2002:7f00:1::"):
            with self.assertRaises(checks.BadTarget, msg=ip):
                await checks.address(ip)
            with mock.patch.object(checks, "lookup", mock.AsyncMock(side_effect=[[], [SimpleNamespace(address=ip)]])):
                with self.assertRaises(checks.BadTarget, msg=ip):
                    await checks.address("x.example")
            with mock.patch.object(checks, "ALLOW_PRIVATE", True):
                self.assertTrue(await checks.address(ip))

    async def test_public_addresses_allowed(self):
        for ip in ("64:ff9b::808:808", "8.8.8.8", "2606:4700::1"):
            self.assertEqual(await checks.address(ip), ip)


if __name__ == "__main__":
    unittest.main()

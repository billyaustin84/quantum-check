import base64
import subprocess
import time
import unittest

from app import checks, keys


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
        for bits, status in ((1024, "act"), (2048, "interim"), (4096, "interim")):
            self.check(rsa_line(bits), f"RSA-{bits}", status)

    def test_mismatched_type_rejected(self):
        with self.assertRaises(ValueError):
            keys.ssh_public_key("ssh-mldsa44-ed25519 " + blob(b"ssh-ed25519", b"x" * 32))


class Paste(unittest.TestCase):
    def test_mixed_text(self):
        text = "\n".join(["# my keys", 'command="x",no-pty ' + ssh("ssh-ed25519", b"x" * 32),
                          "host.example " + rsa_line(3072), "ssh-rsa AAAAnotakey"])
        self.assertEqual([k["status"] for k in keys.scan_text(text)], ["act", "interim", "unknown"])

    def test_private_key_refused(self):
        for text in ("-----BEGIN OPENSSH PRIVATE KEY-----\nabc", "PuTTY-User-Key-File-3: ssh-ed25519\nabc"):
            with self.assertRaises(PermissionError):
                keys.scan_text(text)

    def test_hostile_text_is_fast(self):
        for chunk in ("BEGIN ", "-----BEGIN PUBLIC KEY-----a", "-----BEGIN PGP PUBLIC KEY BLOCK-----a", "ssh-", "ssh-a ",
                      "-----BEGIN PGP PUBLIC KEY BLOCK------a"):
            start = time.monotonic()
            keys.scan_text(chunk * (400_000 // len(chunk)))
            self.assertLess(time.monotonic() - start, 2, chunk)

    def test_certificates(self):
        for args, label, status in ((["ec", "-pkeyopt", "ec_paramgen_curve:P-256"], "ECDSA P-256", "act"),
                                    (["ec", "-pkeyopt", "ec_paramgen_curve:P-384"], "ECDSA P-384", "interim"),
                                    (["rsa:3072"], "RSA-3072", "interim"), (["ed25519"], "Ed25519", "act"),
                                    (["ML-DSA-65"], "ML-DSA-65", "ok")):
            pem = subprocess.run(["openssl", "req", "-x509", "-nodes", "-keyout", "/dev/null", "-subj", "/CN=a, b",
                                  "-newkey", *args], capture_output=True, text=True, check=True).stdout
            [k] = keys.scan_text(pem)
            self.assertEqual((k["label"], k["status"], k["name"]), (label, status, "a, b"))


class PGP(unittest.TestCase):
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
        self.assertEqual([k["label"] for k in keys.scan_text(armour * 2)], ["Ed25519", "ML-KEM-768 + X25519"] * 2)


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


if __name__ == "__main__":
    unittest.main()

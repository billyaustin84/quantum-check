import base64
import unittest
from pathlib import Path

from app import keys

V01 = "-cert-v01@openssh.com"


def string(b):
    return len(b).to_bytes(4) + b


def public(name, *fields):
    return b"".join(map(string, (name.encode(), *fields)))


def rsa(bits):
    return b"\x01\x00\x01", b"\x00" + (1 << (bits - 1) | 1).to_bytes(bits // 8)


def certificate(name, fields, ca):
    return (string(name.encode()) + string(b"n" * 32) + b"".join(map(string, fields))
            + (7).to_bytes(8) + (1).to_bytes(4) + string(b"key id") + string(string(b"alice") + string(b"bob"))
            + bytes(8) + b"\xff" * 8 + string(b"") + string(string(b"permit-pty") + string(b"")) + string(b"")
            + string(ca) + string(public("ssh-ed25519", b"s" * 64)))


def line(name, blob):
    return f"{name} {base64.b64encode(blob).decode()} me@host"


ED25519 = public("ssh-ed25519", b"x" * 32)
P384 = public("ecdsa-sha2-nistp384", b"nistp384", b"x" * 97)
MLDSA = public("ssh-mldsa44-ed25519", b"x" * 1344)
MLDSA_KEY = ("ssh-mldsa44-ed25519-cert", [b"x" * 1344])


class SSHCertificates(unittest.TestCase):
    def rate(self, name, fields, ca):
        k = keys.ssh_public_key(line(name, certificate(name, fields, ca)))
        return k["label"], k["status"]

    def test_key_and_ca_are_both_rated(self):
        for name, fields, ca, label, status in (
                ("ssh-rsa" + V01, rsa(1024), P384, "RSA-1024 certificate, CA key ECDSA P-384", "act"),
                ("ssh-rsa" + V01, rsa(3072), ED25519, "RSA-3072 certificate, CA key Ed25519", "act"),
                ("ssh-rsa" + V01, rsa(3072), P384, "RSA-3072 certificate, CA key ECDSA P-384", "interim"),
                ("ssh-rsa" + V01, rsa(3072), public("ssh-rsa", *rsa(1024)), "RSA-3072 certificate, CA key RSA-1024", "act"),
                (*MLDSA_KEY, ED25519, "ML-DSA-44 + Ed25519 certificate, CA key Ed25519", "act"),
                (*MLDSA_KEY, P384, "ML-DSA-44 + Ed25519 certificate, CA key ECDSA P-384", "interim"),
                (*MLDSA_KEY, MLDSA, "ML-DSA-44 + Ed25519 certificate, CA key ML-DSA-44 + Ed25519", "ok"),
                ("ssh-mldsa87-p384-cert", [b"x" * 2689], MLDSA,
                 "ML-DSA-87 + P-384 certificate, CA key ML-DSA-44 + Ed25519", "ok"),
                # OpenSSH 10.4 and 10.5 used this name for the experimental format, which 10.6 dropped.
                ("ssh-mldsa44-ed25519" + V01, [b"x" * 1344], MLDSA,
                 "ML-DSA-44 + Ed25519 (experimental) certificate, CA key ML-DSA-44 + Ed25519", "act")):
            self.assertEqual(self.rate(name, fields, ca), (label, status))

    def test_field_counts(self):
        for name, fields, label in (
                ("ssh-ed25519", [b"x" * 32], "Ed25519"),
                ("ecdsa-sha2-nistp521", [b"nistp521", b"x" * 133], "ECDSA P-521"),
                ("sk-ssh-ed25519", [b"x" * 32, b"ssh:"], "Ed25519 (hardware key)"),
                ("sk-ecdsa-sha2-nistp384", [b"nistp384", b"x" * 97, b"ssh:"], "ECDSA P-384 (hardware key)")):
            self.assertEqual(self.rate(name + V01, fields, P384)[0], f"{label} certificate, CA key ECDSA P-384")

    def test_bad_ca(self):
        nested = certificate("ssh-rsa" + V01, rsa(3072), P384)
        for ca in (public("ssh-future", b"x"), nested, b"", b"junk", P384[:-1], P384 + b"x", public("ssh-rsa", b"", b"")):
            self.assertEqual(self.rate(*MLDSA_KEY, ca)[1], "unknown", ca[:30])
            self.assertEqual(self.rate("ssh-rsa" + V01, rsa(3072), ca)[1], "unknown", ca[:30])
            self.assertEqual(self.rate("ssh-rsa" + V01, rsa(1024), ca)[1], "act", ca[:30])

    def test_unrecognised_certificate_type(self):
        self.assertEqual(self.rate("ssh-future-nistp384" + V01, [b"x"], P384)[1], "unknown")

    def test_damaged(self):
        name = "ssh-rsa" + V01
        blob = certificate(name, rsa(1024), P384)
        for bad in [blob[:n] for n in range(len(blob))] + [blob + b"x"]:
            with self.assertRaises(ValueError):
                keys.ssh_public_key(line(name, bad))

    def test_made_by_ssh_keygen(self):
        """See the comments in the fixture file. Each line's comment is the expected status, key and CA."""
        text = (Path(__file__).parent / "ssh_certs.pub").read_text()
        found, _ = keys.scan_text(text)
        self.assertEqual(len(found), sum(x.startswith("ssh-") or x.startswith("ecdsa-") for x in text.splitlines()))
        for k in found:
            status, label = k["comment"].split(" ", 1)
            self.assertEqual((k["status"], k["label"]), (status, label))


if __name__ == "__main__":
    unittest.main()

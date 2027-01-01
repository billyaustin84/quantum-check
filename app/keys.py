"""Recognise public keys and rate their algorithms.

Ratings (see README for the sources behind them):
  ok       post-quantum
  interim  classical, but an accepted stopgap (RSA >= 2048, P-384, P-521)
  act      replace now (every other elliptic curve, short RSA, DSA)
  info / unknown  not rated
"""
import base64
import binascii
import hashlib
import re
import subprocess

ORDER = {"act": 3, "interim": 2, "ok": 1}


def worst(statuses):
    rated = [s for s in statuses if s in ORDER]
    return max(rated, key=ORDER.get) if rated else "unknown"


def worst_or_unknown(statuses):
    """For one group of keys: something we couldn't rate may be the weakest, so only "act" outranks it."""
    statuses = set(statuses)
    return "unknown" if "unknown" in statuses and "act" not in statuses else worst(statuses)


def unrated(n, total, what="key"):
    return f"{n} of {total} {what}{'s' if total != 1 else ''} could not be rated"


def key(label, status, note=""):
    return {"label": label, "status": status, "note": note}


def rsa(bits):
    if bits >= 3072:
        return key(f"RSA-{bits}", "interim", "Stopgap: breakable by a future quantum computer.")
    if bits >= 2048:
        return key(f"RSA-{bits}", "interim", "Minimum acceptable stopgap; prefer 3072 bits or more.")
    return key(f"RSA-{bits}", "act", "Too short even against today's computers.")


def curve(label, name=""):
    """`name` is the bare curve name. Only these two NIST curves are accepted stopgaps, whatever a curve's size."""
    if name in ("P-384", "P-521"):
        return key(label, "interim", "Stopgap: breakable by a future quantum computer.")
    return key(label, "act", "Not P-384 or P-521: current guidance is to move off other elliptic curves now.")


CURVES = {
    "prime256v1": ("ECDSA P-256", "P-256"), "secp256r1": ("ECDSA P-256", "P-256"),
    "secp384r1": ("ECDSA P-384", "P-384"), "secp521r1": ("ECDSA P-521", "P-521"),
    "secp256k1": ("ECDSA secp256k1", "secp256k1"),
}


# ---------------------------------------------------------------- SSH

SSH_KEY_RE = re.compile(
    r"(?<![\w@.-])((?:sk-)?(?:ssh|ecdsa)-[\w.@-]{1,64})[ \t]{1,8}(AAAA[A-Za-z0-9+/]+={0,2})(?:[ \t]+([^\r\n]*))?"
)


def ssh_algorithm(name):
    """Rate an SSH key/host-key algorithm by name (RSA size is unknown from the name)."""
    base = re.sub(r"-cert(-v\d+)?(@openssh\.com)?$", "", name)
    hw = " (hardware key)" if base.startswith("sk-") else ""
    if "mldsa" in base or "slh-dsa" in base or "sphincs" in base:
        if base == "ssh-mldsa44-ed25519@openssh.com":
            return key("ML-DSA-44 + Ed25519 (experimental)", "act",
                       "Experimental OpenSSH 10.4/10.5 format, dropped in 10.6. Regenerate the key.")
        label = {"ssh-mldsa44-ed25519": "ML-DSA-44 + Ed25519",
                 "ssh-mldsa87-p384": "ML-DSA-87 + P-384"}.get(base, base)
        return key(label, "ok", "Post-quantum signature.")
    if "ed25519" in base:
        return curve("Ed25519" + hw)
    if "ed448" in base:
        return curve("Ed448" + hw)
    if m := re.search(r"nistp(\d+)", base):
        return curve(f"ECDSA P-{m[1]}{hw}", f"P-{m[1]}")
    if base == "ssh-dss":
        return key("DSA", "act", "Obsolete and already rejected by modern SSH.")
    if base == "ssh-rsa" or base.startswith("rsa-"):
        return key("RSA", "interim", "Stopgap: breakable by a future quantum computer.")
    return key(name, "unknown", "Unrecognised algorithm.")


def _ssh_strings(blob):
    i = 0
    while i + 4 <= len(blob):
        n = int.from_bytes(blob[i:i + 4])
        if i + 4 + n > len(blob):
            raise ValueError("truncated key")
        yield blob[i + 4:i + 4 + n]
        i += 4 + n


# Key types, with the number of fields that follow the type name in the key data (from the OpenSSH source).
SSH_FIELDS = {
    "ssh-rsa": 2, "ssh-dss": 4, "ssh-ed25519": 1, "sk-ssh-ed25519@openssh.com": 2,
    "ecdsa-sha2-nistp256": 2, "ecdsa-sha2-nistp384": 2, "ecdsa-sha2-nistp521": 2,
    "sk-ecdsa-sha2-nistp256@openssh.com": 3, "sk-ecdsa-sha2-nistp384@openssh.com": 3,
    "ssh-mldsa44-ed25519": 1, "ssh-mldsa87-p384": 1, "ssh-mldsa44-ed25519@openssh.com": 1,
}
# ML-DSA certificates end in plain "-cert" from OpenSSH 10.6 on.
SSH_CERT_RE = re.compile(r"(.+)-cert(-v01@openssh\.com)?")


class _Reader:
    def __init__(self, blob):
        self.blob, self.pos = blob, 0

    def take(self, n):
        if self.pos + n > len(self.blob):
            raise ValueError("truncated key")
        self.pos += n
        return self.blob[self.pos - n:self.pos]

    def string(self):
        return self.take(int.from_bytes(self.take(4)))

    def key(self, name):
        """Read and rate the fields of a plain key."""
        fields = [self.string() for _ in range(SSH_FIELDS[name])]
        if not all(fields):
            raise ValueError("empty key field")
        return rsa(int.from_bytes(fields[1]).bit_length()) if name == "ssh-rsa" else ssh_algorithm(name)

    def end(self):
        if self.pos != len(self.blob):
            raise ValueError("unexpected data after the key")


def _ssh_ca(blob):
    try:
        r = _Reader(blob)
        name = r.string().decode("ascii", "replace")
        if name not in SSH_FIELDS:  # certificates aren't listed, so one can't sign another
            return key("unrecognised", "unknown", "Unrecognised algorithm.")
        out = r.key(name)
        r.end()
        return out
    except ValueError:
        return key("unreadable", "unknown", "Could not read this key.")


def _ssh_certificate(blob, base, v01):
    """Rate the key inside a certificate and the CA key that signed it; the worse of the two counts."""
    plain = f"{base}@openssh.com" if v01 and f"{base}@openssh.com" in SSH_FIELDS else base
    if plain not in SSH_FIELDS:
        return key(f"{base} certificate", "unknown", "Unrecognised certificate type.")
    r = _Reader(blob)
    r.string()  # type
    r.string()  # nonce
    inner = r.key(plain)
    r.take(8 + 4)  # serial, user or host
    r.string()  # key ID
    r.string()  # principals
    r.take(8 + 8)  # valid after, valid before
    for _ in range(3):  # critical options, extensions, reserved
        r.string()
    ca = _ssh_ca(r.string())
    r.string()  # signature
    r.end()
    return key(f"{inner['label']} certificate, CA key {ca['label']}",
               worst_or_unknown((inner["status"], ca["status"])),
               f"Certified key: {inner['note']} CA key: {ca['note']}")


def ssh_public_key(text):
    """Parse one 'type base64 [comment]' line."""
    m = SSH_KEY_RE.search(text)
    if not m:
        raise ValueError("not an SSH public key")
    b64 = m[2].rstrip("=")
    blob = base64.b64decode(b64 + "=" * (-len(b64) % 4))
    strings = _ssh_strings(blob)
    name = next(strings, b"").decode("ascii", "replace")
    if name != m[1]:
        raise ValueError("key type does not match key data")
    if cert := SSH_CERT_RE.fullmatch(name):
        out = _ssh_certificate(blob, cert[1], cert[2])
    elif name == "ssh-rsa":
        next(strings)  # public exponent
        out = rsa(int.from_bytes(next(strings, b"")).bit_length())
    else:
        out = ssh_algorithm(name)
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return out | {"type": name, "fingerprint": "SHA256:" + digest, "comment": (m[3] or "").strip()}


# ---------------------------------------------------------------- OpenPGP

# The body may contain single dashes (armour headers such as "Comment: a-b") but never five in a row.
PGP_RE = re.compile(r"-----BEGIN PGP PUBLIC KEY BLOCK-----([^-]*(?:-{1,4}[^-]+)*)-----END PGP PUBLIC KEY BLOCK-----", re.S)
PGP_OIDS = {
    "2a8648ce3d030107": "P-256", "2b81040022": "P-384", "2b81040023": "P-521",
    "2b06010401da470f01": "Ed25519", "2b060104019755010501": "X25519", "2b6571": "Ed448", "2b656f": "X448",
    "2b8104000a": "secp256k1", "2b2403030208010107": "Brainpool P-256",
    "2b240303020801010b": "Brainpool P-384", "2b240303020801010d": "Brainpool P-512",
}
# RFC 9980, plus GnuPG/LibrePGP's own ML-KEM id (8).
PGP_PQ = {8: "ML-KEM (GnuPG)", 30: "ML-DSA-65 + Ed25519", 31: "ML-DSA-87 + Ed448", 32: "SLH-DSA-128s",
          33: "SLH-DSA-128f", 34: "SLH-DSA-256s", 35: "ML-KEM-768 + X25519", 36: "ML-KEM-1024 + X448"}


def _pgp_packets(data):
    i = 0
    while i < len(data):
        head = data[i]
        i += 1
        if not head & 0x80:
            raise ValueError("bad OpenPGP packet")
        if head & 0x40:
            tag, first = head & 0x3F, data[i]
            i += 1
            if first < 192:
                n = first
            elif first < 224:
                n = ((first - 192) << 8) + data[i] + 192
                i += 1
            elif first == 255:
                n = int.from_bytes(data[i:i + 4])
                i += 4
            else:
                raise ValueError("partial OpenPGP packets are not supported")
        else:
            tag, size = (head >> 2) & 0x0F, 1 << (head & 3)
            if size == 8:
                size, n = 0, len(data) - i
            else:
                n = int.from_bytes(data[i:i + size])
            i += size
        yield tag, data[i:i + n]
        i += n


def _pgp_key(body):
    version, algo = body[0], body[5]
    material = body[10:] if version in (5, 6) else body[6:]  # 5 is GnuPG's own format
    encrypts = algo in (8, 16, 18, 25, 26, 35, 36)
    if algo in (1, 2, 3):
        out = rsa(int.from_bytes(material[:2]))
    elif algo in PGP_PQ:
        out = key(PGP_PQ[algo], "ok", "Post-quantum.")
    elif algo in (16, 17):
        out = key("ElGamal" if algo == 16 else "DSA", "act", "Obsolete algorithm.")
    elif algo in (18, 19, 22):
        name = PGP_OIDS.get(material[1:1 + material[0]].hex())
        prefix = {18: "ECDH ", 19: "ECDSA ", 22: ""}[algo] if name and not name.startswith(("Ed", "X")) else ""
        out = curve(prefix + name, name) if name else key("unknown curve", "unknown", "Unrecognised curve.")
    elif algo in (25, 26, 27, 28):
        out = curve({25: "X25519", 26: "X448", 27: "Ed25519", 28: "Ed448"}[algo])
    else:
        out = key(f"OpenPGP algorithm {algo}", "unknown", "Unrecognised algorithm.")
    key_id = ""
    if version == 4:
        key_id = hashlib.sha1(b"\x99" + len(body).to_bytes(2) + body).hexdigest()[-16:].upper()
    return out | {"encrypts": encrypts, "key_id": key_id}


def pgp_keys(data):
    """Parse armoured text or raw packets into a list of primary keys and subkeys."""
    if isinstance(data, str):
        m = PGP_RE.search(data)
        if not m:
            raise ValueError("not an OpenPGP public key")
        # Drop armour headers ("Version: ...") and the trailing "=xxxx" checksum line.
        lines = [x.strip() for x in m[1].strip("\r\n").splitlines()]
        data = base64.b64decode("".join(x for x in lines if x and ":" not in x and not x.startswith("=")))
    try:
        return [_pgp_key(body) | {"primary": tag == 6} for tag, body in _pgp_packets(data) if tag in (6, 14)]
    except IndexError:
        raise ValueError("truncated OpenPGP key") from None


# ---------------------------------------------------------------- X.509 / SPKI (via openssl)

def _openssl(args, data):
    p = subprocess.run(["openssl", *args], input=data, capture_output=True, timeout=10)
    if p.returncode:
        raise ValueError("openssl could not parse this")
    return p.stdout.decode("utf-8", "replace")


def _rate_openssl(text):
    bits = int(m[1]) if (m := re.search(r"Public-Key: \((\d+) bit", text)) else 0
    if m := re.search(r"^\s*ASN1 OID: (\S+)", text, re.M):
        return curve(*CURVES.get(m[1], (m[1], m[1])))
    name = re.search(r"^\s*Public Key Algorithm: (.+)$", text, re.M) or re.search(r"^\s*(\S+) Public-Key:", text, re.M)
    name = name[1].strip() if name else ""
    if re.search(r"ml-?dsa|slh-?dsa|ml-?kem", name, re.I):
        return key(name.upper().removeprefix("ID-"), "ok", "Post-quantum.")
    if re.fullmatch(r"(ed|x)(25519|448)", name, re.I):
        return curve(name.capitalize())
    if "rsa" in name.lower() or "Modulus:" in text:
        return rsa(bits)
    return key(name or "Unknown key", "unknown", "Unrecognised algorithm.")


def spki(der):
    return _rate_openssl(_openssl(["pkey", "-pubin", "-inform", "DER", "-noout", "-text_pub"], der))


def certificate(der):
    text = _openssl(["x509", "-inform", "DER", "-noout", "-text", "-nameopt", "RFC2253,utf8,-esc_msb"], der)

    def field(name):
        m = re.search(rf"^\s*{name}\s*: ?(.*)$", text, re.M)
        return m[1].strip() if m else ""

    def short(dn):
        m = re.search(r"(?:^|,)CN=((?:\\.|[^,\\])+)", dn) or re.search(r"(?:^|,)O=((?:\\.|[^,\\])+)", dn)
        return re.sub(r"\\(.)", r"\1", m[1]) if m else dn or "(no subject)"

    subject, issuer = field("Subject"), field("Issuer")
    return _rate_openssl(text) | {
        "subject": short(subject), "issuer": short(issuer), "self_signed": subject == issuer,
        "ca": "CA:TRUE" in text, "expires": field("Not After"),
    }


# ---------------------------------------------------------------- pasted text

MAX_PEM = 200  # each of these starts an openssl process
MAX_KEYS = 2000  # everything else is parsed in memory
PEM_RE = re.compile(r"-----BEGIN (CERTIFICATE|(?:RSA )?PUBLIC KEY)-----([^-]*)-----END \1-----")
BEGIN_RE = re.compile(r"-{4,5} ?BEGIN ([A-Za-z0-9 ]{1,64}?) ?-{4,5}")  # RFC 4716 (SSH2) uses four dashes and spaces
PRIVATE_RE = re.compile(r"BEGIN (?:[A-Z0-9]{1,16} ){0,4}PRIVATE KEY|PuTTY-User-Key-File")

# What comes before the key type on a known_hosts line: an optional marker, then one word listing the hosts.
HOSTS_RE = re.compile(r"[ \t]*(?:@(cert-authority|revoked)[ \t]+)?([^ \t]+)[ \t]+")
HOST_RE = re.compile(r"!?(?:[\w.:*?%-]+|\[[\w.:*?%-]+\]:\d{1,5})", re.A)
# authorized_keys lines can start with options instead. Any with a value has an "=", which no host name does.
OPTION_RE = re.compile(r"no-.*|agent-forwarding|cert-authority|port-forwarding|pty|restrict|user-rc|verify-required"
                       r"|x11-forwarding", re.I)


def _known_host(text, start):
    """(host names, marker) for the key at `start`. Names are "" unless this is clearly a known_hosts line."""
    before = re.split(r"[\r\n]", "\n" * (start <= 1024) + text[max(0, start - 1024):start])
    m = HOSTS_RE.fullmatch(before[-1]) if len(before) > 1 else None
    if not m:
        return "", None
    hosts = m[2].split(",")
    if m[2].startswith("|1|"):
        return "hashed host", m[1]
    if all(HOST_RE.fullmatch(h) and not OPTION_RE.fullmatch(h) for h in hosts):
        names = ", ".join(hosts)
        return names if len(names) <= 200 else names[:199] + "…", m[1]
    return "", m[1]


# Key types, including ones we can't rate, to recognise a line whose key is missing or can't be read.
SSH_TYPE_RE = re.compile(
    r"(?:x509v3-|webauthn-)?(?:sk-)?(?:(?:ssh|sign)-(?:rsa|dss|ed25519|ed448|xmss|mldsa\d\d[a-z0-9-]{0,20}"
    r"|slh-?dsa[a-z0-9-]{0,30})|ecdsa-sha2-[a-z0-9.]{1,40}|rsa2048-sha256)(?:-cert)?(?:-v\d\d)?(?:@openssh\.com)?")
SSH_BLOB_RE = re.compile(r"AAAA[A-Za-z0-9+/]{16,}={0,2}")


def _ssh_type_without_key(line):
    """The key type on a line that SSH_KEY_RE can't read, or None if it isn't a key line.

    Returns only the type: the rest may be authorized_keys options, which must not be shown or saved.
    """
    if line.lstrip().startswith("#"):
        return None
    parts = line.replace('\\"', "").split('"')
    closed = len(parts) % 2
    # Quoted option values may mention a key type, so skip them, unless a quote is never closed.
    words = '""'.join(parts[::2] if closed else [*parts[::2], parts[-1]]).split()
    # The type comes first, or after the hosts or options, which may follow a known_hosts marker.
    places = len(words) if not closed else 3 if line.lstrip().startswith("@") else 2
    for word in words[:places]:
        if len(word) <= 100 and SSH_TYPE_RE.fullmatch(word):
            return word
    return "SSH key" if any(SSH_BLOB_RE.fullmatch(w) for w in words[1:]) else None


def scan_text(text):
    """Find every public key in free text: authorized_keys, known_hosts, PEM, PGP.

    Returns (keys, how many more were left out).
    """
    if PRIVATE_RE.search(text):
        raise PermissionError("That contains a private key. Only paste public keys, and treat that "
                              "private key as exposed if it has left your machine.")
    found, left_out = [], 0

    def parsed(parse, *args):
        try:
            return parse(*args)
        except (ValueError, binascii.Error, StopIteration) as e:
            return key("Unreadable", "unknown", str(e) or "Could not parse this key.")

    def pem(kind, body):
        der = base64.b64decode(re.sub(r"\s+", "", body))
        return certificate(der) if kind == "CERTIFICATE" else spki(der)

    blocks = list(PEM_RE.finditer(text))
    left_out += len(blocks[MAX_PEM:])
    for m in blocks[:MAX_PEM]:
        k = parsed(pem, m[1], m[2])
        found.append(k | {"name": k.get("subject") or "PEM public key"})

    rest = []
    for m in PGP_RE.finditer(text):
        try:
            rest += [k | {"name": f"PGP {'primary key' if k['primary'] else 'subkey'} {k['key_id']}".strip()}
                     for k in pgp_keys(m[0])]
        except (ValueError, binascii.Error) as e:
            rest.append(key("Unreadable", "unknown", str(e)) | {"name": "PGP key"})
    # Any other block, or one of the above that is cut short.
    unread = PGP_RE.sub("\n", PEM_RE.sub("\n", text))
    for m in BEGIN_RE.finditer(unread):
        rest.append(key("Not supported", "unknown", "This block is incomplete, or not a type that can be read here.")
                    | {"name": m[1]})
    for line in re.split(r"[\r\n]+", unread):
        if not SSH_KEY_RE.search(line) and (name := _ssh_type_without_key(line)):
            rest.append(key("Unreadable", "unknown", "This line has no key of a type that can be read here. If the key "
                            "was split over several lines, join them.") | {"name": name})
    lines = list(SSH_KEY_RE.finditer(text))
    left_out += len(rest[MAX_KEYS:]) + len(lines[MAX_KEYS:])
    found += rest[:MAX_KEYS]
    for m in lines[:MAX_KEYS]:
        k = parsed(ssh_public_key, m[0])
        fingerprint = k["fingerprint"][:23] + "…" if "fingerprint" in k else ""
        name, marker = _known_host(text, m.start())
        if name == "hashed host" or not name:
            name = f"{name} {fingerprint}".strip() if name else k.get("comment") or fingerprint or "SSH key"
        if marker == "cert-authority":
            name += " (certificate authority)"
        elif marker == "revoked":
            name += " (revoked)"
            k |= {"status": "info", "note": "Marked as revoked, so there is nothing to replace."}
        found.append(k | {"name": name})
    return found, left_out

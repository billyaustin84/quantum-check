"""Network checks. Each returns a list of findings; `scan_domain` runs them together."""
import asyncio
import base64
import ipaddress
import os
import re
import socket
import ssl

import dns.asyncresolver
import dns.exception
import dns.name
import dns.resolver

from . import keys

ALLOW_PRIVATE = os.environ.get("ALLOW_PRIVATE") == "1"
TIMEOUT = 10
CHROME_DEADLINE = "15 March 2027"

PQ_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024"]
CLASSICAL_GROUPS = {"x25519": "X25519", "secp256r1": "P-256", "secp384r1": "P-384"}
# What a current browser offers: key shares for both the hybrid and X25519.
BROWSER_GROUPS = "*X25519MLKEM768:*X25519:secp256r1:secp384r1"
PQ_KEX = re.compile(r"mlkem|sntrup|kyber", re.I)
DKIM_SELECTORS = ["google", "selector1", "selector2", "default", "dkim", "mail", "k1", "k2", "k3", "s1", "s2",
                  "fm1", "fm2", "fm3", "protonmail", "zoho", "mxvault", "20230601"]


class Unreachable(Exception):
    pass


class NoAddress(Unreachable):
    pass


class TimedOut(Unreachable):
    pass


class NoStartTLS(Unreachable):
    """Confirmed by smtp_is_plaintext(): the server takes mail but never offers encryption."""


class BadTarget(ValueError):
    pass


def finding(area, kind, status, title, detail, fix="", items=()):
    """kind: 'secrecy' (can recorded traffic be read later?) or 'identity' (can it be impersonated?)"""
    return {"area": area, "kind": kind, "status": status, "title": title, "detail": detail,
            "fix": fix, "items": list(items)}


def item(name, value, status="info", note=""):
    return {"name": name, "value": value, "status": status, "note": note}


# ---------------------------------------------------------------- DNS

# Queried directly because Docker Desktop's DNS proxy mishandles DNSKEY lookups.
def _resolver():
    r = dns.asyncresolver.Resolver(configure=False)
    r.nameservers = [s.strip() for s in os.environ.get("DNS_SERVERS", "1.1.1.1,8.8.8.8").split(",") if s.strip()]
    r.lifetime = 8
    return r


async def lookup(name, rtype, tcp=False):
    """Records, or [] if the name/type does not exist. Raises DNSException if the lookup failed."""
    try:
        return list(await _resolver().resolve(name, rtype, tcp=tcp, search=False))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []


# Addresses here carry an IPv4 address, which a NAT64 gateway connects to. Networks can also choose a prefix of their
# own for this. Those look like any other public address, so they can't be recognised.
NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _is_public(ip):
    addr = ipaddress.ip_address(ip)
    if addr in NAT64:
        addr = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return addr.is_global and not addr.is_multicast


async def address(host):
    """Resolve once and connect to that address, so a later DNS answer can't redirect us."""
    try:
        ips = [str(ipaddress.ip_address(host))]
    except ValueError:
        ips, failed = [], False
        for rtype in ("A", "AAAA"):
            try:
                ips += [r.address for r in await lookup(host, rtype)]
            except dns.exception.DNSException:
                failed = True
        if not ips and failed:
            raise Unreachable(f"The DNS lookup for {host} failed") from None
    if not ips:
        raise NoAddress(f"{host} has no IP address in DNS")
    for ip in ips:
        if ALLOW_PRIVATE or _is_public(ip):
            return ip
    raise BadTarget(f"{host} points to a private address. Set ALLOW_PRIVATE=1 to scan internal hosts.")


# ---------------------------------------------------------------- TLS

async def smtp_is_plaintext(ip, port):
    """True only if the server greets us, accepts EHLO and doesn't offer STARTTLS.

    Anything else, such as a server that rejects this client, a timeout or STARTTLS being offered, is False.
    """
    async def reply():
        lines = []
        for _ in range(100):
            line = await reader.readline()  # raises ValueError past the limit below
            if not (m := re.fullmatch(rb"(\d{3})(?:([ -])(.*?))?\r?\n", line)):
                raise ValueError("not an SMTP reply")
            lines.append(m[3] or b"")
            if m[2] != b"-":
                return m[1], lines
        raise ValueError("SMTP reply is too long")

    writer = None
    try:
        async with asyncio.timeout(TIMEOUT):
            reader, writer = await asyncio.open_connection(ip, port, limit=2048)
            if (await reply())[0] != b"220":
                return False
            writer.write(b"EHLO quantum-check.invalid\r\n")
            code, lines = await reply()
            offered = {line.split()[0].upper() for line in lines if line.strip()}
            return code == b"250" and b"STARTTLS" not in offered
    except (OSError, TimeoutError, ValueError):
        return False
    finally:
        if writer:
            writer.close()


async def handshake(host, ip, port, groups, starttls=None, tls13=False):
    """One real handshake with openssl. Returns {group, protocol}, group None if refused."""
    target = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
    cmd = ["openssl", "s_client", "-connect", target, "-groups", groups]
    cmd += ["-noservername"] if re.fullmatch(r"[\d.]+|.*:.*", host) else ["-servername", host]
    if starttls:
        cmd += ["-starttls", starttls, "-name", "quantum-check.invalid"]
    if tls13:
        cmd += ["-tls1_3"]
    proc = await asyncio.create_subprocess_exec(*cmd, stdin=asyncio.subprocess.DEVNULL,
                                                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    raw, refused = b"", False
    try:
        async with asyncio.timeout(TIMEOUT):
            while chunk := await proc.stdout.read(65536):
                raw += chunk
                # openssl carries on regardless, and a plaintext server can then leave it hanging.
                if starttls and (refused := b"Didn't find STARTTLS" in raw):
                    break
            else:
                await proc.wait()
    except TimeoutError:
        raise TimedOut(f"{host}:{port} did not answer in time") from None
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    if refused:  # openssl also says this when the server turned us away, so ask the server ourselves
        if starttls == "smtp" and await smtp_is_plaintext(ip, port):
            raise NoStartTLS(f"{host}:{port} accepts mail but does not offer STARTTLS")
        raise Unreachable(f"{host}:{port} would not start an encrypted session with this client")
    out = raw.decode("utf-8", "replace")
    if "CONNECTED(" not in out:
        raise Unreachable(f"could not connect to {host}:{port}")
    if starttls and re.search(r"(?i)starttls.*(not supported|failed)", out):
        raise Unreachable(f"{host}:{port} did not offer STARTTLS")
    proto = re.search(r"^New, (TLSv[\d.]+), Cipher is (?!\(NONE\))", out, re.M)
    if not proto:
        if "alert" not in out:  # dropped or reset: we learned nothing about what it supports
            raise Unreachable(f"{host}:{port} dropped the connection during the handshake")
        return {"group": None, "protocol": None}
    group = "RSA key transport"
    if m := re.search(r"^Negotiated TLS1\.3 group: (?!<NULL>)(\S+)", out, re.M):
        group = m[1]
    elif m := re.search(r"^(?:Peer|Server) Temp Key: (.+?), \d+ bits", out, re.M):
        group = m[1].removeprefix("ECDH, ")
    group = {"prime256v1": "P-256", "secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521",
             "x25519": "X25519"}.get(group, group)
    return {"group": group, "protocol": proto[1]}


def fetch_chain(host, ip, port):
    """(DER chain, trust error or None). Verified chains include the root from our trust store."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection((ip, port), TIMEOUT) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            return t.get_verified_chain(), None
    except ssl.SSLCertVerificationError as e:
        error = e.verify_message
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection((ip, port), TIMEOUT) as s, ctx.wrap_socket(s, server_hostname=host) as t:
        return t.get_unverified_chain(), error


async def tls_key_exchange(area, host, ip, port):
    gate = asyncio.Semaphore(4)

    async def probe(group, tls13=False, required=False):
        async with gate:
            for wait in (1, 3, None):  # retry, so a dropped connection isn't reported as "unsupported"
                try:
                    return await handshake(host, ip, port, group, tls13=tls13)
                except Unreachable as e:
                    if wait is None or isinstance(e, TimedOut):
                        if required:
                            raise
                        return None
                    await asyncio.sleep(wait)

    first = await probe(BROWSER_GROUPS, required=True)
    pq, classical = await asyncio.gather(
        asyncio.gather(*(probe(g, True) for g in PQ_GROUPS)),
        asyncio.gather(*(probe(g) for g in CLASSICAL_GROUPS)))
    supported = [g for g, r in zip(PQ_GROUPS, pq) if r and r["group"] == g]
    untested = [g for g, r in zip(PQ_GROUPS, pq) if r is None]
    fallback = [n for n, r in zip(CLASSICAL_GROUPS.values(), classical) if r and r["group"] == n]

    chosen = first["group"]
    if not chosen and not supported and not fallback:
        return finding(area, "secrecy", "unknown", "TLS handshake refused",
                       f"{host}:{port} is open but refused every handshake we tried.")
    items = [item("A current browser gets", f"{chosen or 'refused'}{' over ' + first['protocol'] if chosen else ''}",
                  "ok" if chosen and PQ_KEX.search(chosen) else "act"),
             item("Post-quantum groups accepted", ", ".join(supported) or "none", "ok" if supported else "act"),
             item("Classical fallback for older clients", ", ".join(fallback) or "none")]
    if untested:
        items.append(item("Could not test", ", ".join(untested), "unknown"))
    if chosen and PQ_KEX.search(chosen):
        return finding(area, "secrecy", "ok", "Key exchange is post-quantum",
                       "Modern clients negotiate a hybrid ML-KEM key exchange, so traffic recorded today "
                       "stays private even if classical key exchange is broken later.", items=items)
    if supported:
        return finding(area, "secrecy", "interim", "Post-quantum key exchange is available but not chosen",
                       "The server can do it, but a typical browser still ends up on a classical exchange.",
                       "Put X25519MLKEM768 first in the server's group list and enable server preference.", items)
    if len(untested) == len(PQ_GROUPS):
        return finding(area, "secrecy", "unknown", "Could not test post-quantum key exchange",
                       "The server stopped answering part-way through. Try again in a minute.", items=items)
    need13 = first["protocol"] != "TLSv1.3"
    return finding(
        area, "secrecy", "act", "No post-quantum key exchange",
        "Anyone recording this traffic now can decrypt it once the classical key exchange is broken."
        + (" The server didn't negotiate TLS 1.3, which post-quantum key exchange requires." if need13 else ""),
        ("Enable TLS 1.3, then X25519MLKEM768. " if need13 else "Enable X25519MLKEM768. ")
        + "This needs OpenSSL 3.5+ (nginx: ssl_ecdh_curve X25519MLKEM768:secp384r1:X25519) or Go 1.24+ / Caddy "
          "defaults. On a CDN or load balancer, pick a TLS policy that includes ML-KEM.", items)


async def tls_certificate(area, host, ip, port):
    try:
        try:
            chain, error = await asyncio.to_thread(fetch_chain, host, ip, port)
        except OSError:  # retry once: some servers drop connections when several arrive together
            await asyncio.sleep(1)
            chain, error = await asyncio.to_thread(fetch_chain, host, ip, port)
        certs = [await asyncio.to_thread(keys.certificate, der) for der in chain]
    except (OSError, ValueError) as e:
        return finding(area, "identity", "unknown", "Could not read the certificate", str(e))
    items, ca_256 = [], False
    for i, c in enumerate(certs):
        role = "Server certificate" if i == 0 else "Root" if c["self_signed"] else "Intermediate"
        ca_256 |= i > 0 and c["label"] == "ECDSA P-256"
        items.append(item(f"{role}: {c['subject']}", c["label"], c["status"], f"Expires {c['expires']}"))
    leaf, status = certs[0], keys.worst_or_unknown(c["status"] for c in certs)
    detail, fix = [], []
    if error:
        status = "act"
        detail.append(f"The certificate isn't trusted: {error}.")
        fix.append("Fix the trust error first.")
    if ca_256:
        if error:
            detail.append("A CA in the chain uses a P-256 key.")
        else:
            detail.append(f"A CA in this chain uses a P-256 key. Chrome plans to stop trusting public chains like "
                          f"this on {CHROME_DEADLINE} and show visitors a full-page warning.")
        fix.append(f"Get a certificate from a chain without P-256 CAs before {CHROME_DEADLINE}.")
    if leaf["status"] == "act":
        detail.append(f"The server's own key is {leaf['label']}, which current guidance says to move away from.")
        fix.append("Reissue with a P-384 or RSA-3072 key.")
    if unrated := sum(c["status"] == "unknown" for c in certs):
        detail.append(f"{keys.unrated(unrated, len(certs), 'certificate')}, because the key's algorithm isn't "
                      "recognised.")
    if status == "ok":
        detail.append("The whole chain uses post-quantum signatures.")
    elif status == "interim":
        detail.append("The chain uses only accepted stopgap algorithms. That is the best a public website can do "
                      "until post-quantum (Merkle Tree) certificates become available, expected in early 2027.")
        fix.append("Keep your ACME client and TLS stack up to date so you can switch when they arrive.")
    title = {"ok": "Certificate chain is post-quantum", "interim": "Certificate chain is an acceptable stopgap",
             "act": "Certificate chain needs replacing"}.get(status, "Certificate chain could not be fully rated")
    if error and not ca_256 and leaf["status"] != "act":
        title = "Certificate isn't trusted"
    return finding(area, "identity", status, title, " ".join(detail), " ".join(fix), items)


async def check_tls(host, port=443, optional=False):
    area = f"Web · {host}" if port == 443 else f"TLS · {host}:{port}"
    try:
        ip = await address(host)
        # Certificate first and key exchange alongside; both open their own connections.
        return list(await asyncio.gather(tls_key_exchange(area, host, ip, port),
                                         tls_certificate(area, host, ip, port)))
    except BadTarget:
        if optional:
            return []
        raise
    except NoAddress as e:
        return [] if optional else [finding(area, "secrecy", "info", "No website here", f"{e}.")]
    except Unreachable as e:
        return [] if optional else [finding(area, "secrecy", "unknown", "Could not connect over TLS", f"{e}.")]


# ---------------------------------------------------------------- mail

async def check_mail(domain):
    try:
        mx = sorted(await lookup(domain, "MX"), key=lambda r: r.preference)
    except dns.exception.DNSException:
        return [finding("Incoming mail", "secrecy", "unknown", "Could not look up mail servers", "The DNS lookup failed.")]
    hosts = [h for r in mx if (h := r.exchange.to_text(omit_final_dot=True)) not in ("", ".")]
    if not hosts:
        return []

    plaintext = set()

    async def one(host):
        try:
            r = await handshake(host, await address(host), 25, BROWSER_GROUPS, starttls="smtp")
        except NoStartTLS as e:
            plaintext.add(host)
            return item(host, "no encryption", "act", f"{e}.")
        except (Unreachable, BadTarget) as e:
            return item(host, "not tested", "unknown", str(e))
        if not r["group"]:
            return item(host, "handshake refused", "unknown")
        return item(host, f"{r['group']} over {r['protocol']}", "ok" if PQ_KEX.search(r["group"]) else "act")

    items = await asyncio.gather(*(one(h) for h in hosts[:3]))
    # keys.worst() ignores "unknown", which would let one good server hide untested ones.
    have = {i["status"] for i in items}
    if plaintext:
        weak = any(i["status"] == "act" and i["name"] not in plaintext for i in items)
        return [finding("Incoming mail", "secrecy", "act",
                        "Mail delivery is not encrypted" if len(plaintext) == len(items) else
                        "Some mail servers don't offer encryption",
                        "Mail to a server that doesn't offer STARTTLS travels unencrypted, so anyone on the path can "
                        "read it today. "
                        + ("Servers without post-quantum key exchange are also listed: that mail can be recorded and "
                           "decrypted later. " if weak else "")
                        + "Some networks intercept port 25 and strip STARTTLS, so confirm this from another network.",
                        "Enable STARTTLS on the mail server, then X25519MLKEM768, which needs OpenSSL 3.5+. "
                        "If it's hosted, ask the provider to do both.", items)]
    if "act" in have:
        return [finding("Incoming mail", "secrecy", "act", "Mail delivery lacks post-quantum key exchange",
                        "Mail sent to this domain can be recorded in transit and decrypted later.",
                        "If you run the mail server, upgrade it to OpenSSL 3.5+ with X25519MLKEM768 enabled. "
                        "If it's hosted, ask the provider for their ML-KEM timeline.", items)]
    if have == {"ok"}:
        return [finding("Incoming mail", "secrecy", "ok", "Mail delivery uses post-quantum key exchange",
                        "Servers that support it can deliver mail to this domain over a hybrid ML-KEM connection.",
                        items=items)]
    if "ok" in have:
        return [finding("Incoming mail", "secrecy", "unknown", "Some mail servers could not be tested",
                        "At least one server uses post-quantum key exchange, but the others didn't complete an "
                        "encrypted session on port 25. Try again later, or from another network.", items=items)]
    return [finding("Incoming mail", "secrecy", "unknown", "Mail servers could not be tested",
                    "None of them completed an encrypted session on port 25. Many home and cloud networks block "
                    "outbound port 25, so this may be your connection and not the mail server.", items=items)]


async def check_dkim(domain):
    failed = 0

    async def one(sel):
        nonlocal failed
        try:
            records = await lookup(f"{sel}._domainkey.{domain}", "TXT")
        except dns.exception.DNSException:
            failed += 1
            return None
        for r in records:
            txt = re.sub(r"\s", "", b"".join(r.strings).decode("ascii", "replace"))
            # A wildcard record can answer with something else, such as "v=DMARC1; p=reject".
            if re.search(r"(?:^|;)v=(?!DKIM1(?:;|$))", txt) or not (m := re.search(r"(?:^|;)p=([^;]+)", txt)):
                continue  # an empty p= means the key was revoked
            try:
                raw = base64.b64decode(m[1], validate=True)
                k = keys.curve("Ed25519") if "k=ed25519" in txt else await asyncio.to_thread(keys.spki, raw)
            except ValueError:
                k = keys.key("unreadable", "unknown", "Could not read this key.")
            return item(f"Selector {sel}", k["label"], k["status"], k["note"])

    items = [i for i in await asyncio.gather(*map(one, DKIM_SELECTORS)) if i]
    lookups = f"{failed} of {len(DKIM_SELECTORS)} DNS lookups failed, so there may be keys we missed. Try again later."
    if not items:
        return [finding("Outgoing mail (DKIM)", "identity", "unknown", "Could not check DKIM keys", lookups)] if failed else []
    status = keys.worst_or_unknown([i["status"] for i in items] + ["unknown"] * bool(failed))
    unrated = sum(i["status"] == "unknown" for i in items)
    missed = keys.unrated(unrated, len(items), "DKIM key")
    return [finding("Outgoing mail (DKIM)", "identity", status,
                    {"act": "DKIM keys need replacing", "interim": "DKIM keys are an acceptable stopgap",
                     "ok": "DKIM keys are post-quantum"}.get(
                        status, missed if unrated else "Some DKIM keys could not be looked up"),
                    "Breaking a DKIM key lets someone forge mail from this domain. There is no post-quantum DKIM "
                    "standard yet. Only common selector names were checked, so there may be other keys."
                    + (f" {missed}." if unrated else "") + (f" {lookups}" if failed else ""),
                    "Rotate to RSA-2048 or longer and delete old selectors." if status == "act" else "", items)]


# ---------------------------------------------------------------- SSH

async def ssh_algorithms(ip, port=22):
    """Read the server's banner and KEXINIT (sent in the clear before any login)."""
    reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), 6)
    try:
        for _ in range(20):  # servers may send other lines before the banner
            line = await asyncio.wait_for(reader.readline(), 6)
            if line.startswith(b"SSH-") or not line:
                break
        if not line.startswith(b"SSH-"):
            raise ValueError("not an SSH server")
        writer.write(b"SSH-2.0-quantum_check\r\n")
        await writer.drain()
        size = int.from_bytes(await asyncio.wait_for(reader.readexactly(4), 6))
        if not 20 < size < 65536:
            raise ValueError("unexpected SSH packet")
        packet = await asyncio.wait_for(reader.readexactly(size), 6)
        payload = packet[1:size - packet[0]]
        if payload[0] != 20:
            raise ValueError("unexpected SSH message")
        kex, hostkeys = [], []
        pos = 17
        for target in (kex, hostkeys):
            n = int.from_bytes(payload[pos:pos + 4])
            target += payload[pos + 4:pos + 4 + n].decode("ascii", "replace").split(",")
            pos += 4 + n
        return line.decode("ascii", "replace").strip(), kex, hostkeys
    finally:
        writer.close()


async def check_ssh(host, port=22):
    area = f"SSH · {host}"
    try:
        banner, kex, hostkeys = await ssh_algorithms(await address(host), port)
    except (Unreachable, OSError, TimeoutError):
        return []  # most domains don't expose SSH; that's not a problem
    except (ValueError, IndexError, asyncio.IncompleteReadError) as e:
        return [finding(area, "secrecy", "unknown", "Could not read the SSH server's algorithms", str(e))]
    pq = [k for k in kex if PQ_KEX.search(k)]
    classical = [k for k in kex if k not in pq and not k.startswith(("ext-info", "kex-strict"))]
    out = [finding(
        area, "secrecy", "ok" if pq else "act",
        "SSH key exchange is post-quantum" if pq else "SSH has no post-quantum key exchange",
        "Current SSH clients will use it automatically." if pq else
        "Recorded SSH sessions could be decrypted later.",
        "" if pq else "Upgrade to OpenSSH 9.9+ (10.6+ recommended) and check KexAlgorithms includes "
                      "mlkem768x25519-sha256.",
        [item("Server", banner), item("Post-quantum", ", ".join(pq) or "none", "ok" if pq else "act"),
         item("Classical", ", ".join(classical) or "none")])]
    rated = [(h, keys.ssh_algorithm(h)) for h in hostkeys]
    have = {k["status"] for _, k in rated}
    status = next((s for s in ("ok", "interim", "act") if s in have), "unknown")  # clients can pick the best one
    out.append(finding(
        area, "identity", status,
        {"ok": "SSH offers a post-quantum host key", "interim": "SSH host keys are an acceptable stopgap",
         "act": "SSH offers only 256-bit-curve or obsolete host keys"}.get(status, "SSH host keys not recognised"),
        {"ok": "Up-to-date clients can verify this server with a post-quantum signature."}.get(
            status, "Host keys prove you're talking to the right server. None offered here is post-quantum."),
        "" if status == "ok" else "With OpenSSH 10.6+, add a host key: ssh-keygen -t mldsa44-ed25519.",
        [item(h, k["label"], k["status"]) for h, k in rated]))
    return out


# ---------------------------------------------------------------- DNSSEC

DNSSEC = {5: "RSA/SHA-1", 7: "RSA/SHA-1", 8: "RSA", 10: "RSA", 13: "ECDSA P-256", 14: "ECDSA P-384",
          15: "Ed25519", 16: "Ed448"}


def rate_dnskey(k):
    alg = int(k.algorithm)
    if alg in (5, 7, 8, 10):
        n = k.key[3:] if k.key[0] == 0 else k.key[1:]
        explen = int.from_bytes(k.key[1:3]) if k.key[0] == 0 else k.key[0]
        return keys.rsa(int.from_bytes(n[explen:]).bit_length())
    if alg in DNSSEC:
        return keys.curve(DNSSEC[alg], "P-384" if alg == 14 else "")
    return keys.key(f"DNSSEC algorithm {alg}", "unknown")


async def check_dnssec(domain):
    try:
        # Find the zone this name lives in; a signed parent says nothing about an unsigned child.
        zone = await dns.asyncresolver.zone_for_name(dns.name.from_text(domain), resolver=_resolver())
        records = await lookup(zone, "DNSKEY", tcp=True)
        if not records:
            return [finding("DNS", "identity", "info", "DNSSEC isn't enabled",
                            "There are no DNSSEC keys to assess. DNS answers for this domain are unsigned, which is "
                            "common and separate from the post-quantum question.")]
        parent = await dns.asyncresolver.zone_for_name(zone.parent(), resolver=_resolver())
        above = await lookup(parent, "DNSKEY", tcp=True)
    except dns.exception.DNSException:
        return [finding("DNS", "identity", "unknown", "Could not check DNSSEC", "The DNSKEY lookup failed or timed out.")]

    def rows(name, recs):
        return [item(f"{name} {'KSK' if r.flags & 1 else 'ZSK'}", k["label"], k["status"])
                for r in recs for k in [rate_dnskey(r)]]

    zone_name, parent_name = zone.to_text(True), parent.to_text(True)
    own, up = rows(zone_name, records), rows(f".{parent_name}", above)
    status, parent_bad = keys.worst_or_unknown(i["status"] for i in own), any(i["status"] == "act" for i in up)
    detail = ("DNSSEC signatures could eventually be forged, but nothing secret is exposed. "
              "No post-quantum DNSSEC algorithm is standardised yet.")
    fix = ""
    if status == "act":
        fix = "Ask your DNS provider about algorithm 14 (P-384) or 8 (RSA) with 2048-bit or longer keys."
        if parent_bad:
            status = "interim"
            detail += (f" The parent zone .{parent_name} also uses keys of this kind, so changing yours "
                       "alone gains little.")
            fix = "Low priority: watch for your registry and DNS provider to change algorithms."
    unrated = sum(i["status"] == "unknown" for i in own)
    missed = keys.unrated(unrated, len(own), "DNSSEC key")
    if unrated:
        detail += f" {missed}."
        if status != "act":  # also when a weak parent zone lowered it to "interim" above
            status = "unknown"
    return [finding("DNS", "identity", status,
                    {"act": "DNSSEC keys need replacing", "unknown": missed}.get(
                        status, "DNSSEC is signed with classical keys"),
                    detail, fix, own + up)]


# ---------------------------------------------------------------- domain scan

def parse_target(text):
    """'https://Example.com/x', 'example.com:8443', '1.2.3.4' -> (host, port or None)"""
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text.strip(), flags=re.I)
    text = re.split(r"[/?#]", text)[0].rsplit("@", 1)[-1]
    port = None
    try:
        return str(ipaddress.ip_address(text.strip("[]"))), None
    except ValueError:
        pass
    if m := re.fullmatch(r"(.+):(\d{1,5})", text):
        text, port = m[1].strip("[]"), int(m[2])
        if not 0 < port < 65536:
            raise BadTarget("That port number isn't valid.")
        try:
            return str(ipaddress.ip_address(text)), port
        except ValueError:
            pass
    try:
        host = dns.name.from_text(text).to_text(omit_final_dot=True).lower()
    except (dns.exception.DNSException, UnicodeError):
        host = ""
    label = r"(?!-)[a-z0-9_-]{1,63}(?<!-)"
    if len(host) > 253 or not re.fullmatch(rf"(?:{label}\.)+{label}", host):
        raise BadTarget("Enter a domain such as example.com, or host:port.")
    return host, port


async def scan_domain(text):
    host, port = parse_target(text)
    if port:
        await address(host)
        return f"{host}:{port}", await check_tls(host, port)
    is_ip = re.fullmatch(r"[\d.]+|.*:.*", host)
    if not is_ip:
        try:
            await _resolver().resolve(host, "SOA", raise_on_no_answer=False, search=False)
        except dns.resolver.NXDOMAIN:
            raise BadTarget(f"{host} doesn't exist in DNS.") from None
        except dns.exception.DNSException:
            pass
    jobs = [check_tls(host), check_ssh(host)]
    if not is_ip:
        if not host.startswith("www."):
            jobs.append(check_tls(f"www.{host}", optional=True))
        jobs += [check_mail(host), check_dkim(host), check_dnssec(host)]
    results = await asyncio.gather(*jobs, return_exceptions=True)
    findings = []
    for r in results:
        if isinstance(r, BadTarget):
            raise r
        if isinstance(r, BaseException):
            findings.append(finding("Scanner", "secrecy", "unknown", "A check failed unexpectedly",
                                    f"{type(r).__name__}: {r}"))
        else:
            findings += r
    return host, findings

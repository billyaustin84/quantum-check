"""Public keys published by GitHub and GitLab accounts."""
import base64
import binascii
import os
import re

from . import keys
from .checks import BadTarget, finding, item

API = "https://api.github.com/users/"
ADVICE = {
    # GitHub had announced plans for, but not shipped, ML-DSA keys as of mid-December 2026.
    "github": "Replace with: ssh-keygen -t ecdsa -b 384. This is GitHub's current recommendation. It doesn't accept "
              "post-quantum (ML-DSA) keys yet, so expect to rotate again when it does.",
    "gitlab": "Replace with: ssh-keygen -t mldsa44-ed25519. GitLab.com accepts these post-quantum keys; "
              "you need OpenSSH 10.6 or later.",
}


def ssh_finding(area, entries, provider, purpose):
    """entries: [(key text, extra note)]"""
    items = []
    for n, (text, note) in enumerate(entries, 1):
        try:
            k = keys.ssh_public_key(text)
            items.append(item(f"Key {n} · {k['fingerprint'][:23]}…", k["label"], k["status"],
                              " ".join(filter(None, [k["note"], note]))))
        except (ValueError, binascii.Error, StopIteration):
            items.append(item(f"Key {n}", "unreadable", "unknown", note))
    if not items:
        return finding(area, "identity", "info", f"No public SSH {purpose} keys", "Nothing to assess here.")
    bad, unrated = (sum(i["status"] == s for i in items) for s in ("act", "unknown"))
    status = keys.worst_or_unknown(i["status"] for i in items)
    missed = keys.unrated(unrated, len(items), f"SSH {purpose} key")
    title = {"ok": f"All SSH {purpose} keys are post-quantum",
             "interim": f"SSH {purpose} keys are an acceptable stopgap",
             "act": f"{bad} of {len(items)} SSH {purpose} key{'s' if len(items) > 1 else ''} should be replaced",
             }.get(status, missed)
    risk = "sign in to Git as this user" if purpose == "login" else "forge this user's signed commits"
    return finding(area, "identity", status, title,
                   f"These public keys are visible to anyone. Someone able to break one could {risk}."
                   + (f" {missed}, so check by hand." if unrated else ""),
                   ADVICE[provider] if status == "act" else "", items)


def gpg_finding(groups):
    """groups: [(parsed keys, inactive reason or '', {key_id: api flags})]"""
    items = []
    for parsed, inactive, flags in groups:
        for k in parsed:
            f = flags.get(k["key_id"], {})
            encrypts = k["encrypts"] or f.get("can_encrypt_comms") or f.get("can_encrypt_storage")
            role = "Encryption" if encrypts else "Signing"
            name = f"{role} {'key' if k['primary'] else 'subkey'} {k['key_id']}".strip()
            # An expired encryption key still protects old messages, but there's nothing left to rotate.
            items.append(item(name, k["label"] + (f" ({inactive})" if inactive else ""),
                              "info" if inactive else k["status"], k["note"]))
    if not items:
        return finding("GPG keys", "identity", "info", "No GPG keys", "Nothing to assess here.")
    status = keys.worst_or_unknown(i["status"] for i in items)
    if status == "unknown" and all(i["status"] == "info" for i in items):
        return finding("GPG keys", "identity", "info", "Only inactive GPG keys",
                       "Expired or revoked keys aren't rated.", items=items)
    enc = any(i["name"].startswith("Encryption") and i["status"] in ("act", "interim") for i in items)
    detail = "GPG keys sign commits and tags, so a broken key means forged signatures."
    if enc:
        detail += (" Some can also receive encrypted messages, and anything already sent to them could be "
                   "decrypted later. Rotating doesn't protect old messages.")
    active = [i for i in items if i["status"] != "info"]
    unrated = sum(i["status"] == "unknown" for i in active)
    missed = keys.unrated(unrated, len(active), "GPG key")
    if unrated:
        detail += f" {missed}, so check by hand."
    fix = {"act": "Create a new RSA-4096 or P-384 key, or a post-quantum one (RFC 9980) if your tools and the people "
                  "you work with support it. Keep the old key so you can still read old messages."}.get(status, "")
    return finding("GPG keys", "secrecy" if enc else "identity", status,
                   {"ok": "GPG keys are post-quantum", "interim": "GPG keys are an acceptable stopgap",
                    "act": "GPG keys should be replaced"}.get(status, missed), detail, fix, items)


def _gpg_keys(armoured, packets="", key_id=""):
    """Parsed keys, or a placeholder so that one we can't read still shows up in the report."""
    try:
        parsed = keys.pgp_keys(armoured or base64.b64decode(packets))
    except (ValueError, binascii.Error):
        parsed = []
    return parsed or [keys.key("unreadable", "unknown") | {"key_id": key_id, "primary": True, "encrypts": False}]


async def github(session, user):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "quantum-check"}
    if token := os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"

    async def get(path):
        async with session.get(f"{API}{user}/{path}?per_page=100", headers=headers) as r:
            if r.status == 404:
                raise BadTarget(f"GitHub has no user called {user}.")
            if r.status in (403, 429):
                raise BadTarget("GitHub's hourly request limit is used up. Try later, or set GITHUB_TOKEN.")
            if r.status == 401:
                raise BadTarget("GitHub rejected GITHUB_TOKEN.")
            r.raise_for_status()
            return await r.json()

    login, signing, gpg = [await get(p) for p in ("keys", "ssh_signing_keys", "gpg_keys")]

    def note(k):
        return f"Added {k['created_at'][:10]}." if k.get("created_at") else ""

    groups = []
    for g in gpg:
        parsed = _gpg_keys(g.get("raw_key"), g.get("public_key") or "", g.get("key_id", ""))
        expired = g.get("expires_at") and g["expires_at"] < _now()
        inactive = "revoked" if g.get("revoked") else "expired" if expired else ""
        groups.append((parsed, inactive, {k["key_id"]: k for k in [g, *g.get("subkeys", [])]}))
    return [ssh_finding("SSH login keys", [(k["key"], note(k)) for k in login], "github", "login"),
            ssh_finding("SSH signing keys", [(k["key"], note(k)) for k in signing], "github", "signing"),
            gpg_finding(groups)]


async def gitlab(session, user):
    async def get(ext):
        async with session.get(f"https://gitlab.com/{user}.{ext}", allow_redirects=False,
                               headers={"User-Agent": "quantum-check"}) as r:
            if r.status in (302, 404):
                raise BadTarget(f"GitLab.com has no public user called {user}.")
            if r.status != 200:
                raise BadTarget(f"GitLab.com answered with an error ({r.status}). Try again later.")
            return await r.text()

    ssh, gpg = await get("keys"), await get("gpg")
    # Split at each header, so that a damaged block still counts as a key.
    groups = [(_gpg_keys(block), "", {}) for block in re.split(r"(?=-----BEGIN PGP PUBLIC KEY BLOCK-----)", gpg)
              if block.strip()]
    return [ssh_finding("SSH keys", [(line, "") for line in ssh.splitlines() if line.strip()], "gitlab", "login"),
            gpg_finding(groups)]


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


async def scan_account(session, provider, user):
    user = user.strip().lstrip("@")
    user = re.sub(r"^https?://(www\.)?git(hub|lab)\.com/", "", user).strip("/")
    if provider not in ("github", "gitlab") or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}", user):
        raise BadTarget("Enter a username, such as octocat.")
    return user, await (github if provider == "github" else gitlab)(session, user)


def scan_paste(text):
    found, left_out = keys.scan_text(text)
    if not found:
        raise BadTarget("No public keys found. Paste SSH public keys, PEM certificates or PGP public keys.")
    items = [item(k["name"], k["label"], k["status"], k["note"]) for k in found]
    active = [k["status"] for k in found if k["status"] != "info"]
    if not active and not left_out:
        return [finding("Pasted keys", "identity", "info", "Only revoked keys", "Revoked keys aren't rated.", items=items)]
    status = keys.worst_or_unknown(active + ["unknown"] * bool(left_out))
    bad, unrated = active.count("act"), active.count("unknown")
    detail = "Someone able to break one of these keys could impersonate its owner."
    if unrated:
        detail += f" {keys.unrated(unrated, len(active))}, so check by hand."
    if left_out:
        detail += (f" {left_out} more key{'s were' if left_out > 1 else ' was'} not checked, because there are too many "
                   "to check at once. Paste the rest separately.")
    title = {"ok": "All keys are post-quantum", "interim": "These keys are an acceptable stopgap",
             "act": f"{bad} of {len(active)} key{'s' if len(active) > 1 else ''} should be replaced"}.get(
        status, f"{left_out} key{'s were' if left_out > 1 else ' was'} not checked" if left_out else
        keys.unrated(unrated, len(active)))
    fix = ("SSH: ssh-keygen -t mldsa44-ed25519 if both ends run OpenSSH 10.6+, otherwise ssh-keygen -t ecdsa -b 384. "
           "Certificates: reissue with P-384 or RSA-3072.") if status == "act" else ""
    return [finding("Pasted keys", "identity", status, title, detail, fix, items)]

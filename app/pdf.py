"""Render a saved report as a PDF."""
from datetime import datetime
from html import escape as e

from weasyprint import CSS, HTML

BADGE = {"ok": "Ready", "interim": "Stopgap", "act": "Act now", "info": "Not rated", "unknown": "Not tested"}
RANK = {"act": 0, "interim": 1, "unknown": 2, "ok": 3, "info": 4}
KIND = {"domain": "Domain", "github": "GitHub account", "gitlab": "GitLab.com account", "paste": "Pasted keys"}
GROUPS = (("secrecy", "Can recorded data be decrypted later?"), ("identity", "Can someone be impersonated?"))

STYLE = """
@page { size: A4; margin: 18mm 17mm 20mm;
  @bottom-left { content: string(title); font: 8pt Inter; color: #55635f; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font: 8pt Inter; color: #55635f; } }
* { box-sizing: border-box; }
body { font: 9.5pt/1.45 Inter, "DejaVu Sans", sans-serif; color: #17211f; margin: 0; }
h1 { font-size: 21pt; line-height: 1.2; margin: 0 0 1mm; string-set: title content(); }
h2 { font-size: 14pt; margin: 9mm 0 2mm; break-after: avoid; overflow-wrap: anywhere; }
h3 { font-size: 10.5pt; margin: 5mm 0 2mm; break-after: avoid; }
p { margin: 0 0 2mm; }
.muted { color: #55635f; }
.verdict { border-radius: 2mm; padding: 4mm 5mm; margin: 5mm 0; }
.verdict strong { display: block; font-size: 14pt; }
.ok { color: #1b6b3a; background: #dff1e5; } .interim { color: #7a5200; background: #fbeecb; }
.act { color: #a3231b; background: #fbe2df; } .info, .unknown { color: #55635f; background: #e8ecea; }
.verdict p { color: #17211f; margin: 1mm 0 0; }
.badge { display: inline-block; font-size: 7.5pt; font-weight: 600; border-radius: 1mm; padding: .4mm 1.8mm; white-space: nowrap; }
table { width: 100%; border-collapse: collapse; }
th { text-align: left; font-size: 8pt; font-weight: 600; color: #55635f; }
th, td { padding: 1.5mm 3mm 1.5mm 0; border-bottom: .2mm solid #d5dcda; vertical-align: top; overflow-wrap: anywhere; }
tr { break-inside: avoid; }
.num { text-align: right; width: 17mm; } .last { text-align: right; padding-right: 0; width: 22mm; }
.todo { break-inside: avoid; border-bottom: .2mm solid #d5dcda; padding: 2.5mm 0; }
.todo p { margin: .5mm 0 0; }
.target { break-before: page; } .target > h2 { margin-top: 0; }
.finding { break-inside: avoid; border: .2mm solid #d5dcda; border-radius: 1.5mm; padding: 3mm 4mm; margin-bottom: 3mm; }
.finding .head { break-inside: avoid; break-after: avoid; }
.finding .badge { float: right; }
.finding h4 { font-size: 10pt; margin: 0 0 1mm; }
.finding .area { font-size: 8pt; color: #55635f; }
.finding table { font-size: 8pt; table-layout: fixed; } .finding tr:last-child td { border-bottom: 0; }
.value { font-family: "DejaVu Sans Mono", monospace; font-size: 7.5pt; }
.about { break-inside: avoid; margin-top: 10mm; font-size: 8.5pt; }
a { color: #1d4e4a; }
"""

ABOUT = """<section class="about"><h2>How to read this report</h2>
<p><span class="badge ok">Ready</span> Uses post-quantum algorithms: ML-KEM for key exchange, or ML-DSA for signatures.</p>
<p><span class="badge interim">Stopgap</span> RSA of 2048 bits or more, P-384 or P-521. Acceptable for now. NIST deprecates
these after 2030 and disallows them after 2035.</p>
<p><span class="badge act">Act now</span> No post-quantum key exchange, any elliptic curve other than P-384 or P-521
(such as P-256, X25519, Ed25519 or Ed448), or an algorithm that is already too weak. These curves are in this group
because of the NSA's December 2026 advisory, and the moves by Chrome and OpenSSH away from P-256 or Ed25519 that followed.
Let's Encrypt recommended 384-bit keys for ECDSA certificates. No attack has been published.</p>
<p class="muted">Sources: <a href="https://words.filippo.io/nsa-advisory/">words.filippo.io/nsa-advisory</a> ·
<a href="https://blog.google/security/keeping-https-connections-safe-in-chrome/">blog.google (Chrome)</a> ·
<a href="https://letsencrypt.org/2026/12/03/crypto-algorithms">letsencrypt.org</a> ·
<a href="https://www.openssh.org/releasenotes.html">openssh.org</a> ·
<a href="https://doi.org/10.6028/NIST.IR.8547">NIST IR 8547</a>. Rules written 1 January 2027; guidance is changing quickly.
This is an automated outside view of public services and keys, not a full audit.</p></section>"""


def badge(status):
    return f'<span class="badge {status}">{BADGE[status]}</span>'


def _summary(results):
    rows = ""
    for r in results:
        if "error" in r:
            rows += f'<tr><td>{e(r["target"])}</td><td colspan="4" class="muted">{e(r["error"])}</td></tr>'
            continue
        n = [sum(f["status"] == s for f in r["findings"]) for s in ("act", "interim", "ok")]
        rows += (f'<tr><td>{e(r["target"])}</td>' + "".join(f'<td class="num">{x}</td>' for x in n)
                 + f'<td class="last">{badge(r["overall"])}</td></tr>')
    return ('<h2>Summary</h2><table><thead><tr><th>Checked</th><th class="num">Act now</th><th class="num">Stopgap</th>'
            f'<th class="num">Ready</th><th class="last">Overall</th></tr></thead><tbody>{rows}</tbody></table>')


def _priorities(results):
    todo = {}
    for r in results:
        for f in r.get("findings", []):
            if f["status"] == "act":
                where = f["area"] if r["target"] in f["area"] else f"{f['area']} ({r['target']})"
                todo.setdefault((f["kind"] != "secrecy", f["title"], f["fix"]), []).append(where)
    if not todo:
        return ""
    out = "<h2>What to do first</h2>"
    for (_, title, fix), where in sorted(todo.items(), key=lambda x: x[0][0]):
        out += (f'<div class="todo"><strong>{e(title)}</strong><p class="muted">{e(", ".join(dict.fromkeys(where)))}</p>'
                f"<p>{e(fix)}</p></div>")
    return out


def _finding(f):
    rows = "".join(
        f'<tr><td style="width:42%">{e(i["name"])}</td><td><span class="value">{e(i["value"])}</span>'
        + (f'<br><span class="muted">{e(i["note"])}</span>' if i["note"] else "")
        + f'</td><td class="last">{badge(i["status"]) if i["status"] != "info" else ""}</td></tr>' for i in f["items"])
    return (f'<div class="finding"><div class="head">{badge(f["status"])}<div class="area">{e(f["area"])}</div>'
            f'<h4>{e(f["title"])}</h4><p>{e(f["detail"])}</p>'
            + (f'<p><strong>What to do:</strong> {e(f["fix"])}</p>' if f["fix"] else "")
            + f"</div>{f'<table>{rows}</table>' if rows else ''}</div>")


def to_html(report):
    when = datetime.fromisoformat(report["created_at"]).strftime("%-d %B %Y, %H:%M UTC")
    results = report["results"]
    sections = ""
    for r in results:
        if "error" in r:
            continue
        sections += f'<section class="target"><h2>{e(r["target"])} {badge(r["overall"])}</h2><p>{e(r["headline"])}. {e(r["subline"])}</p>'
        for kind, title in GROUPS:
            if fs := sorted((f for f in r["findings"] if f["kind"] == kind), key=lambda f: RANK[f["status"]]):
                sections += f"<h3>{title}</h3>" + "".join(map(_finding, fs))
        sections += "</section>"
    what = f'{KIND[report["kind"]]}: {report["title"]}'
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Post-quantum readiness report</title></head><body>'
            f'<h1>Post-quantum readiness report</h1><p class="muted">{e(what)} · {when}</p>'
            f'<div class="verdict {report["overall"]}"><strong>{e(report["headline"])}</strong><p>{e(report["subline"])}</p></div>'
            f"{_summary(results)}{_priorities(results)}{sections}{ABOUT}</body></html>")


def render(report):
    def no_fetch(url, *args, **kwargs):
        raise ValueError("external resources are disabled")
    return HTML(string=to_html(report), url_fetcher=no_fetch).write_pdf(stylesheets=[CSS(string=STYLE)])

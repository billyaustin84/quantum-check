import asyncio
import json
import os
import re
import traceback
from datetime import datetime, timezone
from pathlib import Path

import aiohttp
from aiohttp import web

from . import accounts, checks, keys, pdf
from .store import Store

STATIC = Path(__file__).parent / "static"
HOSTS = {"localhost", "127.0.0.1", "::1", *filter(None, os.environ.get("ALLOWED_HOSTS", "").split(","))}
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                               "connect-src 'self' https://www.cloudflare.com; base-uri 'none'; form-action 'none'; "
                               "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-cache",
}
MAX_TARGETS = 50
MAX_MB = 2  # 2,000 known_hosts lines need about 0.8 MB with RSA-2048 keys, or 1.5 MB with RSA-4096
AT_ONCE = 3
STORE = web.AppKey("store", Store)


@web.middleware
async def guard(request, handler):
    # Other websites open in the same browser must not be able to drive this scanner:
    # the Host check stops DNS rebinding, the JSON content type forces a CORS preflight we never grant.
    if request.url.host not in HOSTS:
        return web.json_response({"error": "Unexpected Host header."}, status=403)
    if request.method == "POST" and request.content_type != "application/json":
        return web.json_response({"error": "Send JSON."}, status=415)
    try:
        return await handler(request)
    except web.HTTPRequestEntityTooLarge:
        return web.json_response({"error": f"That's too much text to check at once. The limit is {MAX_MB} MB, so split it "
                                           "into smaller parts."}, status=413)
    except (checks.BadTarget, PermissionError) as e:
        return web.json_response({"error": str(e)}, status=400)


async def add_headers(_, response):
    response.headers.update(HEADERS)


# ---------------------------------------------------------------- building reports

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def rate(findings, failed=0):
    """Overall status for one target, or for a whole list in which `failed` targets couldn't be checked.

    Only a clean result is withheld when something wasn't checked. Most home networks block port 25, so letting
    "unknown" outrank "interim" here would make nearly every domain "Not tested".
    """
    statuses = [f["status"] for f in findings] + ["unknown"] * failed
    status = keys.worst(statuses)
    return "unknown" if status == "ok" and "unknown" in statuses else status


def verdict(overall, findings, targets=1, failed=0):
    """Headline and supporting line for one target, or for a whole list."""
    acts = [f for f in findings if f["status"] == "act"]
    untested = sum(f["status"] == "unknown" for f in findings)
    where = f" across {targets} targets" if targets > 1 else ""

    def rated(*statuses):
        """Ratings of the single items in findings with these statuses."""
        return {i["status"] for f in findings if f["status"] in statuses for i in f["items"]} & keys.ORDER.keys()
    if overall == "act":
        head = f"{len(acts)} thing{'s' if len(acts) != 1 else ''} to act on now{where}"
        line = ("Start with key exchange: it protects traffic that could be recorded today."
                if any(f["kind"] == "secrecy" for f in acts) else
                "These are about impersonation. No classical key exchange problems were found.")
    elif overall == "interim":
        head, line = f"Fine for now, not finished{where}", "Nothing urgent, but some parts still rely on stopgap algorithms."
    elif overall == "ok":
        head, line = f"Ready for post-quantum{where}", "Everything we could rate uses post-quantum algorithms."
    elif rated("unknown") or any(f["status"] == "ok" for f in findings):
        head = "Not everything could be rated" if rated("unknown") else "No problems found, but not everything was checked"
        line = ("Everything we could rate uses post-quantum algorithms." if rated("unknown", "ok") <= {"ok"} else
                "Some of what we could rate isn't post-quantum.")
    else:
        head, line = "Nothing to rate", "We didn't find any keys or services we could assess."
    if failed:
        line += f" {failed} of {targets + failed} targets couldn't be checked."
    if untested:
        line += f" {untested} check{'s' if untested > 1 else ''} couldn't be completed, so this may be incomplete."
    return {"headline": head, "subline": line}


def result(target, findings):
    overall = rate(findings)
    return {"target": target, "overall": overall, "findings": findings} | verdict(overall, findings)


def summarise(results):
    """Overall status and verdict for a whole report."""
    good = [r for r in results if "error" not in r]
    findings, failed = [f for r in good for f in r["findings"]], len(results) - len(good)
    overall = rate(findings, failed)
    return {"overall": overall} | verdict(overall, findings, len(good), failed)


def with_verdict(report):
    """Verdicts are worked out again on reading, so older reports follow the current rules too."""
    results = [r if "error" in r else r | result(r["target"], r["findings"]) for r in report["results"]]
    return report | {"results": results} | summarise(results)


def split_targets(text):
    found = list({t.lower(): t for t in re.split(r"[\s,;]+", text) if t}.values())
    if not found:
        raise checks.BadTarget("Enter at least one name to check.")
    if len(found) > MAX_TARGETS:
        raise checks.BadTarget(f"That's {len(found)} names. Check up to {MAX_TARGETS} at a time.")
    return found


async def check_one(session, kind, target):
    try:
        if kind == "domain":
            return result(*await checks.scan_domain(target))
        return result(*await accounts.scan_account(session, kind, target))
    except checks.BadTarget as e:
        return {"target": target, "error": str(e)}
    except (aiohttp.ClientError, TimeoutError):
        return {"target": target, "error": "Couldn't reach that service. Check your connection and retry."}
    except Exception:  # one bad target must not lose the rest of the list
        traceback.print_exc()
        return {"target": target, "error": "This check failed unexpectedly. See the container log."}


# ---------------------------------------------------------------- handlers

async def check(request):
    """Run a check and stream JSON lines: progress updates, then the saved report or an error."""
    try:
        data = await request.json()
        kind, text = data["kind"], data["targets"]
    except (ValueError, KeyError, TypeError):
        raise checks.BadTarget("Malformed request.") from None
    if kind not in pdf.KIND or not isinstance(text, str):
        raise checks.BadTarget("Malformed request.")
    targets = ["Pasted keys"] if kind == "paste" else split_targets(text)
    pasted = await asyncio.to_thread(accounts.scan_paste, text) if kind == "paste" else None

    response = web.StreamResponse(headers={"Content-Type": "application/x-ndjson"})
    await response.prepare(request)

    async def send(message):
        try:
            await response.write(json.dumps(message).encode() + b"\n")
        except ConnectionError:
            pass  # tab closed: finish anyway, the report will be in the history

    if kind == "paste":
        results = [result(targets[0], pasted)]
    else:
        gate, done = asyncio.Semaphore(AT_ONCE), 0

        async def one(target):
            nonlocal done
            async with gate:
                r = await check_one(session, kind, target)
            done += 1
            await send({"done": done, "total": len(targets)})
            return r

        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20)) as session:
            results = await asyncio.gather(*map(one, targets))

    if all("error" in r for r in results):
        await send({"error": " ".join(dict.fromkeys(r["error"] for r in results))})
        return response
    names = [r["target"] for r in results]
    report = {"created_at": now(), "kind": kind, "results": results,
              "title": ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else ""),
              "overall": summarise(results)["overall"]}
    report["id"] = request.app[STORE].add(report)
    await send({"report": with_verdict(report)})
    return response


async def history(request):
    before = request.query.get("before")
    if before is not None and not re.fullmatch(r"[0-9]{1,12}", before):
        raise checks.BadTarget("Malformed request.")
    return web.json_response(request.app[STORE].list(before and int(before)))


def saved(request):
    report = request.app[STORE].get(int(request.match_info["id"]))
    if not report:
        raise web.HTTPNotFound(text='{"error": "That report no longer exists."}', content_type="application/json")
    return with_verdict(report)


async def history_item(request):
    return web.json_response(saved(request))


async def history_delete(request):
    saved(request)
    request.app[STORE].delete(int(request.match_info["id"]))
    return web.json_response({})


async def history_pdf(request):
    report = saved(request)
    data = await asyncio.to_thread(pdf.render, report)
    slug = re.sub(r"[^a-z0-9.-]+", "-", report["title"].lower()).strip("-.")[:60]
    name = f"quantum-check-{slug}-{report['created_at'][:10]}.pdf"
    return web.Response(body=data, content_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})


async def index(_):
    return web.FileResponse(STATIC / "index.html")


def create_app(store=None):
    app = web.Application(middlewares=[guard], client_max_size=MAX_MB * 1024 * 1024)
    app[STORE] = store or Store()
    app[STORE].update_ratings(lambda results: summarise(results)["overall"])
    app.on_response_prepare.append(add_headers)
    app.add_routes([
        web.get("/", index), web.static("/static", STATIC), web.post("/api/check", check),
        web.get("/api/history", history), web.get(r"/api/history/{id:\d{1,12}}", history_item),
        web.delete(r"/api/history/{id:\d{1,12}}", history_delete),
        web.get(r"/api/history/{id:\d{1,12}}/report.pdf", history_pdf)])
    return app


if __name__ == "__main__":
    web.run_app(create_app(), host="0.0.0.0", port=8080)

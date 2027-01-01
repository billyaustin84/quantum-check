"use strict";
const $ = (sel) => document.querySelector(sel);
const BADGE = { ok: "Ready", interim: "Stopgap", act: "Act now", info: "Not rated", unknown: "Not tested" };
const RANK = { act: 0, interim: 1, unknown: 2, ok: 3, info: 4 };
const KIND = { domain: "Domain", github: "GitHub", gitlab: "GitLab.com", paste: "Pasted keys" };
const GROUPS = [
  ["secrecy", "Can recorded data be decrypted later?", "Traffic captured today can be stored until the encryption breaks, so fix these first."],
  ["identity", "Can someone be impersonated?", "Certificates, host keys and signatures only fail once an attack is practical, but they take longer to replace."],
];

// Everything from the network goes in as text, never as HTML.
function el(tag, cls, ...children) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  node.append(...children.filter((c) => c !== "" && c != null));
  return node;
}

function badge(status) {
  return el("span", `badge ${status}`, BADGE[status]);
}

function button(label, onClick) {
  const b = el("button", "plain", label);
  b.type = "button";
  b.addEventListener("click", onClick);
  return b;
}

function pdfLink(id) {
  const a = el("a", "", "Download PDF");
  a.href = `/api/history/${id}/report.pdf`;
  return a;
}

function verdict(data) {
  const meta = el("p", "meta", `${data.title} · ${new Date(data.created_at).toLocaleString()}`);
  const box = el("div", `verdict ${data.overall}`, el("h2", "", data.headline), el("p", "", data.subline), meta);
  if (data.id) box.append(el("p", "", pdfLink(data.id)));
  return box;
}

function card(f) {
  const node = el("article", "finding",
    el("div", "top", el("span", "area", f.area), badge(f.status)),
    el("h4", "", f.title), el("p", "", f.detail));
  if (f.fix) node.append(el("p", "", el("strong", "", "What to do: "), f.fix));
  if (f.items.length) {
    const rows = f.items.map((i) => el("tr", "",
      el("td", "", i.name),
      el("td", "", el("span", "value", i.value), i.note ? el("small", "", i.note) : ""),
      el("td", "", i.status === "info" ? "" : badge(i.status))));
    const details = el("details", "", el("summary", "", `Details (${f.items.length})`), el("table", "", el("tbody", "", ...rows)));
    details.open = f.status === "act" && f.items.length <= 6;
    node.append(details);
  }
  return node;
}

function groups(findings) {
  return GROUPS.flatMap(([kind, title, blurb]) => {
    const list = findings.filter((f) => f.kind === kind).sort((a, b) => RANK[a.status] - RANK[b.status]);
    return list.length ? [el("section", "group", el("h3", "", title), el("p", "", blurb), ...list.map(card))] : [];
  });
}

function target(r) {
  if (r.error) return el("div", "target failed", el("strong", "", r.target), el("span", "", r.error));
  const head = el("summary", "", el("strong", "", r.target), el("span", "sub", r.headline), badge(r.overall));
  return el("details", "target", head, ...groups(r.findings));
}

function render(data) {
  const report = $("#report");
  const single = data.results.length === 1;
  report.replaceChildren(verdict(data), ...(single ? groups(data.results[0].findings) : data.results.map(target)));
  report.hidden = false;
  report.focus({ preventScroll: true });
}

async function api(path, options) {
  const r = await fetch(`/api/${path}`, options);
  if (!r.ok) {
    const data = await r.json().catch(() => ({}));
    throw new Error(data.error || "The server sent an unexpected reply.");
  }
  return r;
}

// The server streams one JSON object per line: progress, then the report or an error.
async function check(kind, targets, progress) {
  const r = await api("check", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ kind, targets }) });
  const reader = r.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) throw new Error("The connection closed before the check finished. Look in History in a minute.");
    const lines = (buffer + value).split("\n");
    buffer = lines.pop();
    for (const message of lines.map((l) => JSON.parse(l))) {
      if (message.error) throw new Error(message.error);
      if (message.report) return message.report;
      if (message.total > 1) progress(`Checked ${message.done} of ${message.total}…`);
    }
  }
}

const PAGE = 200; // reports the server lists at a time
let oldest; // the last ID listed, which still marks the place if that report is deleted

async function showHistory(before) {
  const rows = await (await api(before ? `history?before=${before}` : "history")).json();
  const body = $("#history tbody");
  if (!before) body.replaceChildren();
  $("#history-empty").hidden = Boolean(before) || rows.length > 0;
  $("#history-older").hidden = rows.length < PAGE;
  if (rows.length) oldest = rows.at(-1).id;
  body.append(...rows.map((h) => {
    const open = button(h.title, () => attempt(async () => render(await (await api(`history/${h.id}`)).json())));
    const remove = button("Delete", () => {
      if (!confirm(`Delete the report for ${h.title}?`)) return;
      attempt(async () => {
        await api(`history/${h.id}`, { method: "DELETE" });
        $("#report").hidden = true;
        row.remove();
        if (!body.rows.length) await showHistory();
      });
    });
    remove.setAttribute("aria-label", `Delete the report for ${h.title}`);
    const row = el("tr", "", el("td", "", open, el("small", "", `${KIND[h.kind]} · ${new Date(h.created_at).toLocaleString()}`)),
      el("td", "", badge(h.overall)), el("td", "actions", pdfLink(h.id), remove));
    return row;
  }));
}

$("#history-older").addEventListener("click", (e) => attempt(async () => {
  e.target.disabled = true;
  try {
    await showHistory(oldest);
  } finally {
    e.target.disabled = false;
  }
}));

async function checkBrowser() {
  let text;
  try {
    text = await (await fetch("https://www.cloudflare.com/cdn-cgi/trace", { cache: "no-store" })).text();
  } catch {
    throw new Error("Couldn't reach www.cloudflare.com. An ad blocker or network filter may be stopping it.");
  }
  const trace = Object.fromEntries(text.trim().split("\n").map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
  const kex = trace.kex || "not reported";
  const status = /mlkem|kyber/i.test(kex) ? "ok" : trace.kex ? "act" : "unknown";
  return {
    title: "This browser", overall: status, created_at: new Date().toISOString(),
    headline: { ok: "Ready for post-quantum", act: "1 thing to act on now", unknown: "Nothing to rate" }[status],
    subline: "This covers the browser's own connections, not your keys or servers.",
    results: [{ findings: [{
      area: "Browser", kind: "secrecy", status,
      title: { ok: "This browser uses post-quantum key exchange", act: "This browser used a classical key exchange", unknown: "The key exchange wasn't reported" }[status],
      detail: status === "ok" ? "Your connections are protected against later decryption on any site that also supports it."
        : "We couldn't confirm a post-quantum connection from this browser.",
      fix: status === "act" ? "Update your browser. If it's current, a corporate proxy or antivirus that inspects HTTPS may be downgrading the connection." : "",
      items: [{ name: "Key exchange", value: kex, status, note: "" }, { name: "Protocol", value: `${trace.tls || "?"}, ${trace.http || "?"}`, status: "info", note: "" }],
    }] }],
  };
}

const RUN = {
  domain: (f, progress) => check("domain", f.get("targets"), progress),
  account: (f, progress) => check(f.get("kind"), f.get("targets"), progress),
  paste: (f, progress) => {
    if (/BEGIN (?:[A-Z0-9]{1,16} ){0,4}PRIVATE KEY|PuTTY-User-Key-File/.test(f.get("targets"))) throw new Error("That contains a private key. It was not sent. Paste public keys only.");
    return check("paste", f.get("targets"), progress);
  },
  browser: checkBrowser,
};

const tabs = [...document.querySelectorAll("[role=tab]")];
let run = 0;

function say(text, error = false) {
  $("#status").className = error ? "error" : "";
  $("#status").textContent = text;
}

// Runs a task, showing its error unless the user has since moved on.
async function attempt(task) {
  const mine = ++run;
  const current = () => mine === run;
  say("");
  try {
    await task(current);
  } catch (err) {
    if (current()) say(err.message, true);
  }
}

function select(tab) {
  for (const t of tabs) {
    const on = t === tab;
    t.setAttribute("aria-selected", on);
    t.tabIndex = on ? 0 : -1;
    $(`#${t.getAttribute("aria-controls")}`).hidden = !on;
  }
  for (const b of document.querySelectorAll(".go")) b.disabled = false;
  $("#report").hidden = true;
  attempt(async () => { if (tab.id === "tab-history") await showHistory(); });
}

tabs.forEach((tab, i) => {
  tab.addEventListener("click", () => select(tab));
  tab.addEventListener("keydown", (e) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (!step) return;
    const next = tabs[(i + step + tabs.length) % tabs.length];
    select(next);
    next.focus();
  });
});

for (const [name, fn] of Object.entries(RUN)) {
  const form = $(`#panel-${name}`);
  const go = form.querySelector(".go");
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (go.disabled) return;
    attempt(async (current) => {
      go.disabled = true;
      $("#report").hidden = true;
      say(name === "domain" ? "Connecting to each service. This can take up to half a minute per domain…" : "Checking…");
      try {
        const data = await fn(new FormData(form), (text) => { if (current()) say(text); });
        if (!current()) return;
        say("");
        render(data);
      } finally {
        if (current()) go.disabled = false;
      }
    });
  });
}

// Enter submits the list boxes; Shift+Enter adds a line.
for (const box of document.querySelectorAll("textarea[rows='1']")) {
  box.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      box.form.requestSubmit();
    }
  });
}

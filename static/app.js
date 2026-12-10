// SPDX-License-Identifier: AGPL-3.0-or-later
// Website Health Check page. Talks only to this app's own API (/api/v1/...), the same one automation uses.
"use strict";

const $ = (id) => document.getElementById(id);
const APP = "Website Health Check";
const STATUS = {
  good: { label: "Good", icon: "circle-check" },
  warning: { label: "Needs attention", icon: "triangle-exclamation" },
  urgent: { label: "Urgent", icon: "circle-xmark" },
  info: { label: "Good to know", icon: "circle-info" },
  unknown: { label: "Could not check", icon: "circle-minus" },
};
const ORDER = { urgent: 0, warning: 1, unknown: 2, info: 3, good: 4 };

let cfg = { version: "", turnstile_site_key: "", domain_health_url: "https://nonprofittools.org/?tool=dns", help_url: "" };
let turnstileToken = "";
let widgetId = null;
let pendingDomain = null;
let lastReport = null;
let lastError = null;

// ---------- helpers ----------
function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else n.setAttribute(k, v);
  }
  for (const k of kids) if (k != null) n.append(k);
  return n;
}
const icon = (name) => el("i", { class: `fa-solid fa-${name}`, "aria-hidden": "true" });

function toast(msg) {
  const t = el("div", { class: "toast", text: msg });
  $("toasts").append(t);
  setTimeout(() => t.remove(), 3500);
}

async function copyText(text, msg) {
  try {
    await navigator.clipboard.writeText(text);
    toast(msg || "Copied");
  } catch {
    toast("Could not copy. Your browser blocked it.");
  }
}

function pill(status) {
  const s = STATUS[status] || STATUS.unknown;
  return el("span", { class: `pill pill-${status}` }, icon(s.icon), " " + s.label);
}

function humanKey(k) {
  const words = { ip: "IP address", all_ips: "All IP addresses", tls1_0: "TLS 1.0", tls1_1: "TLS 1.1", tls1_2: "TLS 1.2",
    tls1_3: "TLS 1.3", spf: "SPF record", dmarc: "DMARC record", mx: "Mail servers (MX)", asn: "Network (ASN)",
    rdap: "Registry data", url: "URL", ms: "Time (ms)", response_ms: "Response time (ms)", http_chain: "http:// redirects",
    https_chain: "https:// redirects", names: "Certificate names" };
  if (words[k]) return words[k];
  const s = k.replace(/_/g, " ");
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function valueNode(v) {
  if (v === null || v === undefined || v === "") return document.createTextNode("None");
  if (v === true) return document.createTextNode("Yes");
  if (v === false) return document.createTextNode("No");
  if (Array.isArray(v)) {
    if (!v.length) return document.createTextNode("None");
    const ul = el("ul");
    v.slice(0, 30).forEach((item) => ul.append(el("li", {}, typeof item === "object" ? text1(item) : String(item))));
    return ul;
  }
  if (typeof v === "object") {
    const ul = el("ul");
    Object.entries(v).forEach(([k, x]) => ul.append(el("li", {}, `${humanKey(k)}: ${x === null ? "None" : typeof x === "object" ? JSON.stringify(x) : x}`)));
    return ul;
  }
  return document.createTextNode(String(v));
}
function text1(o) {
  if (o.url && o.status !== undefined) return `${o.status || "no answer"}  ${o.url}`;
  if (o.tag && o.url) return `<${o.tag}> ${o.url}`;
  return Object.values(o).join("  ");
}

// ---------- Turnstile ----------
function loadTurnstile() {
  if (!cfg.turnstile_site_key) return;
  window.onTurnstileLoad = () => {
    widgetId = window.turnstile.render("#turnstile", {
      sitekey: cfg.turnstile_site_key,
      appearance: "interaction-only",
      callback: (token) => {
        turnstileToken = token;
        if (pendingDomain) { const d = pendingDomain; pendingDomain = null; scan(d); }
      },
      "expired-callback": () => { turnstileToken = ""; },
      "error-callback": () => { turnstileToken = ""; },
    });
  };
  const s = el("script", { src: "https://challenges.cloudflare.com/turnstile/v0/api.js?onload=onTurnstileLoad&render=explicit", async: "" });
  document.head.append(s);
}
function resetTurnstile() {
  turnstileToken = "";
  if (window.turnstile && widgetId !== null) window.turnstile.reset(widgetId);
}

// ---------- scan ----------
function setBusy(busy) {
  $("scan-btn").disabled = busy;
  $("scan-icon").className = busy ? "fa-solid fa-spinner fa-spin" : "fa-solid fa-magnifying-glass";
  $("scan-label").textContent = busy ? "Checking..." : "Check my website";
  $("progress").hidden = !busy;
}

let currentDomain = "";
// The Hub's Domain Analyzer tab, with the domain passed through (the Hub forwards ?domain= to the tool)
function domainHealthHref() {
  if (!currentDomain) return cfg.domain_health_url;
  const u = new URL(cfg.domain_health_url);
  u.searchParams.set("domain", currentDomain);
  return u.toString();
}
function updateDomainHealthLink(domain) {
  currentDomain = domain;
  $("dh-link").href = domainHealthHref();
}

// Keep ?domain= in the address (this page and, when embedded, the Hub's) so the link can be shared
function shareDomain(domain) {
  const u = new URL(location.href);
  u.searchParams.set("domain", domain);
  history.replaceState(null, "", u);
  document.querySelectorAll('a[data-related]').forEach(a => {
    a.href = 'https://nonprofittools.org/?tool=' + a.dataset.related + '&domain=' + encodeURIComponent(domain);
  });
  if (window.parent !== window) {
    window.parent.postMessage({ type: "nonprofit-tools:domain", domain }, "https://nonprofittools.org");
  }
}

async function scan(domain) {
  $("form-error").hidden = true;
  $("failure").hidden = true;
  if (cfg.turnstile_site_key && !turnstileToken) {
    pendingDomain = domain;  // runs as soon as the quick person check finishes
    setBusy(true);
    $("progress-text").textContent = "Running a quick check that you are a person...";
    return;
  }
  setBusy(true);
  $("progress-text").textContent = "Checking your website. This takes about 20 seconds.";
  const action = "POST /api/v1/scans";
  let res, body;
  try {
    res = await fetch("/api/v1/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain, turnstile_token: turnstileToken }),
    });
    body = await res.json().catch(() => ({}));
  } catch (e) {
    res = { status: 0, headers: new Headers() };
    body = { title: "Network error", detail: "We could not reach the checker. Check your internet connection and try again." };
  } finally {
    setBusy(false);
    resetTurnstile();
  }
  if (res.status === 200) {
    lastError = null;
    showReport(body);
    const url = new URL(location.href);
    url.searchParams.set("domain", body.domain);
    history.replaceState(null, "", url);
    return;
  }
  lastError = {
    status: res.status, title: body.title || "Error", detail: body.detail || "Something went wrong.",
    request_id: body.request_id || (res.headers && res.headers.get("x-request-id")) || "",
    time: body.timestamp || new Date().toISOString(), action, page: location.pathname,
  };
  console.error("[whc] scan failed", lastError);
  if (res.status === 400) {
    $("form-error").textContent = lastError.detail;
    $("form-error").hidden = false;
    $("domain").focus();
    return;
  }
  $("failure-msg").textContent = lastError.detail;
  $("failure").hidden = false;
  $("failure-title").focus();
}

// ---------- results ----------
function headline(report) {
  const c = report.summary.counts;
  if (c.urgent) return `${c.urgent} urgent ${c.urgent === 1 ? "problem needs" : "problems need"} fixing soon${c.warning ? `, and ${c.warning} more ${c.warning === 1 ? "thing needs" : "things need"} attention` : ""}.`;
  if (c.warning) return `Looking good overall. ${c.warning} ${c.warning === 1 ? "thing needs" : "things need"} attention.`;
  return "Great news. Everything we checked looks healthy.";
}

function card(check) {
  const node = el("article", { class: `check s-${check.status}${check.tech_only ? " tech-only" : ""}`, "aria-labelledby": `h-${check.id}` });
  node.append(el("div", { class: "check-head" },
    el("span", { class: "check-icon" }, icon(check.icon)),
    el("h3", { id: `h-${check.id}`, text: check.title }),
    pill(check.status)));
  node.append(el("p", { class: "check-summary", text: check.summary }));
  if (check.status !== "good") node.append(el("p", { class: "check-why", text: check.why }));
  const link = check.fix || (check.status === "good" ? null : check.learn_more);
  if (link) {
    const inHub = link.url === cfg.domain_health_url;  // switch the Hub tab instead of opening a new one
    node.append(el("a", { class: "btn btn-soft", href: inHub ? domainHealthHref() : link.url, target: inHub ? "_top" : "_blank", rel: "noopener" },
      icon(inHub ? "envelope-open-text" : link.url.includes("/contact") ? "life-ring" : "book-open"),
      " " + link.label, inHub ? null : el("span", { class: "sr-only", text: " (opens in a new tab)" })));
  }
  const entries = Object.entries(check.details || {});
  if (entries.length) {
    const dl = el("dl");
    entries.forEach(([k, v]) => dl.append(el("dt", { text: humanKey(k) }), el("dd", {}, valueNode(v))));
    node.append(el("div", { class: "details" }, dl));
  }
  return node;
}

function showReport(report) {
  lastReport = report;
  updateDomainHealthLink(report.registered_domain);
  $("r-domain").textContent = report.domain;
  $("r-headline").textContent = headline(report);
  const when = new Date(report.scanned_at).toLocaleString();
  $("r-meta").textContent = `Checked ${when}${report.cached ? " (from a check a few minutes ago)" : ""}. Took ${(report.duration_ms / 1000).toFixed(1)} seconds.`;
  const counts = $("r-counts");
  counts.replaceChildren();
  for (const s of ["urgent", "warning", "good"]) {
    const n = report.summary.counts[s] || 0;
    if (n) counts.append(el("span", { class: `pill pill-${s}` }, icon(STATUS[s].icon), ` ${n} ${STATUS[s].label.toLowerCase()}`));
  }
  const sorted = [...report.checks].sort((a, b) => ORDER[a.status] - ORDER[b.status]);
  $("cards").replaceChildren(...sorted.map(card));
  $("results").hidden = false;
  $("results-title").focus();
}

function ticketText(report) {
  const c = report.summary.counts;
  const lines = [
    `Website Health Check: ${report.domain}`,
    `Checked: ${report.scanned_at} (tool v${report.tool_version})`,
    `Overall: ${STATUS[report.summary.overall].label} (${c.urgent || 0} urgent, ${c.warning || 0} need attention, ${c.good || 0} good)`,
    "",
  ];
  const tech = document.body.classList.contains("tech");
  for (const ch of [...report.checks].sort((a, b) => ORDER[a.status] - ORDER[b.status])) {
    if (ch.tech_only && !tech) continue;
    lines.push(`[${STATUS[ch.status].label.toUpperCase()}] ${ch.title}: ${ch.summary}`);
    if (ch.fix) lines.push(`  Fix: ${ch.fix.url}`);
    if (tech) {
      for (const [k, v] of Object.entries(ch.details || {})) {
        const val = Array.isArray(v) ? v.map((x) => (typeof x === "object" ? text1(x) : x)).join("; ") : typeof v === "object" && v ? JSON.stringify(v) : v;
        lines.push(`    ${humanKey(k)}: ${val === "" || val === null ? "None" : val}`);
      }
    }
  }
  lines.push("", `Email and domain health: ${report.links.domain_health}`, `Free help from Good Heart Tech: ${report.links.help}`);
  return lines.join("\n");
}

function errorText(e) {
  return [
    `I'm troubleshooting an error in ${APP} v${cfg.version || "?"}. Please help me find the cause and a fix.`,
    `Request ID: ${e.request_id || "none"}`,
    `Time (UTC): ${e.time}`,
    `Page: ${e.page}   Action: ${e.action}`,
    `Status: ${e.status}   Error: ${e.title}`,
    `Detail: ${e.detail}`,
    `Browser: ${navigator.userAgent}`,
  ].join("\n");
}

// ---------- wire up ----------
function setTech(on) {
  document.body.classList.toggle("tech", on);
  $("tech-toggle").checked = on;
  try { localStorage.setItem("whc-tech", on ? "1" : "0"); } catch { /* private mode */ }
}

$("scan-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const d = $("domain").value.trim();
  if (!d) {
    $("form-error").textContent = "Please enter your website address, like yournonprofit.org.";
    $("form-error").hidden = false;
    return;
  }
  const host = d.replace(/^https?:\/\//i, "").split("/")[0];
  updateDomainHealthLink(host);
  shareDomain(host);
  scan(d);
});
$("tech-toggle").addEventListener("change", (e) => setTech(e.target.checked));
$("copy-ticket").addEventListener("click", () => lastReport && copyText(ticketText(lastReport), "Copied. Paste it into your ticket or email."));
$("print").addEventListener("click", () => window.print());
$("download").addEventListener("click", () => {
  if (!lastReport) return;
  const blob = new Blob([JSON.stringify(lastReport, null, 2)], { type: "application/json" });
  const a = el("a", { href: URL.createObjectURL(blob), download: `website-health-${lastReport.domain}.json` });
  a.click();
  URL.revokeObjectURL(a.href);
});
$("failure-copy").addEventListener("click", () => lastError && copyText(errorText(lastError), "Details copied"));
$("ght-year").textContent = new Date().getFullYear();

(async function init() {
  try { setTech(localStorage.getItem("whc-tech") === "1"); } catch { /* private mode */ }
  try {
    cfg = { ...cfg, ...(await (await fetch("/api/v1/config")).json()) };
  } catch { /* defaults are fine */ }
  loadTurnstile();
  const fromUrl = new URLSearchParams(location.search).get("domain");
  if (fromUrl) {
    $("domain").value = fromUrl;
    updateDomainHealthLink(fromUrl.replace(/^https?:\/\//i, "").split("/")[0]);
    scan(fromUrl);
  }
})();

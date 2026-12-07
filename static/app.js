"use strict";
/* Immigration Submission Portal: single-page client.
 * Security notes: every piece of server data is inserted with textContent (never innerHTML);
 * tokens live in HttpOnly cookies and are invisible to this script; only a CSRF value is held in memory. */

const root = document.getElementById("app");
const toasts = document.getElementById("toasts");
const state = { csrf: null, user: null, unread: 0 };

/* ------------------------------------------------------------------ helpers */
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k === "value") el.value = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v === true) el.setAttribute(k, "");
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const go = (hash) => { if (location.hash === hash) route(); else location.hash = hash; };
const fmtDate = (iso) => iso ? new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "";
const fmtDay = (iso) => iso ? new Date(iso + (iso.length === 10 ? "T00:00:00" : "")).toLocaleDateString([], { dateStyle: "long" }) : "";

function toast(message, kind = "") {
  const t = h("div", { class: "toast " + kind, text: message });
  while (toasts.children.length >= 2) toasts.firstChild.remove();
  toasts.append(t);
  setTimeout(() => t.remove(), 3500);
}

function deviceName(ua) {
  if (!ua) return "Unknown device";
  const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad|iOS/.test(ua) ? "iOS"
    : /Mac OS X/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  const br = /Edg\//.test(ua) ? "Edge" : /OPR\/|Opera/.test(ua) ? "Opera" : /Firefox\//.test(ua) ? "Firefox"
    : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : /curl|python|httpx|requests/i.test(ua) ? "Script/CLI" : "";
  return [br, os].filter(Boolean).join(" on ") || ua.slice(0, 40);
}

/* ---------------------------------------------------------------------- API */
class ApiError extends Error {
  constructor(status, detail) { super(errText(detail)); this.status = status; this.detail = detail; }
}
function errText(d) {
  if (typeof d === "string") return d;
  if (d && Array.isArray(d.fields)) return d.fields.map((f) => f.message).join(" ");
  if (d && Array.isArray(d.password)) return d.password.join(" ");
  if (d && Array.isArray(d.missing)) return "Still missing: " + d.missing.map((m) => m.replace("document:", "document ")).join(", ");
  return "Something went wrong.";
}
function send(method, path, body) {
  const headers = { Accept: "application/json", "X-Requested-With": "portal" };
  if (state.csrf) headers["X-CSRF-Token"] = state.csrf;
  let payload;
  if (body instanceof FormData) payload = body;
  else if (body !== undefined) { headers["Content-Type"] = "application/json"; payload = JSON.stringify(body); }
  return fetch(path, { method, headers, body: payload, credentials: "same-origin", cache: "no-store" });
}
let refreshing = null;
function refreshSession() {
  if (!refreshing) {
    refreshing = (async () => {
      try {
        const r = await send("POST", "/api/auth/refresh");
        if (!r.ok) return false;
        const d = await r.json();
        state.csrf = d.csrf; state.user = d.user;
        return true;
      } catch { return false; } finally { setTimeout(() => { refreshing = null; }, 0); }
    })();
  }
  return refreshing;
}
async function api(method, path, body, opts = {}) {
  let r = await send(method, path, body);
  if (r.status === 401 && !path.startsWith("/api/auth/login") && !path.startsWith("/api/auth/register")) {
    if (await refreshSession()) r = await send(method, path, body);
  }
  if (r.ok && opts.blob) return r.blob();
  let data = null;
  try { data = await r.json(); } catch { /* empty body */ }
  if (!r.ok) {
    if (r.status === 401 && state.user && path !== "/api/auth/me") {
      state.user = null; state.csrf = null;
      toast("Your session ended. Please sign in again.", "error");
      go("#/login");
    }
    throw new ApiError(r.status, data ? data.detail : r.statusText);
  }
  return data;
}

/* ------------------------------------------------------------ UI building blocks */
function busy(button, fn) {
  return async (event) => {
    if (event) event.preventDefault();
    const label = button.textContent;
    button.disabled = true;
    button.replaceChildren(h("span", { class: "spinner" }), " ", label);
    try { await fn(); } finally { button.disabled = false; button.textContent = label; }
  };
}
function field(spec, value) {
  const id = "f_" + spec.name;
  let input;
  if (spec.type === "select") {
    input = h("select", { id, name: spec.name }, spec.options.map(([v, l]) => h("option", { value: v, selected: String(value) === v, text: l })));
  } else if (spec.type === "textarea") {
    input = h("textarea", { id, name: spec.name, maxlength: spec.max || 1000, value: value ?? "" });
  } else {
    input = h("input", { id, name: spec.name, type: spec.type || "text", autocomplete: spec.auto || "off", maxlength: spec.max,
      min: spec.min, max: spec.maxv, value: value ?? "" });
  }
  const wrap = h("div", { class: "field" + (spec.wide ? " wide" : "") },
    h("label", { for: id, text: spec.label + (spec.optional ? " (optional)" : "") }), input,
    spec.hint ? h("div", { class: "hint", text: spec.hint }) : null, h("div", { class: "err", hidden: true }));
  return wrap;
}
function showFieldErrors(form, fields) {
  form.querySelectorAll(".field").forEach((f) => { f.classList.remove("invalid"); f.querySelector(".err").hidden = true; });
  let first = null;
  for (const { field: name, message } of fields || []) {
    const input = form.querySelector(`[name="${CSS.escape(name)}"]`);
    if (!input) continue;
    const wrap = input.closest(".field");
    wrap.classList.add("invalid");
    const err = wrap.querySelector(".err");
    err.textContent = message; err.hidden = false;
    first = first || input;
  }
  if (first) first.focus();
  return Boolean(first);
}
function notice(text, kind = "") { return h("div", { class: "notice " + kind, role: kind === "error" ? "alert" : null, text }); }
function chip(text, kind = "") { return h("span", { class: "chip " + kind, text }); }

/* ------------------------------------------------------------------- layout */
function shell(active, ...content) {
  const role = state.user.role;
  const link = (hash, label, key, extra) => h("a", { href: hash, class: active === key ? "active" : "", "aria-current": active === key ? "page" : null }, label, extra);
  const bell = h("span", { class: "badge", id: "unread", hidden: !state.unread, text: String(state.unread) });
  const nav = h("nav", { class: "nav", "aria-label": "Main" },
    link("#/dashboard", "Dashboard", "dashboard"),
    link("#/alerts", "Security alerts", "alerts", bell),
    role === "reviewer" ? link("#/staff", "Review queue", "staff") : null,
    role === "admin" ? link("#/admin", "Administration", "admin") : null,
    link("#/account", "Account", "account"),
    h("button", { type: "button", onclick: logout }, "Sign out"));
  root.replaceChildren(
    h("header", { class: "topbar" }, h("div", { class: "topbar-in" },
      h("a", { class: "brand", href: "#/dashboard" }, h("span", { class: "brand-mark", "aria-hidden": "true", text: "✦" }), "Immigration Portal"), nav)),
    h("main", { id: "main", tabindex: "-1" }, ...content));
  document.getElementById("main").focus({ preventScroll: true });
}
function authLayout(...content) {
  root.replaceChildren(h("div", { class: "center-wrap" }, h("div", { class: "auth-card stack" },
    h("div", { class: "row" }, h("span", { class: "brand-mark brand", "aria-hidden": "true", text: "✦" }), h("strong", { text: "Immigration Submission Portal" })),
    ...content)));
}
async function refreshUnread() {
  try {
    const d = await api("GET", "/api/account/alerts");
    state.unread = d.unread;
    const b = document.getElementById("unread");
    if (b) { b.textContent = String(d.unread); b.hidden = !d.unread; }
  } catch { /* ignore */ }
}
async function logout() {
  try { await send("POST", "/api/auth/logout"); } catch { /* ignore */ }
  state.user = null; state.csrf = null;
  go("#/login");
}

/* -------------------------------------------------------------- auth views */
function codeInput(extra = {}) {
  return h("input", { id: "code", name: "code", class: "code", inputmode: "numeric", pattern: "[0-9]{6}", maxlength: 6,
    autocomplete: "one-time-code", required: true, "aria-label": "6-digit code", ...extra });
}
function viewLogin() {
  const msg = h("div", { "aria-live": "assertive" });
  const email = h("input", { id: "email", type: "email", name: "email", autocomplete: "username", required: true });
  const pass = h("input", { id: "password", type: "password", name: "password", autocomplete: "current-password", required: true });
  const submit = h("button", { class: "btn block", type: "submit" }, "Continue");
  const form = h("form", { class: "stack", novalidate: true },
    h("div", { class: "field" }, h("label", { for: "email" }, "E-mail"), email),
    h("div", { class: "field" }, h("label", { for: "password" }, "Password"), pass), submit);
  form.addEventListener("submit", busy(submit, async () => {
    msg.replaceChildren();
    try {
      const d = await api("POST", "/api/auth/login", { email: email.value.trim(), password: pass.value });
      pass.value = "";
      viewCode(d.challenge_id, email.value.trim());
    } catch (e) { msg.replaceChildren(notice(e.message, "error")); }
  }));
  authLayout(h("div", { class: "card stack" }, h("h1", { text: "Sign in" }),
    h("p", { class: "muted", text: "After your password we e-mail you a one-time code." }), msg, form,
    h("p", { class: "small" }, "No account yet? ", h("a", { href: "#/register" }, "Create one"))));
  email.focus();
}
function viewCode(challengeId, email) {
  const msg = h("div", { "aria-live": "assertive" });
  const code = codeInput();
  const submit = h("button", { class: "btn block", type: "submit" }, "Sign in");
  const form = h("form", { class: "stack" }, h("div", { class: "field" }, h("label", { for: "code" }, "Code from your e-mail"), code), submit);
  form.addEventListener("submit", busy(submit, async () => {
    msg.replaceChildren();
    try {
      const d = await api("POST", "/api/auth/login/verify", { challenge_id: challengeId, code: code.value.trim() });
      state.csrf = d.csrf; state.user = d.user;
      go("#/dashboard");
    } catch (e) { msg.replaceChildren(notice(e.message, "error")); code.value = ""; code.focus(); }
  }));
  authLayout(h("div", { class: "card stack" }, h("h1", { text: "Check your e-mail" }),
    h("p", { class: "muted", text: `We sent a 6-digit code to ${email}. It expires in 5 minutes.` }), msg, form,
    h("p", { class: "small" }, h("a", { href: "#/login" }, "Start again"))));
  code.focus();
}
function viewRegister() {
  const msg = h("div", { "aria-live": "assertive" });
  const name = h("input", { id: "name", name: "full_name", autocomplete: "name", required: true, maxlength: 80 });
  const email = h("input", { id: "email", type: "email", name: "email", autocomplete: "email", required: true });
  const submit = h("button", { class: "btn block", type: "submit" }, "Send me a code");
  const form = h("form", { class: "stack", novalidate: true },
    h("div", { class: "field" }, h("label", { for: "name" }, "Full name"), name),
    h("div", { class: "field" }, h("label", { for: "email" }, "E-mail"), email), submit);
  form.addEventListener("submit", busy(submit, async () => {
    msg.replaceChildren();
    try {
      await api("POST", "/api/auth/register/start", { email: email.value.trim(), full_name: name.value.trim() });
      viewRegisterFinish(email.value.trim());
    } catch (e) { msg.replaceChildren(notice(e.message, "error")); }
  }));
  authLayout(h("div", { class: "card stack" }, h("h1", { text: "Create your account" }),
    h("p", { class: "muted", text: "We first verify that you own the e-mail address." }), msg, form,
    h("p", { class: "small" }, "Already registered? ", h("a", { href: "#/login" }, "Sign in"))));
  name.focus();
}
function viewRegisterFinish(email) {
  const msg = h("div", { "aria-live": "assertive" });
  const code = codeInput();
  const pass = h("input", { id: "password", type: "password", name: "password", autocomplete: "new-password", required: true, maxlength: 128 });
  const submit = h("button", { class: "btn block", type: "submit" }, "Create account");
  const form = h("form", { class: "stack" },
    h("div", { class: "field" }, h("label", { for: "code" }, "Code from your e-mail"), code),
    h("div", { class: "field" }, h("label", { for: "password" }, "Choose a password"), pass,
      h("div", { class: "hint", text: "At least 12 characters, mixing three of: lowercase, uppercase, digits, symbols. A passphrase works well." })), submit);
  form.addEventListener("submit", busy(submit, async () => {
    msg.replaceChildren();
    try {
      await api("POST", "/api/auth/register/complete", { email, code: code.value.trim(), password: pass.value });
      toast("Account created. You can sign in now.");
      go("#/login");
    } catch (e) { msg.replaceChildren(notice(e.message, "error")); }
  }));
  authLayout(h("div", { class: "card stack" }, h("h1", { text: "Verify and set a password" }),
    h("p", { class: "muted", text: `If ${email} can be registered, a code is on its way.` }), msg, form));
  code.focus();
}

/* ---------------------------------------------------------------- dashboard */
async function viewDashboard() {
  shell("dashboard", h("h1", { text: `Hello, ${state.user.full_name.split(" ")[0]}` }), h("p", { class: "muted", text: "Loading…" }));
  const [types, alerts] = await Promise.all([api("GET", "/api/submissions/types"), api("GET", "/api/account/alerts")]);
  state.unread = alerts.unread;
  const urgent = alerts.items.filter((a) => !a.read && ["high", "critical"].includes(a.severity));
  const cards = types.map((t) => {
    const status = t.status === "submitted" ? chip("Submitted", "ok") : t.status === "draft" ? chip("In progress", "warn")
      : t.open ? chip("Open") : chip("Closed", "high");
    const action = t.submission_id ? h("a", { class: "btn small", href: `#/submission/${t.submission_id}` }, t.status === "submitted" ? "View" : "Continue")
      : t.open ? h("a", { class: "btn small", href: `#/open/${t.code}` }, "Start") : h("span", { class: "muted small", text: "Not accepting submissions" });
    return h("article", { class: "card stack" },
      h("div", { class: "row between" }, h("h3", { text: t.title }), status),
      h("p", { class: "muted small", text: t.description }),
      t.reference ? h("p", { class: "small" }, "Reference: ", h("span", { class: "mono", text: t.reference })) : null,
      t.deadline ? h("p", { class: "small muted", text: `Deadline: ${fmtDay(t.deadline)}` }) : null, action);
  });
  shell("dashboard",
    h("h1", { text: `Hello, ${state.user.full_name.split(" ")[0]}` }),
    h("p", { class: "muted", text: "Pick a submission to open. You will confirm your password and an e-mailed code first." }),
    urgent.length ? h("div", { class: "notice error", role: "alert" }, h("strong", { text: `${urgent.length} security alert${urgent.length > 1 ? "s" : ""} need your attention. ` }),
      h("a", { href: "#/alerts" }, "Review them")) : null,
    h("h2", { text: "Submissions" }), h("div", { class: "grid" }, cards));
}

/* ------------------------------------------------------- step-up gate + wizard */
function stepUpGate(typeCode, title, onUnlocked) {
  const msg = h("div", { "aria-live": "assertive" });
  const pass = h("input", { id: "su_pass", type: "password", autocomplete: "current-password", required: true });
  const box = h("div", { class: "card stack" });
  const submit = h("button", { class: "btn", type: "submit" }, "Send me a code");
  const passForm = h("form", { class: "stack" },
    h("div", { class: "field" }, h("label", { for: "su_email" }, "E-mail"),
      h("input", { id: "su_email", type: "email", value: state.user.email, readonly: true, autocomplete: "username" })),
    h("div", { class: "field" }, h("label", { for: "su_pass" }, "Password"), pass), submit);
  passForm.addEventListener("submit", busy(submit, async () => {
    msg.replaceChildren();
    try {
      const d = await api("POST", "/api/submissions/start", { type_code: typeCode, email: state.user.email, password: pass.value });
      pass.value = "";
      askCode(d.submission_id, d.challenge_id);
    } catch (e) { msg.replaceChildren(notice(e.message, "error")); }
  }));
  function askCode(sid, challengeId) {
    const code = codeInput();
    const verify = h("button", { class: "btn", type: "submit" }, "Open submission");
    const f = h("form", { class: "stack" }, h("div", { class: "field" }, h("label", { for: "code" }, "Code from your e-mail"), code), verify);
    f.addEventListener("submit", busy(verify, async () => {
      msg.replaceChildren();
      try {
        const summary = await api("POST", `/api/submissions/${sid}/verify`, { challenge_id: challengeId, code: code.value.trim() });
        onUnlocked(summary);
      } catch (e) { msg.replaceChildren(notice(e.message, "error")); code.value = ""; code.focus(); }
    }));
    box.replaceChildren(h("h2", { text: "Enter your code" }), h("p", { class: "muted", text: "We e-mailed you a code for this submission." }), msg, f);
    code.focus();
  }
  box.append(h("h2", { text: title }),
    h("p", { class: "muted", text: "To protect your personal data, confirm your password. We will then e-mail you a one-time code." }), msg, passForm);
  return box;
}
async function viewOpen(typeCode) {
  const types = await api("GET", "/api/submissions/types");
  const t = types.find((x) => x.code === typeCode);
  if (!t) return go("#/dashboard");
  if (t.submission_id) return go(`#/submission/${t.submission_id}`);
  shell("dashboard", h("p", {}, h("a", { href: "#/dashboard" }, "← Dashboard")),
    stepUpGate(typeCode, `Open: ${t.title}`, (summary) => go(`#/submission/${summary.id}`)));
}

const PERSONAL_FIELDS = [
  { name: "given_name", label: "Given name", auto: "given-name", max: 80 }, { name: "family_name", label: "Family name", auto: "family-name", max: 80 },
  { name: "date_of_birth", label: "Date of birth", type: "date", auto: "bday" }, { name: "nationality", label: "Nationality", max: 80 },
  { name: "passport_number", label: "Passport number", max: 12, hint: "6–12 letters or digits" }, { name: "passport_expiry", label: "Passport expiry date", type: "date", hint: "Must still be valid" },
  { name: "phone", label: "Phone", type: "tel", auto: "tel", max: 20, hint: "e.g. +213 555 12 34 56" }, { name: "country", label: "Country of residence", max: 80, auto: "country-name" },
  { name: "address_line", label: "Address", wide: true, max: 200, auto: "street-address" }, { name: "city", label: "City", max: 80, auto: "address-level2" },
  { name: "postal_code", label: "Postal code", optional: true, max: 12, auto: "postal-code" },
];
const EDU_FIELDS = [
  { name: "highest_level", label: "Highest level completed", type: "select", options: [["secondary", "Secondary school"], ["vocational", "Vocational"], ["bachelor", "Bachelor"], ["master", "Master"], ["doctorate", "Doctorate"]] },
  { name: "graduated", label: "Graduated?", type: "select", options: [["true", "Yes"], ["false", "Not yet"]] },
  { name: "institution", label: "Institution", wide: true, max: 120 }, { name: "field_of_study", label: "Field of study", max: 80 },
  { name: "start_year", label: "Start year", type: "number", min: 1970, maxv: 2100 }, { name: "end_year", label: "End year", type: "number", min: 1970, maxv: 2100 },
  { name: "statement", label: "Why do you want to study abroad?", type: "textarea", wide: true, optional: true, max: 1000,
    hint: "Plain words only. Text that tries to give instructions to our review system is rejected and reported." },
];
const DOC_KINDS = [
  { kind: "passport_scan", label: "Passport scan", required: true, accept: ".pdf,.jpg,.jpeg,.png" },
  { kind: "diploma", label: "Diploma or enrolment certificate", required: true, accept: ".pdf,.jpg,.jpeg,.png" },
  { kind: "photo", label: "Passport-style photo", required: true, accept: ".jpg,.jpeg,.png" },
  { kind: "proof_of_funds", label: "Proof of funds", required: false, accept: ".pdf,.jpg,.jpeg,.png" },
];
const fmtSize = (n) => n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB";

async function viewSubmission(sid, tab = "personal") {
  shell("dashboard", h("p", { class: "muted", text: "Loading…" }));
  let sub = await api("GET", `/api/submissions/${sid}`);
  if (!sub.unlocked) {
    shell("dashboard", h("p", {}, h("a", { href: "#/dashboard" }, "← Dashboard")),
      stepUpGate(sub.type_code, `Open: ${sub.title}`, () => viewSubmission(sid, tab)));
    return;
  }
  const draft = sub.status === "draft";
  const tabs = [["personal", "1 · Personal"], ["education", "2 · Education"], ["documents", "3 · Documents"], ["review", draft ? "Review & submit" : "Summary"]];
  const done = { personal: sub.stages.personal, education: sub.stages.education,
    documents: sub.required_documents.every((k) => sub.documents.some((d) => d.kind === k)), review: !draft };
  const body = h("div", {});
  const steps = h("ul", { class: "steps" }, tabs.map(([key, label]) =>
    h("li", {}, h("button", { type: "button", class: (key === tab ? "current " : "") + (done[key] ? "done" : ""), onclick: () => viewSubmission(sid, key) }, label))));
  shell("dashboard", h("p", {}, h("a", { href: "#/dashboard" }, "← Dashboard")),
    h("div", { class: "row between" }, h("h1", { text: sub.title }), draft ? chip("Draft", "warn") : chip("Submitted " + sub.reference, "ok")), steps, body);
  const reload = async () => viewSubmission(sid, tab);
  const stageErr = (e) => { if (e.status === 403 && e.detail === "step_up_required") { toast("Access expired. Please confirm again.", "error"); viewSubmission(sid, tab); return true; } return false; };

  if (tab === "personal" || tab === "education") {
    const specs = tab === "personal" ? PERSONAL_FIELDS : EDU_FIELDS;
    let existing = {};
    try { existing = (await api("GET", `/api/submissions/${sid}/stages/${tab}`)).data || {}; } catch (e) { if (stageErr(e)) return; }
    const msg = h("div", { "aria-live": "assertive" });
    const grid = h("div", { class: "form-grid" }, specs.map((s) => field(s, existing[s.name] !== undefined ? String(existing[s.name]) : (s.type === "select" ? undefined : ""))));
    if (!draft) grid.querySelectorAll("input,select,textarea").forEach((el) => { el.disabled = true; });
    const save = h("button", { class: "btn", type: "submit", hidden: !draft }, tab === "personal" ? "Save and continue" : "Save and continue");
    const form = h("form", { class: "stack", novalidate: true }, grid, msg, save);
    form.addEventListener("submit", busy(save, async () => {
      msg.replaceChildren(); showFieldErrors(form, []);
      const data = {};
      for (const s of specs) {
        const raw = form.elements[s.name].value.trim();
        if (raw === "" && s.optional) continue;
        data[s.name] = s.type === "number" ? (raw === "" ? null : parseInt(raw, 10)) : s.name === "graduated" ? raw === "true" : raw;
      }
      try {
        await api("PUT", `/api/submissions/${sid}/stages/${tab}`, data);
        toast("Saved.");
        viewSubmission(sid, tab === "personal" ? "education" : "documents");
      } catch (e) {
        if (stageErr(e)) return;
        const fields = e.detail && e.detail.fields;
        if (!showFieldErrors(form, fields)) msg.replaceChildren(notice(e.message, "error"));
        else msg.replaceChildren(notice("Please fix the highlighted fields.", "error"));
      }
    }));
    body.append(h("div", { class: "card stack" }, h("h2", { text: tab === "personal" ? "Personal information" : "Education" }),
      h("p", { class: "muted small", text: "Everything you enter is encrypted before it is stored." }), form));
  }

  if (tab === "documents") {
    const rows = DOC_KINDS.map((d) => {
      const have = sub.documents.find((x) => x.kind === d.kind);
      const input = h("input", { type: "file", accept: d.accept, id: "file_" + d.kind, hidden: true });
      const status = have ? h("span", { class: "muted small", text: `${have.mime.split("/")[1].toUpperCase()} · ${fmtSize(have.size)} · ${fmtDate(have.uploaded_at)}` })
        : h("span", { class: "muted small", text: d.required ? "Required" : "Optional" });
      const pick = h("button", { type: "button", class: "btn small secondary", hidden: !draft, onclick: () => input.click() }, have ? "Replace" : "Upload");
      input.addEventListener("change", async () => {
        const file = input.files[0];
        if (!file) return;
        pick.disabled = true;
        const fd = new FormData(); fd.append("file", file);
        try { await api("POST", `/api/submissions/${sid}/documents/${d.kind}`, fd); toast(`${d.label} uploaded and encrypted.`); reload(); }
        catch (e) { if (!stageErr(e)) toast(e.message, "error"); pick.disabled = false; }
        input.value = "";
      });
      const exp = h("button", { type: "button", class: "btn small secondary", hidden: !have, onclick: () => exportDialog(sid, d) }, "Download (encrypted)");
      const del = h("button", { type: "button", class: "btn small secondary", hidden: !(have && draft), onclick: async () => {
        try { await api("DELETE", `/api/submissions/${sid}/documents/${d.kind}`); reload(); } catch (e) { if (!stageErr(e)) toast(e.message, "error"); }
      } }, "Remove");
      return h("div", { class: "doc-row" }, h("div", { class: "grow" }, h("strong", { text: d.label }), h("br"), status), input, pick, exp, del);
    });
    body.append(h("div", { class: "card" }, h("h2", { text: "Documents" }),
      h("p", { class: "muted small", text: "PDF, JPEG or PNG, up to 5 MB each. Files are encrypted on our server. Downloads are protected by a passphrase that you choose." }), rows));
  }

  if (tab === "review") {
    const pct = Math.round(100 * [done.personal, done.education, done.documents].filter(Boolean).length / 3);
    const bar = h("span", {}); bar.style.width = pct + "%";
    const msg = h("div", { "aria-live": "assertive" });
    const ready = done.personal && done.education && done.documents;
    const card = h("div", { class: "card stack" }, h("h2", { text: draft ? "Review & submit" : "Your submission" }));
    if (draft) {
      const submit = h("button", { class: "btn", type: "button", disabled: !ready }, "Submit");
      submit.addEventListener("click", busy(submit, async () => {
        msg.replaceChildren();
        try { const r = await api("POST", `/api/submissions/${sid}/submit`); renderDone(r); }
        catch (e) { if (!stageErr(e)) msg.replaceChildren(notice(e.message, "error")); }
      }));
      card.append(h("div", { class: "bar", role: "progressbar", "aria-valuenow": pct, "aria-valuemin": 0, "aria-valuemax": 100 }, bar),
        h("ul", {}, [["Personal information", done.personal], ["Education", done.education], ["Required documents", done.documents]].map(([l, ok]) =>
          h("li", {}, (ok ? "✓ " : "○ ") + l))),
        notice("Once submitted, your file is locked. We will e-mail you a confirmation with your reference number and schedule a follow-up notice."), msg, submit);
    } else {
      card.append(h("dl", { class: "kv" }, h("dt", { text: "Reference" }), h("dd", { class: "mono", text: sub.reference }),
        h("dt", { text: "Submitted" }), h("dd", { text: fmtDate(sub.submitted_at) }), h("dt", { text: "Status" }), h("dd", { text: "In review" })),
        notice("A confirmation was e-mailed to you. A follow-up notice will be sent later; nothing is required from you right now.", "ok"));
    }
    body.append(card);
    function renderDone(r) {
      card.replaceChildren(h("h2", { text: "Submission registered" }),
        notice(`Your reference is ${r.reference}. We e-mailed a confirmation, and a follow-up notice will reach you around ${fmtDay(r.follow_up_on)}.`, "ok"),
        h("a", { class: "btn", href: "#/dashboard" }, "Back to dashboard"));
    }
  }
}
function exportDialog(sid, d) {
  const msg = h("div", {});
  const pass = h("input", { type: "password", id: "pp", autocomplete: "new-password", minlength: 12, maxlength: 128, required: true });
  const go_ = h("button", { class: "btn", type: "submit" }, "Download");
  const form = h("form", { class: "stack" },
    h("div", { class: "field" }, h("label", { for: "pp" }, "Passphrase for this file (12+ characters)"), pass,
      h("div", { class: "hint", text: "The file is encrypted with this passphrase. We do not keep it: you need it to open the file with tools/decrypt_export.py." })), msg, go_);
  const overlay = h("div", { class: "card stack", role: "dialog", "aria-label": "Protect download" }, h("h3", { text: `Download: ${d.label}` }), form,
    h("button", { type: "button", class: "btn small secondary", onclick: () => overlay.remove() }, "Cancel"));
  form.addEventListener("submit", busy(go_, async () => {
    msg.replaceChildren();
    try {
      const blob = await api("POST", `/api/submissions/${sid}/documents/${d.kind}/export`, { passphrase: pass.value }, { blob: true });
      const url = URL.createObjectURL(blob);
      const a = h("a", { href: url, download: `${d.kind}.immenc` }); document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
      overlay.remove(); toast("Encrypted file downloaded.");
    } catch (e) { msg.replaceChildren(notice(e.message, "error")); }
  }));
  document.getElementById("main").prepend(overlay);
  pass.focus();
}

/* ------------------------------------------------------------------- alerts */
const ALERT_TEXT = {
  login_success: ["Signed in", "A sign-in to your account completed."], login_failed: ["Failed sign-in attempt", "Someone used a wrong password for your account."],
  account_locked: ["Account locked", "Too many wrong passwords. The account was locked for 15 minutes."], otp_failed: ["Wrong e-mail code entered", "A code check failed."],
  otp_lockout: ["E-mail code blocked", "Too many wrong codes. That code was cancelled."], new_device_login: ["New device signed in", "A browser or device we had not seen before signed in."],
  session_hijack_suspected: ["Possible session theft blocked", "A request used your session from a different browser or network. The session was ended."],
  refresh_token_reuse: ["Stolen session token detected", "An old session token was replayed. The session was ended."], csrf_failed: ["Forged request blocked", "A request without a valid security token was refused."],
  idor_attempt: ["Access to another person's file blocked", "Someone tried to open a submission that is not theirs."], forbidden_role: ["Restricted page blocked", "Your account tried to open a staff-only area."],
  prompt_injection_blocked: ["Instruction-like text blocked", "A form field contained text aimed at our automated review. It was not saved."],
  prompt_injection_suspected: ["Suspicious text flagged", "A form field looked unusual and was flagged for manual review."],
  staff_access: ["Staff opened your submission", "A case officer opened your submission for review."], password_changed: ["Password changed", "Your password was changed and other sessions were signed out."],
  document_exported: ["Document downloaded", "An encrypted copy of one of your documents was downloaded."], submission_registered: ["Submission registered", "Your submission was registered."],
  upload_rejected: ["Upload rejected", "A file was refused (wrong type, too large, or unsafe)."], account_created: ["Account created", "Your account was verified."],
  registration_attempt_existing: ["Someone tried to register your e-mail", "A registration was attempted with your address."], rate_limited: ["Too many requests", "Requests were slowed down."],
  jwt_invalid: ["Invalid session token", "A request carried a damaged or forged token."],
};
async function viewAlerts() {
  shell("alerts", h("h1", { text: "Security alerts" }), h("p", { class: "muted", text: "Loading…" }));
  const d = await api("GET", "/api/account/alerts");
  state.unread = d.unread;
  const mark = h("button", { class: "btn small secondary", type: "button", hidden: !d.unread, onclick: async () => { await api("POST", "/api/account/alerts/read", {}); viewAlerts(); } }, "Mark all as read");
  const items = d.items.map((a) => {
    const [title, text] = ALERT_TEXT[a.type] || [a.type, ""];
    const extra = [];
    if (a.type === "staff_access") extra.push(`Reason given: ${a.detail.reason}`);
    if (a.detail.reference && a.type !== "staff_access") extra.push(`Reference ${a.detail.reference}`);
    if (a.detail.original_ip) extra.push(`Session was opened from ${a.detail.original_ip}`);
    return h("div", { class: "alert-item" + (a.read ? "" : " unread") },
      h("span", { class: "dot " + a.severity, "aria-hidden": "true" }),
      h("div", {}, h("div", { class: "alert-title" }, title, " ", chip(a.severity, a.severity === "info" ? "" : a.severity === "warning" ? "warn" : a.severity)),
        h("div", { class: "muted small", text: text }), extra.map((x) => h("div", { class: "small", text: x })),
        h("div", { class: "small muted" }, a.ip ? `Source ${a.ip}` : "Source: staff action", a.user_agent ? ` · ${deviceName(a.user_agent)}` : "")),
      h("time", { class: "small muted", datetime: a.created_at, text: fmtDate(a.created_at) }));
  });
  shell("alerts", h("div", { class: "row between" }, h("h1", { text: "Security alerts" }), mark),
    h("p", { class: "muted", text: "Events on your account, with where they came from. If something looks wrong, change your password and end other sessions in Account." }),
    h("div", { class: "card" }, items.length ? items : h("p", { class: "muted", text: "Nothing to report yet." })));
}

/* ------------------------------------------------------------------ account */
async function viewAccount() {
  shell("account", h("h1", { text: "Account" }), h("p", { class: "muted", text: "Loading…" }));
  const sessions = await api("GET", "/api/account/sessions");
  const pmsg = h("div", {}), nmsg = h("div", {});
  const name = h("input", { id: "pn", value: state.user.full_name, maxlength: 80, autocomplete: "name" });
  const nsave = h("button", { class: "btn", type: "submit" }, "Save name");
  const nform = h("form", { class: "stack" }, h("div", { class: "field" }, h("label", { for: "pn" }, "Full name"), name), nmsg, nsave);
  nform.addEventListener("submit", busy(nsave, async () => {
    nmsg.replaceChildren();
    try { const r = await api("PATCH", "/api/account/profile", { full_name: name.value.trim() }); state.user.full_name = r.full_name; nmsg.replaceChildren(notice("Saved.", "ok")); }
    catch (e) { nmsg.replaceChildren(notice(e.message, "error")); }
  }));
  const cur = h("input", { id: "cp", type: "password", autocomplete: "current-password", required: true });
  const nw = h("input", { id: "np", type: "password", autocomplete: "new-password", required: true, maxlength: 128 });
  const psave = h("button", { class: "btn", type: "submit" }, "Change password");
  const pform = h("form", { class: "stack" }, h("div", { class: "field" }, h("label", { for: "cp" }, "Current password"), cur),
    h("div", { class: "field" }, h("label", { for: "np" }, "New password"), nw), pmsg, psave);
  pform.addEventListener("submit", busy(psave, async () => {
    pmsg.replaceChildren();
    try { await api("POST", "/api/account/password", { current_password: cur.value, new_password: nw.value }); cur.value = ""; nw.value = ""; pmsg.replaceChildren(notice("Password changed. Other sessions were signed out.", "ok")); viewAccount(); }
    catch (e) { pmsg.replaceChildren(notice(e.message, "error")); }
  }));
  const rows = sessions.map((s) => h("tr", {}, h("td", {}, deviceName(s.user_agent), s.current ? " " : "", s.current ? chip("This device", "ok") : null),
    h("td", { class: "mono", text: s.ip }), h("td", { text: fmtDate(s.last_seen_at) }),
    h("td", {}, s.current ? "" : h("button", { class: "btn small secondary", type: "button", onclick: async () => { await api("DELETE", `/api/account/sessions/${s.id}`); viewAccount(); } }, "End"))));
  const others = sessions.filter((s) => !s.current).length;
  shell("account", h("h1", { text: "Account" }),
    h("div", { class: "card stack" }, h("h2", { text: "Profile" }), h("p", { class: "muted", text: state.user.email }), nform),
    h("div", { class: "card stack" }, h("h2", { text: "Password" }), pform),
    h("div", { class: "card stack" }, h("div", { class: "row between" }, h("h2", { text: "Active sessions" }),
      h("button", { class: "btn small danger", type: "button", hidden: !others, onclick: async () => { await api("POST", "/api/account/sessions/revoke-others"); toast("Other sessions ended."); viewAccount(); } }, "End all other sessions")),
      h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Device", "Source", "Last active", ""].map((t) => h("th", { text: t })))), h("tbody", {}, rows)))));
}

/* ------------------------------------------------------------- staff / admin */
async function viewStaff() {
  if (state.user.role !== "reviewer") return go("#/dashboard");
  shell("staff", h("h1", { text: "Review queue" }), h("p", { class: "muted", text: "Loading…" }));
  const queue = await api("GET", "/api/staff/queue");
  const prio = { manual_only: ["Manual review only", "high"], attention: ["Needs attention", "warn"], routine: ["Routine", "ok"] };
  const rows = queue.map((q) => h("tr", {}, h("td", { class: "mono", text: q.reference }), h("td", { text: q.title }), h("td", {}, chip(...(prio[q.priority] || [q.priority, ""]))),
    h("td", { text: (q.completeness ?? "") + "%" }), h("td", { class: "small", text: q.flags.map((f) => f.replace("injection_suspected:", "⚠ injection: ")).join(", ") || "—" }),
    h("td", {}, h("button", { class: "btn small", type: "button", onclick: () => caseDialog(q) }, "Open case"))));
  shell("staff", h("h1", { text: "Review queue" }),
    h("p", { class: "muted", text: "Triage data only. Opening a case needs a written reason, lasts 15 minutes, is logged, and the applicant is notified." }),
    h("div", { class: "card table-wrap" }, queue.length ? h("table", {}, h("thead", {}, h("tr", {}, ["Reference", "Type", "Triage", "Complete", "Flags", ""].map((t) => h("th", { text: t })))), h("tbody", {}, rows))
      : h("p", { class: "muted", text: "No submissions waiting." })));
}
function caseDialog(q) {
  const msg = h("div", {});
  const reason = h("textarea", { id: "reason", maxlength: 300, required: true });
  const open = h("button", { class: "btn", type: "submit" }, "Open case");
  const out = h("div", {});
  const form = h("form", { class: "stack" }, h("div", { class: "field" }, h("label", { for: "reason" }, "Reason for access (min 10 characters)"), reason), msg, open);
  form.addEventListener("submit", busy(open, async () => {
    msg.replaceChildren();
    try {
      await api("POST", `/api/staff/submissions/${q.id}/access`, { reason: reason.value.trim() });
      const d = await api("GET", `/api/staff/submissions/${q.id}`);
      form.remove();
      const kv = (o) => h("dl", { class: "kv" }, Object.entries(o).flatMap(([k, v]) => [h("dt", { text: k.replaceAll("_", " ") }), h("dd", { text: String(v) })]));
      out.replaceChildren(h("p", { class: "small muted", text: `Access until ${fmtDate(d.access_until)}` }), h("h3", { text: "Personal" }), kv(d.personal), h("h3", { text: "Education" }), kv(d.education),
        h("h3", { text: "Agent triage" }), kv({ priority: d.report.priority, completeness: d.report.completeness + "%", flags: (d.report.flags || []).join(", ") || "none" }));
    } catch (e) { msg.replaceChildren(notice(e.message, "error")); }
  }));
  const box = h("div", { class: "card stack", role: "dialog" }, h("h2", { text: `Case ${q.reference}` }), form, out,
    h("button", { class: "btn small secondary", type: "button", onclick: () => { box.remove(); viewStaff(); } }, "Close"));
  document.getElementById("main").prepend(box);
  reason.focus();
}
async function viewAdmin(tab = "users") {
  if (state.user.role !== "admin") return go("#/dashboard");
  shell("admin", h("h1", { text: "Administration" }), h("p", { class: "muted", text: "Loading…" }));
  const nav = h("ul", { class: "steps" }, [["users", "Users"], ["events", "Security events"], ["audit", "Audit trail"]].map(([k, l]) =>
    h("li", {}, h("button", { type: "button", class: k === tab ? "current" : "", onclick: () => viewAdmin(k) }, l))));
  let content;
  if (tab === "users") {
    const users = await api("GET", "/api/admin/users");
    const act = async (id, patch) => { try { await api("PATCH", `/api/admin/users/${id}`, patch); viewAdmin("users"); } catch (e) { toast(e.message, "error"); } };
    content = h("div", { class: "card table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Name", "E-mail", "Role", "Status", "Last login", ""].map((t) => h("th", { text: t })))),
      h("tbody", {}, users.map((u) => {
        const sel = h("select", { "aria-label": `Role for ${u.email}`, disabled: u.id === state.user.id },
          ["user", "reviewer", "admin"].map((r) => h("option", { value: r, selected: u.role === r, text: r })));
        sel.addEventListener("change", () => act(u.id, { role: sel.value }));
        return h("tr", {}, h("td", { text: u.full_name }), h("td", { text: u.email }), h("td", {}, sel), h("td", {}, u.is_active ? chip("Active", "ok") : chip("Disabled", "high")),
          h("td", { class: "small", text: fmtDate(u.last_login_at) || "never" }),
          h("td", {}, u.id === state.user.id ? "" : h("button", { class: "btn small secondary", type: "button", onclick: () => act(u.id, { is_active: !u.is_active }) }, u.is_active ? "Disable" : "Enable")));
      }))));
  } else if (tab === "events") {
    const ev = await api("GET", "/api/admin/events");
    content = h("div", { class: "card table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Time", "Severity", "Event", "Source", "Device", "Detail"].map((t) => h("th", { text: t })))),
      h("tbody", {}, ev.map((e) => h("tr", {}, h("td", { class: "small", text: fmtDate(e.created_at) }), h("td", {}, chip(e.severity, e.severity === "info" ? "" : e.severity === "warning" ? "warn" : e.severity)),
        h("td", { text: e.type }), h("td", { class: "mono small", text: e.ip }), h("td", { class: "small", text: deviceName(e.user_agent) }),
        h("td", { class: "small mono", text: JSON.stringify(e.detail) }))))));
  } else {
    const [rows, check] = await Promise.all([api("GET", "/api/admin/audit"), api("GET", "/api/admin/audit/verify")]);
    content = h("div", { class: "stack" },
      notice(check.ok ? `Audit chain verified: ${check.checked} entries, no tampering detected.` : `TAMPERING DETECTED at entry #${check.first_bad_id}.`, check.ok ? "ok" : "error"),
      h("div", { class: "card table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["#", "Time", "Actor", "Action", "Target", "Source"].map((t) => h("th", { text: t })))),
        h("tbody", {}, rows.map((r) => h("tr", {}, h("td", { text: r.id }), h("td", { class: "small", text: fmtDate(r.ts) }), h("td", { class: "small", text: r.actor_role + (r.actor_id ? " " + r.actor_id.slice(0, 6) : "") }),
          h("td", { text: r.action }), h("td", { class: "mono small", text: r.target }), h("td", { class: "mono small", text: r.ip })))))));
  }
  shell("admin", h("h1", { text: "Administration" }), nav, content);
}

/* ------------------------------------------------------------------- router */
const publicRoutes = new Set(["#/login", "#/register"]);
async function route() {
  const hash = location.hash || "#/dashboard";
  try {
    if (!state.user) {
      const r = await send("GET", "/api/auth/me");
      if (r.ok) { const d = await r.json(); state.csrf = d.csrf; state.user = d.user; }
      else if (r.status === 401 && await refreshSession()) { /* state filled by refresh */ }
    }
    if (!state.user) { if (!publicRoutes.has(hash)) return go("#/login"); return hash === "#/register" ? viewRegister() : viewLogin(); }
    if (publicRoutes.has(hash)) return go("#/dashboard");
    let m;
    if (hash === "#/dashboard") await viewDashboard();
    else if ((m = hash.match(/^#\/open\/([a-z0-9-]{3,40})$/))) await viewOpen(m[1]);
    else if ((m = hash.match(/^#\/submission\/([0-9a-f]{32})$/))) await viewSubmission(m[1]);
    else if (hash === "#/alerts") await viewAlerts();
    else if (hash === "#/account") await viewAccount();
    else if (hash === "#/staff") await viewStaff();
    else if (hash === "#/admin") await viewAdmin();
    else go("#/dashboard");
    if (hash !== "#/alerts" && hash !== "#/dashboard") refreshUnread();
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) return;
    const failure = notice(e instanceof ApiError ? e.message : "Could not reach the server. Check your connection.", "error");
    if (state.user) shell("dashboard", failure); else authLayout(failure, h("p", {}, h("a", { href: "#/login" }, "Back to sign in")));
  }
}
window.addEventListener("hashchange", route);
route();

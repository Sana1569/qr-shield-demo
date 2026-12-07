/*
 * QR Shield demo: front end for the QR-ViT intrusion detection model.
 *
 * The model runs in the Hugging Face Space below. This page only:
 *   1. builds or reads a QR code (typed, generated, camera or uploaded image),
 *   2. splits its content into the fields an application would use,
 *   3. sends each user-controlled field to the Space's /classify_payload API,
 *   4. sends server-traffic flow records to /classify_flows,
 *   5. shows the verdicts, the QR image the model saw, and optional XAI maps.
 */
"use strict";

const SPACE_ID = "sanawaheed0987/vit_9classes";
const SPACE_URL = "https://sanawaheed0987-vit-9classes.hf.space";
const SPACE_PAGE = "https://huggingface.co/spaces/" + SPACE_ID;
const ALERT_THRESHOLD = 0.5;
const MAX_FIELD_CHARS = 2900;
const XAI_METHODS = ["HiResCAM", "Occlusion"];

const $ = (sel, root = document) => root.querySelector(sel);
const el = (tag, attrs = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const c of children) if (c != null) node.append(c);
  return node;
};

/* ------------------------------------------------------------------ Gradio API */

class ApiError extends Error {}

async function callApi(endpoint, data) {
  const start = await fetch(`${SPACE_URL}/gradio_api/call/${endpoint}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ data }),
  });
  if (!start.ok) throw new ApiError(`The model did not accept the request (HTTP ${start.status}).`);
  const { event_id } = await start.json();
  const stream = await fetch(`${SPACE_URL}/gradio_api/call/${endpoint}/${event_id}`);
  const text = await stream.text();
  // Server-sent events: "event: <name>\ndata: <json>" blocks; the last one carries the result.
  const events = [...text.matchAll(/event:\s*(\w+)\s*\ndata:\s*(.*)/g)];
  if (!events.length) throw new ApiError("The model sent an empty response.");
  const [, name, payload] = events[events.length - 1];
  if (name === "complete") return JSON.parse(payload);
  let message = "The model returned an error.";
  try {
    const parsed = JSON.parse(payload);
    if (parsed && typeof parsed === "string") message = parsed;
    else if (parsed && parsed.message) message = parsed.message;
  } catch (_) { /* keep default */ }
  throw new ApiError(message);
}

async function uploadFile(blob, filename) {
  const form = new FormData();
  form.append("files", blob, filename);
  const res = await fetch(`${SPACE_URL}/gradio_api/upload`, { method: "POST", body: form });
  if (!res.ok) throw new ApiError(`Upload failed (HTTP ${res.status}).`);
  const [path] = await res.json();
  return { path, orig_name: filename, meta: { _type: "gradio.FileData" } };
}

function labelOf(output) {
  // gr.Label output: {label, confidences:[{label, confidence}]}
  const best = output && output.confidences && output.confidences[0];
  return { label: output.label, confidence: best ? best.confidence : null, all: output.confidences || [] };
}

function fileUrl(fileData) {
  if (!fileData) return null;
  if (fileData.url) return fileData.url;
  if (fileData.path) return `${SPACE_URL}/gradio_api/file=${fileData.path}`;
  return null;
}

/* ------------------------------------------------------------------ model status */

const status = { state: "checking" };

async function checkModel() {
  setStatus("checking", "Connecting to the model…");
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 12000);
    const res = await fetch(`${SPACE_URL}/gradio_api/info`, { signal: ctrl.signal });
    clearTimeout(timer);
    if (!res.ok) throw new Error(String(res.status));
    const info = await res.json();
    const needed = ["/classify_payload", "/classify_flows", "/explain_payload"];
    const missing = needed.filter((e) => !(e in (info.named_endpoints || {})));
    if (missing.length) throw new Error("missing " + missing.join(", "));
    setStatus("ready", "Model online");
  } catch (err) {
    setStatus("asleep", "Model asleep or unreachable");
  }
}

function setStatus(state, text) {
  status.state = state;
  const chip = $("#model-status");
  chip.className = `status status-${state}`;
  $("#model-status-text").textContent = text;
  $("#wake-link").hidden = state !== "asleep";
}

/* ------------------------------------------------------------------ QR content parsing */

/**
 * Splits QR content into named fields, the way the receiving application would.
 * Returns {type, fields:[{name, value}]}.
 */
function parseQrContent(raw) {
  const content = (raw || "").trim();
  if (!content) return { type: "empty", fields: [] };

  // Wi-Fi network QR: WIFI:T:WPA;S:name;P:password;H:false;;
  if (/^WIFI:/i.test(content)) {
    const body = content.slice(5);
    const fields = [];
    const re = /([A-Z]):((?:\\.|[^;])*);/gi;
    let m;
    while ((m = re.exec(body))) {
      const names = { S: "network name", P: "password", T: "security", H: "hidden" };
      const key = m[1].toUpperCase();
      if (key === "T" || key === "H") continue;
      fields.push({ name: names[key] || key, value: m[2].replace(/\\(.)/g, "$1") });
    }
    return { type: "Wi-Fi network", fields };
  }

  // URL: check query parameter values and the fragment; fall back to the path.
  if (/^https?:\/\//i.test(content)) {
    let url;
    try { url = new URL(content); } catch (_) { url = null; }
    if (url) {
      const fields = [];
      for (const [k, v] of url.searchParams) fields.push({ name: k, value: v });
      if (url.hash.length > 1) fields.push({ name: "#fragment", value: safeDecode(url.hash.slice(1)) });
      if (!fields.length) fields.push({ name: "path", value: safeDecode(url.pathname) });
      return { type: "URL", fields };
    }
  }

  // Pipe-separated payment string: PAY|v=1|merchant=...|ref=...
  if (/^[A-Z]{2,6}\|/.test(content) && KEY_RE.test(content.split("|")[1] || "")) {
    return { type: "Payment string", fields: splitKeyValues(content.split("|").slice(1), "|", "data") };
  }

  // Prefixed record: TKT:EVT=..;SEAT=..  or  EMP:24I-0101
  const prefixed = content.match(/^([A-Z]{2,6}):([\s\S]*)$/);
  if (prefixed) {
    const [, prefix, rest] = prefixed;
    const parts = rest.split(";");
    if (KEY_RE.test(parts[0])) {
      return { type: `${prefix} record`, fields: splitKeyValues(parts, ";", prefix) };
    }
    return { type: `${prefix} record`, fields: [{ name: prefix, value: rest }] };
  }

  return { type: "Plain text", fields: [{ name: "text", value: content }] };
}

// A part starts a new field only if it begins with an identifier followed by "=".
// Anything else (for example "DROP TABLE x--" after a ";") stays in the current field's value,
// so an injected separator cannot split or hide part of a payload.
const KEY_RE = /^\s*[A-Za-z_][\w.-]{0,30}\s*=/;

function splitKeyValues(parts, sep, fallbackName) {
  const fields = [];
  for (const part of parts) {
    if (KEY_RE.test(part)) {
      const i = part.indexOf("=");
      fields.push({ name: part.slice(0, i).trim(), value: part.slice(i + 1) });
    } else if (fields.length) {
      fields[fields.length - 1].value += sep + part;
    } else if (part.trim()) {
      fields.push({ name: fallbackName, value: part });
    }
  }
  return fields;
}

function safeDecode(s) {
  try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch (_) { return s; }
}

function fieldsToCheck(parsed, scenario) {
  const wanted = scenario.checkFields || [];
  return parsed.fields.filter((f) => f.value && f.value.trim() &&
    (!wanted.length || wanted.includes(f.name) || parsed.type !== scenario.expectedType));
}

/* ------------------------------------------------------------------ QR rendering and reading */

function renderQr(text, target) {
  target.innerHTML = "";
  if (!text) return;
  try {
    if (qrcode.stringToBytesFuncs && qrcode.stringToBytesFuncs["UTF-8"]) {
      qrcode.stringToBytes = qrcode.stringToBytesFuncs["UTF-8"];
    }
    const qr = qrcode(0, "L");
    qr.addData(text, "Byte");
    qr.make();
    target.innerHTML = qr.createSvgTag({ cellSize: 4, margin: 4, scalable: true });
    target.dataset.version = String((qr.getModuleCount() - 17) / 4);
  } catch (err) {
    target.append(el("p", { class: "muted", text: "Too long for a QR code." }));
  }
}

function decodeFromCanvas(canvas) {
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const hit = jsQR(img.data, img.width, img.height, { inversionAttempts: "attemptBoth" });
  return hit ? hit.data : null;
}

function decodeImageFile(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error("Could not read the file."));
    reader.onload = () => {
      const img = new Image();
      img.onerror = () => reject(new Error("That file is not an image."));
      img.onload = () => {
        // Try the image at its own size, then scaled, since jsQR is sensitive to module size.
        for (const scale of [1, 0.5, 2]) {
          const w = Math.max(1, Math.round(img.width * scale));
          const h = Math.max(1, Math.round(img.height * scale));
          if (w * h > 16e6) continue;
          const canvas = el("canvas");
          canvas.width = w; canvas.height = h;
          const ctx = canvas.getContext("2d");
          ctx.fillStyle = "#fff"; ctx.fillRect(0, 0, w, h);
          ctx.drawImage(img, 0, 0, w, h);
          const text = decodeFromCanvas(canvas);
          if (text) return resolve(text);
        }
        resolve(null);
      };
      img.src = reader.result;
    };
    reader.readAsDataURL(file);
  });
}

const camera = { stream: null, timer: null };

async function startCamera(onText) {
  const video = $("#camera-video");
  $("#camera-panel").hidden = false;
  $("#camera-msg").textContent = "Point the camera at a QR code.";
  try {
    camera.stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: "environment", width: { ideal: 1280 }, height: { ideal: 720 } },
      audio: false,
    });
  } catch (err) {
    $("#camera-msg").textContent =
      "Camera unavailable: allow camera access for this site in the browser, or upload a picture instead.";
    return;
  }
  video.srcObject = camera.stream;
  await video.play();
  const canvas = el("canvas");
  camera.timer = setInterval(() => {
    if (!video.videoWidth) return;
    canvas.width = video.videoWidth; canvas.height = video.videoHeight;
    canvas.getContext("2d").drawImage(video, 0, 0);
    const text = decodeFromCanvas(canvas);
    if (text) { stopCamera(); onText(text); }
  }, 250);
}

function stopCamera() {
  clearInterval(camera.timer);
  camera.timer = null;
  if (camera.stream) camera.stream.getTracks().forEach((t) => t.stop());
  camera.stream = null;
  $("#camera-panel").hidden = true;
}

/* ------------------------------------------------------------------ UI: scenarios */

const state = { scenario: null, running: false };

function buildScenarioList() {
  const list = $("#scenario-list");
  for (const s of window.SCENARIOS) {
    list.append(el("button", {
      class: "scenario-item", "data-id": s.id, type: "button", role: "tab",
      onclick: () => selectScenario(s.id),
    }, el("strong", { text: s.title }), el("small", { text: s.attack })));
  }
}

function buildUseCaseTable() {
  const body = $("#use-case-table tbody");
  for (const s of window.SCENARIOS) {
    body.append(el("tr", {},
      el("td", {}, el("a", { href: `#${s.id}`, text: s.title })),
      el("td", { text: s.where || "" }),
      el("td", { text: s.attack }),
      el("td", { text: s.classes.join(", ") })));
  }
}

// Figure 1: an example payload encoded exactly as the model receives it, with the ViT patch grid.
function renderFigure() {
  const payload = "' OR '1'='1' --";
  const text = `Sentence: ${payload}\n`;
  document.querySelectorAll(".fig-payload").forEach((n) => { n.textContent = payload; });
  const boxes = document.querySelectorAll(".fig-qr");
  try {
    const qr = qrcode(0, "L");
    qr.addData(text, "Byte");
    qr.make();
    const n = qr.getModuleCount();
    const total = n + 8; // pyqrcode PNG: 4-module quiet zone on each side
    const unit = 128 / total;
    let rects = "";
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (qr.isDark(r, c)) {
          rects += `<rect x="${((c + 4) * unit).toFixed(3)}" y="${((r + 4) * unit).toFixed(3)}" width="${(unit + 0.02).toFixed(3)}" height="${(unit + 0.02).toFixed(3)}"/>`;
        }
      }
    }
    let grid = "";
    for (let i = 0; i <= 21; i++) {
      const p = i * 6;
      grid += `<line x1="${p}" y1="0" x2="${p}" y2="126"/><line x1="0" y1="${p}" x2="126" y2="${p}"/>`;
    }
    const svg =
      `<svg viewBox="0 0 128 128" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">` +
      `<rect width="128" height="128" fill="#fff"/><g fill="#000">${rects}</g>` +
      `<g stroke="#1f3a5f" stroke-opacity="0.55" stroke-width="0.35">${grid}</g></svg>`;
    boxes.forEach((b) => { b.innerHTML = svg; });
  } catch (_) {
    boxes.forEach((b) => { b.textContent = ""; });
  }
}

function selectScenario(id) {
  stopCamera();
  const s = window.SCENARIOS.find((x) => x.id === id) || window.SCENARIOS[0];
  s.expectedType = parseQrContent(s.legit).type;
  state.scenario = s;
  document.querySelectorAll(".scenario-item").forEach((b) => {
    const on = b.dataset.id === s.id;
    b.classList.toggle("active", on);
    b.setAttribute("aria-selected", String(on));
  });
  $("#sc-title").textContent = s.title;
  $("#sc-brand").textContent = s.brand;
  $("#sc-story").textContent = s.story;
  $("#sc-attack").textContent = s.attack;
  $("#sc-format").textContent = s.format;
  $("#sc-classes").textContent = s.classes.join(", ");

  const presets = $("#presets");
  presets.innerHTML = "";
  const samples = [{ name: "Benign sample", content: s.legit, kind: "benign" },
    ...s.attacks.map((a) => ({ ...a, kind: /legitimate/i.test(a.name) ? "benign" : "attack" }))];
  samples.forEach((smp) => presets.append(el("button", {
    class: "btn btn-sample", type: "button", "data-kind": smp.kind, "aria-pressed": "false",
    onclick: (e) => {
      presets.querySelectorAll(".btn-sample").forEach((b) => b.setAttribute("aria-pressed", "false"));
      e.currentTarget.setAttribute("aria-pressed", "true");
      loadContent(smp.content);
    },
  }, smp.name)));
  presets.firstChild.setAttribute("aria-pressed", "true");

  buildTrafficPanel(s);
  loadContent(s.legit);
  clearResults();
  history.replaceState(null, "", `${location.pathname}${location.search}#${s.id}`);
}

function loadContent(text) {
  $("#qr-content").value = text;
  onContentChanged();
  clearResults();
}

function onContentChanged() {
  const text = $("#qr-content").value;
  renderQr(text, $("#qr-image"));
  const parsed = parseQrContent(text);
  const box = $("#parsed-fields");
  box.innerHTML = "";
  $("#parsed-type").textContent = parsed.type === "empty" ? "" : parsed.type;
  const checked = new Set(fieldsToCheck(parsed, state.scenario).map((f) => f.name));
  parsed.fields.forEach((f) => box.append(el("div", { class: "field-row" + (checked.has(f.name) ? " checked" : "") },
    el("code", { class: "field-name", text: f.name }),
    el("span", { class: "field-value", text: f.value || "(empty)" }),
    el("span", { class: "field-tag", text: checked.has(f.name) ? "checked" : "not checked" }))));
}

function clearResults() {
  $("#results").hidden = true;
  $("#verdict").className = "verdict";
  $("#verdict").innerHTML = "";
  $("#field-results").innerHTML = "";
  $("#model-view").innerHTML = "";
  $("#xai").innerHTML = "";
}

/* ------------------------------------------------------------------ UI: checking a QR */

async function runCheck() {
  if (state.running) return;
  const text = $("#qr-content").value;
  const parsed = parseQrContent(text);
  const fields = fieldsToCheck(parsed, state.scenario);
  clearResults();
  if (!fields.length) { showError("This QR content has no fields to check."); return; }
  if (status.state !== "ready") await checkModel();
  if (status.state !== "ready") { showError("The model is asleep. Use “Wake model”, wait about a minute, then try again."); return; }

  state.running = true;
  setBusy(true, `Checking ${fields.length} field${fields.length > 1 ? "s" : ""}…`);
  $("#results").hidden = false;
  const rows = [];
  try {
    for (const f of fields) {
      const value = f.value.slice(0, MAX_FIELD_CHARS);
      const t0 = performance.now();
      const data = await callApi("classify_payload", [value]);
      const ms = performance.now() - t0;
      const { label, confidence, all } = labelOf(data[1]);
      const malicious = label !== "Benign" && confidence >= ALERT_THRESHOLD;
      rows.push({ field: f, label, confidence, all, malicious, ms, image: fileUrl(data[2]) });
      renderFieldResults(rows);
    }
    renderVerdict(rows);
  } catch (err) {
    showError(err instanceof ApiError ? err.message : "Could not reach the model. Check the connection and try again.");
  } finally {
    state.running = false;
    setBusy(false);
  }
}

function renderFieldResults(rows) {
  const table = el("table", { class: "data-table" },
    el("thead", {}, el("tr", {},
      el("th", { text: "Field" }), el("th", { text: "Value" }), el("th", { text: "Predicted class" }),
      el("th", { class: "num", text: "Probability" }), el("th", { text: "" }))));
  const body = el("tbody");
  rows.forEach((r) => {
    body.append(el("tr", {},
      el("td", {}, el("code", { text: r.field.name })),
      el("td", { class: "value-cell", text: r.field.value }),
      el("td", { class: r.malicious ? "cls-attack" : "cls-benign", text: r.label }),
      el("td", { class: "num", text: r.confidence == null ? "n/a" : r.confidence.toFixed(3) }),
      el("td", {}, el("button", { class: "btn btn-quiet btn-small", type: "button", onclick: () => showModelView(r) }, "Inspect"))));
  });
  table.append(body);
  const box = $("#field-results");
  box.innerHTML = "";
  box.append(table);
}

function renderVerdict(rows) {
  const bad = rows.filter((r) => r.malicious);
  const v = $("#verdict");
  if (bad.length) {
    const kinds = [...new Set(bad.map((r) => r.label))].join(" and ");
    v.className = "verdict verdict-bad";
    v.innerHTML = "";
    v.append(el("div", { class: "verdict-title", text: `QR code rejected: ${kinds}` }),
      el("div", { text: `Flagged field${bad.length > 1 ? "s" : ""}: ${bad.map((r) => r.field.name).join(", ")}. ` +
        `The receiving system would refuse this code before it reaches the database or page.` }));
  } else {
    v.className = "verdict verdict-good";
    v.innerHTML = "";
    v.append(el("div", { class: "verdict-title", text: "QR code accepted" }),
      el("div", { text: "Every classified field was predicted Benign." }));
  }
  const web = rows.some((r) => r.label === "SQL Injection" || r.label === "XSS");
  if (web) v.append(el("div", { class: "verdict-note",
    text: "The current model has no benign class for web text, so harmless fields are also labelled SQL Injection or XSS (see Limitations)." }));
  showModelView(bad[0] || rows[0]);
}

function showModelView(r) {
  const box = $("#model-view");
  box.innerHTML = "";
  const probs = el("div", { class: "probs" });
  r.all.slice(0, 9).forEach((c) => probs.append(el("div", { class: "prob-row" },
    el("span", { class: "prob-label", text: c.label }),
    el("span", { class: "prob-bar" }, el("span", { class: "prob-fill", style: `width:${(c.confidence * 100).toFixed(1)}%` })),
    el("span", { class: "prob-val", text: `${(c.confidence * 100).toFixed(1)}%` }))));
  box.append(
    el("h5", { text: `Field “${r.field.name}”: model input and class probabilities` }),
    el("div", { class: "model-view-grid" },
      el("figure", {},
        r.image ? el("img", { src: r.image, alt: "QR image the model classified", class: "pixel" }) : null,
        el("figcaption", { text: "Encoded field, before resizing to 128 × 128" })),
      el("div", {}, probs,
        el("p", { class: "muted", text: `Round-trip time ${Math.round(r.ms)} ms` }),
        el("button", { class: "btn", type: "button", onclick: () => runExplain(r) }, "Explain prediction"))));
  $("#xai").innerHTML = "";
}

async function runExplain(r) {
  const box = $("#xai");
  box.innerHTML = "";
  box.append(el("p", { class: "muted", text: `Computing ${XAI_METHODS.join(" and ")} maps (about 10 seconds on CPU).` }));
  try {
    const data = await callApi("explain_payload", [r.field.value.slice(0, MAX_FIELD_CHARS), XAI_METHODS]);
    box.innerHTML = "";
    const gallery = el("div", { class: "xai-gallery" });
    (data[0] || []).forEach((item) => {
      const file = item.image || item;
      const url = fileUrl(file);
      if (url) gallery.append(el("figure", {}, el("img", { src: url, alt: item.caption || "explanation", class: "pixel" }),
        el("figcaption", { text: item.caption || "" })));
    });
    box.append(el("h5", { text: "Explanation maps (red marks the regions that most support the predicted class)" }), gallery);
    if (data[1]) box.append(renderMarkdownNote(data[1]));
  } catch (err) {
    box.innerHTML = "";
    box.append(el("p", { class: "error", text: err instanceof ApiError ? err.message : "The explanation could not be computed." }));
  }
}

// Renders the Space's markdown note (paragraphs, **bold**, one pipe table) as safe DOM nodes.
function renderMarkdownNote(md) {
  const box = el("div", { class: "xai-note" });
  const inline = (text) => {
    const span = el("span");
    text.split(/(\*\*[^*]+\*\*)/g).forEach((part) => {
      if (/^\*\*[^*]+\*\*$/.test(part)) span.append(el("strong", { text: part.slice(2, -2) }));
      else if (part) span.append(document.createTextNode(part));
    });
    return span;
  };
  const lines = md.split("\n");
  let table = null;
  for (const line of lines) {
    const t = line.trim();
    if (t.startsWith("|")) {
      if (/^\|[\s:|-]+\|$/.test(t)) continue; // separator row
      const cells = t.slice(1, -1).split("|").map((c) => c.trim());
      if (!table) {
        table = el("table", { class: "data-table" });
        const tr = el("tr");
        cells.forEach((c) => tr.append(el("th", {}, inline(c))));
        table.append(el("thead", {}, tr), el("tbody"));
        box.append(table);
      } else {
        const tr = el("tr");
        cells.forEach((c) => tr.append(el("td", {}, inline(c))));
        table.querySelector("tbody").append(tr);
      }
    } else {
      table = null;
      if (t) box.append(el("p", {}, inline(t)));
    }
  }
  return box;
}

/* ------------------------------------------------------------------ UI: server traffic */

function buildTrafficPanel(s) {
  const panel = $("#traffic");
  if (!s.traffic) { panel.hidden = true; return; }
  panel.hidden = false;
  $("#traffic-server").textContent = s.traffic.server;
  const buttons = $("#traffic-buttons");
  buttons.innerHTML = "";
  s.traffic.samples.forEach((key) => {
    const sample = window.FLOW_SAMPLES[key];
    buttons.append(el("button", {
      class: "btn btn-sample", "data-kind": key === "normal" ? "benign" : "attack", type: "button",
      onclick: () => runFlows(new Blob([sample.csv], { type: "text/csv" }), `${key}.csv`, sample.label),
    }, key === "normal" ? "Normal traffic sample" : `${sample.label} sample`));
  });
  $("#traffic-results").innerHTML = "";
}

async function runFlows(blob, filename, title) {
  const box = $("#traffic-results");
  box.innerHTML = "";
  if (status.state !== "ready") await checkModel();
  if (status.state !== "ready") { box.append(el("p", { class: "error", text: "The model is asleep. Use “Wake model” first." })); return; }
  box.append(el("p", { class: "muted", text: `Classifying ${title} flows…` }));
  try {
    const file = await uploadFile(blob, filename);
    const data = await callApi("classify_flows", [file]);
    box.innerHTML = "";
    const table = data[1] && (data[1].headers ? data[1] : data[1].value);
    const headers = (table && table.headers) || [];
    const rows = (table && table.data) || [];
    const iPred = headers.indexOf("predicted"), iConf = headers.indexOf("confidence");
    const iTrue = headers.indexOf("true label"), iNote = headers.indexOf("note");
    const attacks = rows.filter((r) => r[iPred] !== "Benign").length;
    box.append(el("div", { class: attacks ? "verdict verdict-bad" : "verdict verdict-good" },
      el("div", { class: "verdict-title", text: attacks ? `${attacks} of ${rows.length} flows classified as attacks` : `All ${rows.length} flows classified as Benign` }),
      el("div", { text: `Sample: ${title}` })));
    const head = el("tr", {}, el("th", { text: "Flow" }));
    if (iTrue >= 0) head.append(el("th", { text: "True label (from CSV)" }));
    head.append(el("th", { text: "Predicted class" }), el("th", { class: "num", text: "Probability" }));
    const t = el("table", { class: "data-table" }, el("thead", {}, head));
    const body = el("tbody");
    rows.forEach((r, i) => {
      const tr = el("tr", {}, el("td", { text: String(i + 1) }));
      if (iTrue >= 0) tr.append(el("td", { text: String(r[iTrue]) }));
      tr.append(el("td", { class: r[iPred] === "Benign" ? "cls-benign" : "cls-attack" }, r[iPred],
        iNote >= 0 && r[iNote] ? el("small", { class: "muted", text: ` (${r[iNote]})` }) : null),
        el("td", { class: "num", text: Number(r[iConf]).toFixed(3) }));
      body.append(tr);
    });
    t.append(body);
    box.append(t);
  } catch (err) {
    box.innerHTML = "";
    box.append(el("p", { class: "error", text: err instanceof ApiError ? err.message : "Could not reach the model." }));
  }
}

/* ------------------------------------------------------------------ helpers */

function setBusy(on, text) {
  $("#check-btn").disabled = on;
  $("#busy").hidden = !on;
  if (text) $("#busy-text").textContent = text;
}

function showError(message) {
  $("#results").hidden = false;
  const v = $("#verdict");
  v.className = "verdict verdict-error";
  v.textContent = message;
}

/* ------------------------------------------------------------------ start */

function init() {
  buildScenarioList();
  buildUseCaseTable();
  renderFigure();
  $("#wake-link").href = SPACE_PAGE;
  $("#space-link").href = SPACE_PAGE;
  $("#qr-content").addEventListener("input", () => { onContentChanged(); clearResults(); });
  $("#check-btn").addEventListener("click", runCheck);
  $("#camera-btn").addEventListener("click", () => startCamera((text) => { loadContent(text); runCheck(); }));
  $("#camera-stop").addEventListener("click", stopCamera);
  $("#upload-input").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    e.target.value = "";
    if (!file) return;
    try {
      const text = await decodeImageFile(file);
      if (text) { loadContent(text); runCheck(); }
      else showError("No QR code found in that picture. Use a sharp, well-lit image with the whole code visible.");
    } catch (err) { showError(err.message); }
  });
  $("#download-btn").addEventListener("click", () => {
    const svg = $("#qr-image svg");
    if (!svg) return;
    const a = el("a", { href: URL.createObjectURL(new Blob([svg.outerHTML], { type: "image/svg+xml" })),
      download: `${state.scenario.id}-qr.svg` });
    a.click();
  });
  $("#flow-upload").addEventListener("change", (e) => {
    const file = e.target.files[0];
    e.target.value = "";
    if (file) runFlows(file, file.name, file.name);
  });
  $("#retry-status").addEventListener("click", checkModel);
  const scenarioFromHash = () => {
    const id = (location.hash || "").slice(1);
    return window.SCENARIOS.some((s) => s.id === id) ? id : null;
  };
  window.addEventListener("hashchange", () => {
    const id = scenarioFromHash();
    if (!id) return; // section links such as #method
    if (!state.scenario || id !== state.scenario.id) selectScenario(id);
    $("#demo").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  });
  const initial = scenarioFromHash();
  selectScenario(initial || window.SCENARIOS[0].id);
  if (initial) setTimeout(() => $("#demo").scrollIntoView(), 50);
  else history.replaceState(null, "", `${location.pathname}${location.search}`);
  checkModel();
}

if (typeof window !== "undefined" && typeof document !== "undefined" && !window.__QR_SHIELD_TEST__ && !window.QR_SHIELD_NO_INIT) {
  document.addEventListener("DOMContentLoaded", init);
}
if (typeof module !== "undefined") module.exports = { parseQrContent, fieldsToCheck };

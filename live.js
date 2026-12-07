/*
 * QR Shield live scanner.
 *
 * Reuses app.js (loaded with QR_SHIELD_NO_INIT) for the model API, QR parsing and QR rendering.
 * Frames never leave the device: codes are decoded in the browser (BarcodeDetector where the
 * browser has it, jsQR otherwise) and only the decoded field text is sent to the model.
 */
"use strict";

const LIVE = {
  stream: null,
  track: null,
  detector: null,
  timer: null,
  busy: false,
  lastText: "",
  lastAt: 0,
  facing: "environment",
  torch: false,
  history: [],
  frame: document.createElement("canvas"),
};
const SCAN_INTERVAL_MS = 140;
const REPEAT_GAP_MS = 4000; // ignore the same code for this long after its result is closed
const FRAME_MAX = 960;      // longest side of the frame handed to jsQR
const ANY_QR = { checkFields: [], expectedType: null };

/* ------------------------------------------------------------------ camera */

async function initDetector() {
  if (!("BarcodeDetector" in window)) return null;
  try {
    const formats = await window.BarcodeDetector.getSupportedFormats();
    if (!formats.includes("qr_code")) return null;
    return new window.BarcodeDetector({ formats: ["qr_code"] });
  } catch (_) {
    return null;
  }
}

async function startScanner() {
  hideCameraError();
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    showCameraError("This browser cannot open the camera. Use “Use a photo” instead, or open the page in Chrome or Safari over HTTPS.");
    return;
  }
  stopScanner(false);
  try {
    LIVE.stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: { ideal: LIVE.facing }, width: { ideal: 1280 }, height: { ideal: 720 } },
      audio: false,
    });
  } catch (err) {
    const denied = err && (err.name === "NotAllowedError" || err.name === "SecurityError");
    showCameraError(denied
      ? "Camera access was blocked. Allow the camera for this site in the browser's site settings, then press Start camera again."
      : "No camera could be opened on this device. Use “Use a photo” instead.");
    return;
  }
  const video = $("#live-video");
  video.srcObject = LIVE.stream;
  try { await video.play(); } catch (_) { /* autoplay with muted+playsinline normally succeeds */ }
  LIVE.track = LIVE.stream.getVideoTracks()[0];
  LIVE.detector = LIVE.detector || await initDetector();

  $("#scanner").classList.add("is-live");
  $("#scanner-idle").hidden = true;
  $("#scanner-hint").hidden = false;
  $("#stop-btn").hidden = false;

  const devices = await navigator.mediaDevices.enumerateDevices().catch(() => []);
  $("#switch-btn").hidden = devices.filter((d) => d.kind === "videoinput").length < 2;
  const caps = LIVE.track.getCapabilities ? LIVE.track.getCapabilities() : {};
  $("#torch-btn").hidden = !caps.torch;
  LIVE.torch = false;
  $("#torch-btn").setAttribute("aria-pressed", "false");

  LIVE.timer = setInterval(scanFrame, SCAN_INTERVAL_MS);
}

function stopScanner(resetUi = true) {
  clearInterval(LIVE.timer);
  LIVE.timer = null;
  if (LIVE.stream) LIVE.stream.getTracks().forEach((t) => t.stop());
  LIVE.stream = null;
  LIVE.track = null;
  clearOverlay();
  if (resetUi) {
    $("#live-video").srcObject = null;
    $("#scanner").classList.remove("is-live");
    $("#scanner-idle").hidden = false;
    $("#scanner-hint").hidden = true;
    ["#stop-btn", "#switch-btn", "#torch-btn"].forEach((s) => { $(s).hidden = true; });
  }
}

async function toggleTorch() {
  if (!LIVE.track) return;
  LIVE.torch = !LIVE.torch;
  try {
    await LIVE.track.applyConstraints({ advanced: [{ torch: LIVE.torch }] });
    $("#torch-btn").setAttribute("aria-pressed", String(LIVE.torch));
  } catch (_) {
    LIVE.torch = false;
    $("#torch-btn").hidden = true;
  }
}

function switchCamera() {
  LIVE.facing = LIVE.facing === "environment" ? "user" : "environment";
  startScanner();
}

/* ------------------------------------------------------------------ frame scanning */

let scanning = false;

async function scanFrame() {
  const video = $("#live-video");
  if (scanning || LIVE.busy || !video.videoWidth) return;
  scanning = true;
  try {
    let text = null;
    let corners = null;
    if (LIVE.detector) {
      const codes = await LIVE.detector.detect(video);
      if (codes.length) {
        text = codes[0].rawValue;
        corners = codes[0].cornerPoints;
      }
    } else {
      const scale = Math.min(1, FRAME_MAX / Math.max(video.videoWidth, video.videoHeight));
      const w = Math.round(video.videoWidth * scale);
      const h = Math.round(video.videoHeight * scale);
      const c = LIVE.frame;
      c.width = w; c.height = h;
      const ctx = c.getContext("2d", { willReadFrequently: true });
      ctx.drawImage(video, 0, 0, w, h);
      const hit = jsQR(ctx.getImageData(0, 0, w, h).data, w, h, { inversionAttempts: "dontInvert" });
      if (hit) {
        text = hit.data;
        const l = hit.location;
        corners = [l.topLeftCorner, l.topRightCorner, l.bottomRightCorner, l.bottomLeftCorner]
          .map((p) => ({ x: p.x / scale, y: p.y / scale }));
      }
    }
    if (text) {
      drawOutline(corners);
      const repeat = text === LIVE.lastText && Date.now() - LIVE.lastAt < REPEAT_GAP_MS;
      if (!repeat) await handleCode(text, "camera");
    } else {
      clearOverlay();
    }
  } catch (_) {
    /* a failed frame is skipped; the next one is tried */
  } finally {
    scanning = false;
  }
}

function drawOutline(points) {
  const video = $("#live-video");
  const canvas = $("#live-overlay");
  const cw = canvas.clientWidth, ch = canvas.clientHeight;
  canvas.width = cw; canvas.height = ch;
  const ctx = canvas.getContext("2d");
  ctx.clearRect(0, 0, cw, ch);
  if (!points || points.length < 4) return;
  // The video is drawn with object-fit: cover; map video pixels to the visible box.
  const scale = Math.max(cw / video.videoWidth, ch / video.videoHeight);
  const ox = (cw - video.videoWidth * scale) / 2;
  const oy = (ch - video.videoHeight * scale) / 2;
  ctx.beginPath();
  points.forEach((p, i) => {
    const x = ox + p.x * scale, y = oy + p.y * scale;
    if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
  });
  ctx.closePath();
  ctx.lineWidth = 4;
  ctx.strokeStyle = "#ffffff";
  ctx.shadowColor = "rgba(0,0,0,0.6)";
  ctx.shadowBlur = 6;
  ctx.stroke();
}

function clearOverlay() {
  const canvas = $("#live-overlay");
  const ctx = canvas.getContext("2d");
  ctx.clearRect(0, 0, canvas.width, canvas.height);
}

/* ------------------------------------------------------------------ classification */

// Matches a scanned code to a known use case (same format and same host or record prefix),
// so the live scanner checks the same user-controlled fields as the main page.
function scenarioFor(text, parsed) {
  const hostOf = (t) => { try { return new URL(t).host; } catch (_) { return null; } };
  const prefixOf = (t) => (t.match(/^([A-Z]{2,6})[:|]/) || [])[1] || null;
  for (const s of window.SCENARIOS) {
    if (s.id === "free") continue;
    const legitParsed = parseQrContent(s.legit);
    if (legitParsed.type !== parsed.type) continue;
    if (parsed.type === "URL" ? hostOf(s.legit) === hostOf(text) : prefixOf(s.legit) === prefixOf(text)) {
      return { ...s, expectedType: legitParsed.type };
    }
  }
  return null;
}

async function handleCode(text, source) {
  LIVE.busy = true;
  LIVE.lastText = text;
  if (navigator.vibrate) navigator.vibrate(60);
  const parsed = parseQrContent(text);
  const scenario = scenarioFor(text, parsed);
  const fields = fieldsToCheck(parsed, scenario || ANY_QR);
  openSheet(text, parsed, scenario);

  if (!fields.length) {
    setSheetVerdict("error", "Nothing to classify", "The code contains no text fields.");
    return;
  }
  if (status.state !== "ready") await checkModel();
  if (status.state !== "ready") {
    setSheetVerdict("error", "Model asleep", "Press “Wake model” at the top, wait about a minute, then scan again.");
    return;
  }

  setSheetVerdict("pending", `Classifying ${fields.length} field${fields.length > 1 ? "s" : ""}`, "Sending the decoded text to the model.");
  const rows = [];
  try {
    for (const f of fields) {
      const data = await callApi("classify_payload", [f.value.slice(0, MAX_FIELD_CHARS)]);
      const { label, confidence } = labelOf(data[1]);
      rows.push({ name: f.name, value: f.value, label, confidence,
        malicious: label !== "Benign" && confidence >= ALERT_THRESHOLD });
      renderSheetFields(rows);
    }
  } catch (err) {
    setSheetVerdict("error", "Classification failed", err instanceof ApiError ? err.message : "The model could not be reached. Check the connection and scan again.");
    return;
  }

  const bad = rows.filter((r) => r.malicious);
  if (bad.length) {
    const kinds = [...new Set(bad.map((r) => r.label))].join(" and ");
    setSheetVerdict("bad", `QR code rejected: ${kinds}`, `Flagged field${bad.length > 1 ? "s" : ""}: ${bad.map((r) => r.name).join(", ")}`);
  } else {
    setSheetVerdict("good", "QR code accepted", "Every field was predicted Benign.");
  }
  $("#sheet-note").hidden = !rows.some((r) => r.label === "SQL Injection" || r.label === "XSS");
  addHistory({ text, type: scenario ? scenario.title : parsed.type, rows, verdict: bad.length ? `Rejected: ${[...new Set(bad.map((r) => r.label))].join(", ")}` : "Accepted", bad: bad.length > 0, source, at: new Date() });
}

/* ------------------------------------------------------------------ result sheet */

function openSheet(text, parsed, scenario) {
  $("#sheet-content").textContent = text.length > 400 ? `${text.slice(0, 400)}…` : text;
  $("#sheet-type").textContent = scenario ? `${parsed.type}, ${scenario.title}` : parsed.type;
  $("#sheet-fields").innerHTML = "";
  $("#sheet-note").hidden = true;
  $("#sheet").hidden = false;
  $("#next-btn").focus({ preventScroll: true });
}

function closeSheet() {
  $("#sheet").hidden = true;
  LIVE.lastAt = Date.now();
  LIVE.busy = false;
  clearOverlay();
}

function setSheetVerdict(kind, title, sub) {
  const v = $("#sheet-verdict");
  v.className = "verdict " + ({ bad: "verdict-bad", good: "verdict-good", error: "verdict-error", pending: "verdict-pending" }[kind] || "");
  $("#sheet-title").textContent = title;
  $("#sheet-sub").textContent = sub || "";
}

function renderSheetFields(rows) {
  const table = el("table", { class: "data-table" },
    el("thead", {}, el("tr", {}, el("th", { text: "Field" }), el("th", { text: "Value" }),
      el("th", { text: "Predicted class" }), el("th", { class: "num", text: "Probability" }))));
  const body = el("tbody");
  rows.forEach((r) => body.append(el("tr", {},
    el("td", {}, el("code", { text: r.name })),
    el("td", { class: "value-cell", text: r.value }),
    el("td", { class: r.malicious ? "cls-attack" : "cls-benign", text: r.label }),
    el("td", { class: "num", text: r.confidence == null ? "n/a" : r.confidence.toFixed(3) }))));
  table.append(body);
  const box = $("#sheet-fields");
  box.innerHTML = "";
  box.append(el("div", { class: "table-scroll" }, table));
}

/* ------------------------------------------------------------------ history */

function addHistory(entry) {
  LIVE.history.unshift(entry);
  renderHistory();
}

function renderHistory() {
  const list = $("#history-list");
  list.innerHTML = "";
  LIVE.history.forEach((h) => {
    const time = h.at.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    list.append(el("li", { class: h.bad ? "is-bad" : "is-good" },
      el("div", { class: "history-row" },
        el("strong", { text: h.verdict }),
        el("span", { class: "muted", text: `${time}, ${h.type}${h.source === "photo" ? ", from photo" : ""}` })),
      el("code", { class: "history-text", text: h.text.length > 140 ? `${h.text.slice(0, 140)}…` : h.text })));
  });
  $("#history-empty").hidden = LIVE.history.length > 0;
  $("#clear-history").hidden = LIVE.history.length === 0;
}

/* ------------------------------------------------------------------ test codes and phone link */

function pageUrl() {
  return `${location.origin}${location.pathname}`;
}

function buildPhoneCard() {
  const url = pageUrl();
  renderQr(url, $("#page-qr"));
  $("#page-url").textContent = url;
}

function buildCodes() {
  const select = $("#codes-filter");
  window.SCENARIOS.filter((s) => s.id !== "free").forEach((s) =>
    select.append(el("option", { value: s.id, text: s.title })));
  select.append(el("option", { value: "all", text: "All use cases" }));
  select.addEventListener("change", () => renderCodes(select.value));
  renderCodes(select.value);
}

function renderCodes(id) {
  const grid = $("#codes-grid");
  grid.innerHTML = "";
  const list = window.SCENARIOS.filter((s) => s.id !== "free" && (id === "all" || s.id === id));
  list.forEach((s) => {
    const samples = [{ name: "Benign sample", content: s.legit, kind: "benign" },
      ...s.attacks.map((a) => ({ name: a.name, content: a.content, kind: /legitimate/i.test(a.name) ? "benign" : "attack" }))];
    samples.forEach((smp) => {
      const qr = el("div", { class: "code-qr" });
      renderQr(smp.content, qr);
      grid.append(el("figure", { class: `code-card code-${smp.kind}` }, qr,
        el("figcaption", {},
          el("strong", { text: smp.name }),
          el("span", { class: "muted", text: list.length > 1 ? s.title : (smp.kind === "attack" ? "Attack" : "Benign") }))));
    });
  });
}

/* ------------------------------------------------------------------ start */

function initLive() {
  $("#wake-link").href = SPACE_PAGE;
  $("#start-btn").addEventListener("click", startScanner);
  $("#stop-btn").addEventListener("click", () => stopScanner());
  $("#switch-btn").addEventListener("click", switchCamera);
  $("#torch-btn").addEventListener("click", toggleTorch);
  $("#next-btn").addEventListener("click", closeSheet);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("#sheet").hidden) closeSheet(); });
  $("#clear-history").addEventListener("click", () => { LIVE.history = []; renderHistory(); });
  $("#photo-input").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    e.target.value = "";
    if (!file || LIVE.busy) return;
    try {
      const text = await decodeImageFile(file);
      if (text) await handleCode(text, "photo");
      else showCameraError("No QR code was found in that photo. Take it closer, in focus, with the whole code visible.");
    } catch (err) {
      showCameraError(err.message);
    }
  });
  document.addEventListener("visibilitychange", () => { if (document.hidden && LIVE.stream) stopScanner(); });

  buildPhoneCard();
  buildCodes();
  renderHistory();
  if (window.matchMedia("(min-width: 981px)").matches) $("#codes").open = true;
  checkModel();
}

function showCameraError(msg) { const p = $("#camera-error"); p.textContent = msg; p.hidden = false; }
function hideCameraError() { $("#camera-error").hidden = true; }

document.addEventListener("DOMContentLoaded", initLive);

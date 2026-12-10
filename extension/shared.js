/*
 * shared.js — constants and small helpers used by EVERY part of the extension:
 *   - background.js loads it with importScripts("shared.js")
 *   - popup.html and warning.html load it with a <script src="shared.js"> tag
 *   - gmail_original.js gets it first, through the content_scripts list in manifest.json
 *
 * Keeping the verdict words and colours here means the badge, the popup and the
 * warning page can never disagree. Colours come from docs/design-system.md.
 *
 * This file only DEFINES things; it does not run anything on its own.
 */

"use strict";

// Where the PhishSecure desktop app listens. It only ever listens on this PC
// (127.0.0.1), never on the network. The API checks our Origin, the Host header and
// the pairing token on every request.
const ENGINE_URL = "http://127.0.0.1:8000";

// The custom header that carries the pairing token (same name as engine/config.py).
const TOKEN_HEADER = "X-PhishSecure-Token";

// How long we wait for the engine before giving up (milliseconds). A timeout
// means "unknown": we never block a website just because the engine is slow.
const TIMEOUTS = {
  health: 2000, // GET /health and /pair-check: instant when the engine is running
  scan: 8000, // POST /scan: may do DNS, Safe Browsing and domain-age lookups
  message: 10000, // POST /check-message: may scan up to 5 links inside the message
  email: 15000, // POST /check-email: up to 5 links, plus the Gemini explanation (10 s max)
};

// Everything the user sees about a verdict: the word in English and Hindi (a colour
// is NEVER shown alone), the colour, and the 4-letter text on the toolbar badge.
const VERDICTS = {
  safe: { en: "Safe", hi: "सुरक्षित", colour: "#1A9E6A", badge: "SAFE" },
  suspicious: { en: "Suspicious", hi: "संदिग्ध", colour: "#D99100", badge: "WARN" },
  dangerous: { en: "Dangerous", hi: "खतरनाक", colour: "#E0245E", badge: "STOP" },
  scam: { en: "Scam", hi: "धोखाधड़ी", colour: "#E0245E", badge: "STOP" },
  // Not verdicts, but states the badge and popup also show:
  checking: { en: "Checking…", hi: "जाँच हो रही है…", colour: "#8A97A6", badge: "…" },
  offline: { en: "Engine offline", hi: "ऐप बंद है", colour: "#8A97A6", badge: "OFF" },
  unpaired: { en: "Not paired", hi: "जोड़ा नहीं गया", colour: "#8A97A6", badge: "PAIR" },
  notChecked: { en: "Not checked", hi: "जाँच नहीं हुई", colour: "#8A97A6", badge: "" },
};

/**
 * Should this URL be checked at all?
 * Only normal web pages (http/https). We skip chrome:// pages, our own extension
 * pages, file:// URLs, and the PhishSecure engine itself on this PC.
 */
function isCheckableUrl(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch (error) {
    return false; // not a valid URL
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return false;
  }
  const host = parsed.hostname;
  return host !== "127.0.0.1" && host !== "localhost" && host !== "[::1]";
}

/** The host name of a URL ("" if the URL can't be parsed). */
function hostOf(url) {
  try {
    return new URL(url).hostname;
  } catch (error) {
    return "";
  }
}

/** Points as text: "+60" for points that add risk, "-20" for points that reduce it. */
function formatPoints(points) {
  return points > 0 ? "+" + points : String(points);
}

/**
 * Build one DOM element. We ALWAYS set text with textContent, never innerHTML, so
 * text from the engine or from a URL can never be turned into HTML/script.
 *   el("p", "muted", "Hello")  →  <p class="muted">Hello</p>
 */
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined && text !== null) {
    node.textContent = String(text);
  }
  return node;
}

/**
 * A verdict chip: coloured pill with the verdict word (and score if given).
 * Used by both the popup and the warning page.
 */
function verdictChip(verdictKey, score) {
  const info = VERDICTS[verdictKey] || VERDICTS.notChecked;
  let label = info.en + " · " + info.hi;
  if (typeof score === "number") {
    label += " · " + score + "/100";
  }
  const chip = el("span", "chip", label);
  chip.style.backgroundColor = info.colour;
  return chip;
}

/**
 * The list of reasons: points on the left, English text, Hindi text underneath.
 * `reasons` comes from the engine: [{points, text_en, text_hi, ...}, ...]
 */
function reasonList(reasons, limit) {
  const list = el("ul", "reasons");
  for (const reason of reasons.slice(0, limit)) {
    const item = el("li", "reason");
    const points = el("span", "points", formatPoints(reason.points));
    points.classList.add(reason.points > 0 ? "points-bad" : "points-good");
    const texts = el("div", "reason-text");
    texts.appendChild(el("p", "en", reason.text_en));
    texts.appendChild(el("p", "hi", reason.text_hi));
    item.appendChild(points);
    item.appendChild(texts);
    list.appendChild(item);
  }
  return list;
}

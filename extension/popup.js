/*
 * popup.js — the toolbar popup.
 *
 * The popup never talks to the engine directly. It asks background.js with
 * chrome.runtime.sendMessage({ type: ... }), and background.js (the only file with
 * network code) answers. Every piece of text is set with textContent.
 *
 * Steps when the popup opens:
 *   1. Ask for the engine status → show Online/Offline, and the pairing box if needed.
 *   2. If online and paired → show the current tab's verdict and the message checker.
 */

"use strict";

/** Shortcut for document.getElementById. */
function $(id) {
  return document.getElementById(id);
}

/** Show or hide a section. */
function setVisible(id, visible) {
  $(id).classList.toggle("hidden", !visible);
}

/** Send a message to background.js and wait for its answer. */
function ask(message) {
  return chrome.runtime.sendMessage(message);
}

// =====================================================================
// 1. Engine status + pairing
// =====================================================================

async function refreshStatus() {
  const status = await ask({ type: "status" });
  const online = status && status.engine === "online";

  const chip = $("engine-chip");
  chip.textContent = online ? "Engine online" : "Engine offline";
  chip.style.backgroundColor = online ? VERDICTS.safe.colour : VERDICTS.offline.colour;

  setVisible("offline", !online);
  setVisible("pair", online && !status.paired);
  setVisible("site", online && status.paired);
  setVisible("message", online && status.paired);
  setVisible("pairing-info", online && status.paired);

  if (online && status.paired) {
    await showCurrentTab();
  }
}

/** Messages shown under the Pair button, in English and Hindi. */
const PAIR_ERRORS = {
  format: "That is not a pairing token. Copy it again from the app. / यह सही टोकन नहीं है।",
  wrong: "The app did not accept this token. Copy it again. / ऐप ने यह टोकन स्वीकार नहीं किया।",
  offline: "The PhishSecure app is not running. / PhishSecure ऐप बंद है।",
};

$("pair-button").addEventListener("click", async () => {
  const button = $("pair-button");
  button.disabled = true;
  $("pair-status").textContent = "Pairing… / जोड़ा जा रहा है…";
  const answer = await ask({ type: "pair", token: $("token-input").value });
  button.disabled = false;
  if (answer && answer.ok) {
    $("token-input").value = ""; // don't leave the secret sitting in the box
    $("pair-status").textContent = "Paired. / जुड़ गया।";
    await refreshStatus();
  } else {
    $("pair-status").textContent = PAIR_ERRORS[(answer && answer.reason) || "offline"];
  }
});

// Pressing Enter in the token box = clicking Pair.
$("token-input").addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    $("pair-button").click();
  }
});

$("unpair-button").addEventListener("click", async () => {
  await ask({ type: "unpair" });
  await refreshStatus();
});

// =====================================================================
// 2. The current tab's verdict
// =====================================================================

/** The tab the user is looking at (the popup belongs to the current window). */
async function activeTab() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs[0];
}

/** Draw the "This website" section from a tab entry (see background.js, section 2). */
function showSite(entry) {
  const holder = $("site-reasons");
  holder.replaceChildren();
  $("site-hi").textContent = "";

  if (!entry || entry.state === "notChecked") {
    $("site-chip").replaceChildren(verdictChip("notChecked"));
    $("site-en").textContent = "PhishSecure only checks normal websites (http / https).";
    return;
  }
  if (entry.state !== "ok") {
    // "checking", "offline" or "unpaired"
    $("site-chip").replaceChildren(verdictChip(entry.state));
    $("site-en").textContent = "";
    return;
  }
  const result = entry.result;
  $("site-chip").replaceChildren(verdictChip(result.verdict, result.score));
  $("site-en").textContent = result.explanation.en;
  $("site-hi").textContent = result.explanation.hi;
  if (result.reasons.length > 0) {
    holder.appendChild(reasonList(result.reasons, 3)); // top 3 reasons only
  }
}

async function showCurrentTab() {
  const tab = await activeTab();
  if (!tab) {
    return;
  }
  // On our own warning page, show the blocked site, not "chrome-extension://...".
  let url = tab.url || "";
  const warningPage = chrome.runtime.getURL("warning.html");
  if (url.startsWith(warningPage)) {
    url = new URL(url).searchParams.get("url") || url;
  }
  $("site-host").textContent = hostOf(url) || url;

  const entry = await ask({ type: "tabState", tabId: tab.id, url: tab.url });
  showSite(entry);

  // If the check is still running, wait for background.js to store the answer.
  // This is event-driven: chrome.storage.onChanged fires when the entry changes,
  // so the popup never has to poll.
  const key = "tab:" + tab.id;
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "session" && changes[key] && changes[key].newValue) {
      showSite(changes[key].newValue);
    }
  });
}

// =====================================================================
// 3. Message checker
// =====================================================================

$("message-button").addEventListener("click", async () => {
  const text = $("message-input").value.trim();
  const status = $("message-status");
  const holder = $("message-result");
  holder.replaceChildren();

  if (!text) {
    status.textContent = "Paste a message first. / पहले मैसेज पेस्ट करें।";
    return;
  }
  $("message-button").disabled = true;
  status.textContent = "Checking… / जाँच हो रही है…";

  const answer = await ask({ type: "checkMessage", text });
  $("message-button").disabled = false;

  if (!answer || answer.state !== "ok") {
    status.textContent =
      answer && answer.state === "unpaired"
        ? "Not paired with the app. / ऐप से जोड़ा नहीं गया।"
        : "The check failed. Is the app running? / जाँच नहीं हो सकी।";
    return;
  }
  const result = answer.data;
  status.textContent = "Done. The message was not saved.";
  holder.appendChild(verdictChip(result.verdict, result.score));
  holder.appendChild(el("p", "status-line", result.explanation.en));
  holder.appendChild(el("p", "hi status-line", result.explanation.hi));
  if (result.reasons.length > 0) {
    holder.appendChild(reasonList(result.reasons, 5));
  }
});

// Start.
refreshStatus();

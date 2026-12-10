/*
 * background.js — the extension's service worker (Manifest V3).
 *
 * What it does:
 *   1. NAVIGATION HOOK: when a tab starts going to a website, it asks the
 *      PhishSecure engine on this PC (POST http://127.0.0.1:8000/scan) for a verdict.
 *   2. BADGE: shows SAFE / WARN / STOP / OFF / PAIR on the toolbar icon for that tab.
 *   3. BLOCK: if the verdict is "dangerous", it sends the tab to warning.html instead.
 *   3b. PAGE CHECK (Layer 5): once a page has loaded, it injects content.js to see if
 *      the page asks for a password or sends a form elsewhere (POST /check-page), and
 *      blocks it too if that makes the verdict "dangerous".
 *   4. MESSAGES: the popup and the warning page ask it to do things (pair, check a
 *      message, "proceed anyway", ...), and gmail_original.js asks it to check an email
 *      (POST /check-email). It is the ONLY file that talks to the engine.
 *
 * Two MV3 rules shape this file:
 *   - The service worker is shut down after ~30 s of inactivity, and all JavaScript
 *     variables are lost. So we keep NO state in global variables. Everything that
 *     must survive goes into chrome.storage:
 *        chrome.storage.local   → the pairing token (kept until the user unpairs)
 *        chrome.storage.session → per-tab verdicts and "proceed anyway" sites
 *                                 (in memory only; cleared when Chrome closes)
 *   - MV3 can't pause a page load while we wait (no blocking webRequest). So we start
 *     the check as early as possible (onBeforeNavigate) and redirect the tab the moment
 *     a "dangerous" answer arrives. A cached answer takes a few milliseconds, which is
 *     normally before the website's own server has even replied.
 *
 * Safety rule: if the engine is off, slow or broken, we NEVER block a website. The
 * badge just turns grey ("OFF").
 */

"use strict";

// Load ENGINE_URL, VERDICTS, isCheckableUrl(), ... from shared.js.
importScripts("shared.js");

// =====================================================================
// 1. Talking to the engine
// =====================================================================

/** The pairing token the user pasted into the popup ("" if not paired yet). */
async function getToken() {
  const stored = await chrome.storage.local.get("token");
  return stored.token || "";
}

/**
 * Call the engine and always return a simple object — this function never throws:
 *   { state: "ok", data }    the engine answered (data = parsed JSON)
 *   { state: "unpaired" }    no token saved, or the engine said the token is wrong (401)
 *   { state: "offline" }     engine not running, timed out, or answered with an error
 *
 * `timeoutMs`: we abort the request after this long (AbortController), so a hung
 * engine can never leave a tab waiting forever.
 */
async function callEngine(path, { method = "GET", body = null, timeoutMs, needsToken = true }) {
  const headers = {};
  if (needsToken) {
    const token = await getToken();
    if (!token) {
      return { state: "unpaired" };
    }
    headers[TOKEN_HEADER] = token; // the secret; never logged anywhere
  }
  if (body !== null) {
    headers["Content-Type"] = "application/json";
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(ENGINE_URL + path, {
      method,
      headers,
      body: body === null ? undefined : JSON.stringify(body),
      signal: controller.signal,
      cache: "no-store",
    });
    if (response.status === 401) {
      return { state: "unpaired" }; // token missing or wrong
    }
    if (!response.ok) {
      // e.g. 403 (origin not allowed) or 500. Treat as "unknown", never "dangerous".
      return { state: "offline", status: response.status };
    }
    return { state: "ok", data: await response.json() };
  } catch (error) {
    // Connection refused (app not running), timeout (AbortError), bad JSON, ...
    return { state: "offline" };
  } finally {
    clearTimeout(timer);
  }
}

// =====================================================================
// 2. Per-tab state in chrome.storage.session
// =====================================================================
// Key "tab:<tabId>" holds what we know about the page in that tab:
//   { url, state: "checking" | "ok" | "offline" | "unpaired" | "notChecked",
//     result: <engine /scan answer, only when state is "ok"> }

function tabKey(tabId) {
  return "tab:" + tabId;
}

async function getTabEntry(tabId) {
  const stored = await chrome.storage.session.get(tabKey(tabId));
  return stored[tabKey(tabId)] || null;
}

async function setTabEntry(tabId, entry) {
  await chrome.storage.session.set({ [tabKey(tabId)]: entry });
}

// When a tab is closed, forget it (keeps session storage small).
chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.session.remove(tabKey(tabId));
});

// "Proceed anyway" list: host names the user chose to open despite the warning.
// Stored in session storage, so it is forgotten when Chrome closes (PRD: session-only).
async function getBypassedHosts() {
  const stored = await chrome.storage.session.get("bypassHosts");
  return stored.bypassHosts || [];
}

async function addBypassedHost(host) {
  const hosts = await getBypassedHosts();
  if (!hosts.includes(host)) {
    hosts.push(host);
    await chrome.storage.session.set({ bypassHosts: hosts });
  }
}

// =====================================================================
// 3. The toolbar badge
// =====================================================================

/** Which VERDICTS key describes this tab entry? ("safe", "offline", "checking", ...) */
function badgeKeyFor(entry) {
  if (!entry) {
    return "notChecked";
  }
  if (entry.state === "ok") {
    return entry.result.verdict; // "safe" | "suspicious" | "dangerous"
  }
  return entry.state; // "checking" | "offline" | "unpaired" | "notChecked"
}

/** Show the badge for one tab. Badge text and tooltip always include the verdict word. */
async function showBadge(tabId, entry) {
  const info = VERDICTS[badgeKeyFor(entry)];
  let title = "PhishSecure: " + info.en + " / " + info.hi;
  if (entry && entry.state === "ok") {
    title += " (" + entry.result.score + "/100)";
  }
  try {
    await chrome.action.setBadgeText({ tabId, text: info.badge });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: info.colour });
    await chrome.action.setBadgeTextColor({ tabId, color: "#FFFFFF" });
    await chrome.action.setTitle({ tabId, title });
  } catch (error) {
    // The tab was closed while we were checking. Nothing to update.
  }
}

// =====================================================================
// 4. The navigation hook
// =====================================================================

/**
 * Check the website a tab is going to, update the badge, and block it if dangerous.
 *   tabId:   the tab
 *   url:     where it is going
 *   options.allowBlock: false when the popup asks for a check (just show, don't redirect)
 */
async function checkTab(tabId, url, options = { allowBlock: true }) {
  if (url.startsWith(chrome.runtime.getURL("warning.html"))) {
    // This is OUR redirect to the warning page. Keep the stored "dangerous" result
    // (the warning page reads it) and the red STOP badge.
    return getTabEntry(tabId);
  }
  if (!isCheckableUrl(url)) {
    const entry = { url, state: "notChecked" };
    await setTabEntry(tabId, entry);
    await showBadge(tabId, entry);
    return entry;
  }

  // Remember that we are checking THIS url, so an older, slower answer for a page the
  // user has already left can be recognised and ignored (see "still on this page?").
  await setTabEntry(tabId, { url, state: "checking" });
  await showBadge(tabId, { state: "checking" });

  const answer = await callEngine("/scan", {
    method: "POST",
    body: { url: url.slice(0, 2048) }, // the API accepts at most 2,048 characters
    timeoutMs: TIMEOUTS.scan,
  });

  // Still on this page? If the user navigated somewhere else meanwhile, a newer
  // check owns this tab now, and this (stale) answer must not change anything.
  const current = await getTabEntry(tabId);
  if (!current || current.url !== url) {
    return null;
  }

  const entry =
    answer.state === "ok"
      ? { url, state: "ok", result: answer.data }
      : { url, state: answer.state }; // "offline" or "unpaired": never blocks
  await setTabEntry(tabId, entry);
  await showBadge(tabId, entry);

  if (options.allowBlock && entry.state === "ok" && entry.result.verdict === "dangerous") {
    const bypassed = await getBypassedHosts();
    if (!bypassed.includes(hostOf(url))) {
      await showWarningPage(tabId, url);
      return entry;
    }
  }
  // Layer 5: if the page finished loading BEFORE this answer arrived (a slow first-time
  // check), onCompleted has already fired and skipped it, so start the page check now.
  if (options.allowBlock && entry.state === "ok") {
    try {
      const tab = await chrome.tabs.get(tabId);
      if (tab.status === "complete" && tab.url === url) {
        await checkPage(tabId, url);
      }
    } catch (error) {
      // The tab was closed.
    }
  }
  return entry;
}

/** Replace the tab's page with our warning page. The blocked URL goes in the query. */
async function showWarningPage(tabId, url) {
  const warningUrl = chrome.runtime.getURL("warning.html") + "?url=" + encodeURIComponent(url);
  try {
    await chrome.tabs.update(tabId, { url: warningUrl });
  } catch (error) {
    // The tab was closed. Nothing to block.
  }
}

/**
 * Has this tab already been checked (or is being checked) for exactly this URL?
 * Several Chrome events fire for one navigation; this stops us scanning it 2-3 times.
 */
async function alreadyHandled(tabId, url) {
  const entry = await getTabEntry(tabId);
  return entry !== null && entry.url === url;
}

// (a) The earliest moment: the tab is ABOUT to navigate (before any request is sent).
//     frameId 0 = the main page; we ignore iframes (ads, embedded videos, ...).
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0) {
    return;
  }
  checkTab(details.tabId, details.url);
});

// (b) The page was committed (started showing). If the server REDIRECTED to another
//     URL, this is the first time we see the final URL, so check it too. If we already
//     have an answer for this URL, just show its badge again.
chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0) {
    return;
  }
  if (await alreadyHandled(details.tabId, details.url)) {
    await showBadge(details.tabId, await getTabEntry(details.tabId));
  } else {
    checkTab(details.tabId, details.url);
  }
});

// (c) Backstop: the tab's URL changed in a way the two events above didn't report
//     (e.g. a page Chrome pre-loaded in the background was switched in).
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo) => {
  if (changeInfo.url && !(await alreadyHandled(tabId, changeInfo.url))) {
    checkTab(tabId, changeInfo.url);
  }
});

// =====================================================================
// 4b. Layer 5: the page check, after the page has loaded
// =====================================================================

/** Did the engine mark this URL as an official site (Layer 1)? Then skip the page check. */
function isOfficialResult(result) {
  return result.reasons.some((r) => r.code === "official_site" || r.code === "official_suffix");
}

/**
 * Read the loaded page with content.js and ask the engine (POST /check-page) whether
 * what the page asks for changes the verdict. Runs once per finished page load.
 */
async function checkPage(tabId, url) {
  const entry = await getTabEntry(tabId);
  // Only when we already have a URL verdict for exactly this page, it isn't already
  // "dangerous" (then the warning page is showing), and it isn't an official site.
  if (!entry || entry.url !== url || entry.state !== "ok") {
    return;
  }
  if (entry.result.verdict === "dangerous" || isOfficialResult(entry.result)) {
    return;
  }

  let facts;
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId, frameIds: [0] },
      files: ["content.js"],
    });
    facts = results && results[0] ? results[0].result : null;
  } catch (error) {
    return; // e.g. the Chrome Web Store or an error page: scripts are not allowed there
  }
  // Nothing to judge: no password box and no form sending data anywhere.
  if (!facts || (!facts.hasPassword && facts.formTargets.length === 0)) {
    return;
  }

  const answer = await callEngine("/check-page", {
    method: "POST",
    body: {
      url: url.slice(0, 2048),
      title: String(facts.title || "").slice(0, 300),
      has_password: Boolean(facts.hasPassword),
      form_targets: facts.formTargets.slice(0, 10).map((t) => String(t).slice(0, 2048)),
    },
    timeoutMs: TIMEOUTS.scan,
  });
  if (answer.state !== "ok") {
    return; // engine off or slow: keep the URL verdict, never block
  }
  // Still on this page? (same "stale answer" rule as checkTab)
  const current = await getTabEntry(tabId);
  if (!current || current.url !== url) {
    return;
  }
  const updated = { url, state: "ok", result: answer.data };
  await setTabEntry(tabId, updated);
  await showBadge(tabId, updated);

  if (answer.data.verdict === "dangerous") {
    const bypassed = await getBypassedHosts();
    if (!bypassed.includes(hostOf(url))) {
      await showWarningPage(tabId, url);
    }
  }
}

// (d) The main page has finished loading (HTML parsed, images loaded): check it.
chrome.webNavigation.onCompleted.addListener((details) => {
  if (details.frameId !== 0 || !isCheckableUrl(details.url)) {
    return;
  }
  checkPage(details.tabId, details.url);
});

// Right after install: until the user pairs, show a grey "PAIR" badge on every tab.
chrome.runtime.onInstalled.addListener(async () => {
  if (!(await getToken())) {
    const info = VERDICTS.unpaired;
    await chrome.action.setBadgeText({ text: info.badge });
    await chrome.action.setBadgeBackgroundColor({ color: info.colour });
    await chrome.action.setBadgeTextColor({ color: "#FFFFFF" });
  }
});

// =====================================================================
// 5. Messages from the popup and the warning page
// =====================================================================
// Pages send { type: "...", ... } with chrome.runtime.sendMessage. Websites can't send
// us messages (we declare no "externally_connectable"). Two kinds of sender:
//   - our own pages (popup.html, warning.html): every message type below;
//     "proceed", "goBack" and "warningData" are also checked to come from warning.html.
//   - our content script on Gmail's "Show original" page: ONLY "checkEmail".

/** Is this message from one of our own extension pages (popup or warning page)? */
function isFromOurPages(sender) {
  return (
    sender.id === chrome.runtime.id &&
    Boolean(sender.url) &&
    sender.url.startsWith(chrome.runtime.getURL(""))
  );
}

/**
 * Is this message from gmail_original.js, running in a tab on Gmail's "Show original"
 * page (host mail.google.com, address contains view=om)? We check the tab's real URL
 * that Chrome reports, not anything the message itself claims.
 */
function isFromGmailOriginal(sender) {
  if (sender.id !== chrome.runtime.id || !sender.tab || !sender.url) {
    return false;
  }
  try {
    const page = new URL(sender.url);
    return (
      page.protocol === "https:" &&
      page.hostname === "mail.google.com" &&
      page.searchParams.get("view") === "om"
    );
  } catch (error) {
    return false;
  }
}

/** Is this message from our warning page (and not, say, the popup)? */
function isFromWarningPage(sender) {
  return Boolean(sender.url && sender.url.startsWith(chrome.runtime.getURL("warning.html")));
}

/** Engine status for the popup: is it running, and is our token accepted? */
async function engineStatus() {
  const health = await callEngine("/health", { timeoutMs: TIMEOUTS.health, needsToken: false });
  if (health.state !== "ok") {
    return { engine: "offline", paired: Boolean(await getToken()) };
  }
  const pairing = await callEngine("/pair-check", { timeoutMs: TIMEOUTS.health });
  return { engine: "online", paired: pairing.state === "ok", services: health.data.services };
}

/** Save a token pasted by the user, but only after the engine confirms it is right. */
async function pair(rawToken) {
  const token = String(rawToken || "").trim();
  // The app makes 64 hex characters (32 random bytes). Reject anything else early.
  if (!/^[0-9a-f]{64}$/i.test(token)) {
    return { ok: false, reason: "format" };
  }
  const health = await callEngine("/health", { timeoutMs: TIMEOUTS.health, needsToken: false });
  if (health.state !== "ok") {
    return { ok: false, reason: "offline" };
  }
  // Try the token once WITHOUT saving it yet.
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUTS.health);
  try {
    const response = await fetch(ENGINE_URL + "/pair-check", {
      headers: { [TOKEN_HEADER]: token },
      signal: controller.signal,
      cache: "no-store",
    });
    if (!response.ok) {
      return { ok: false, reason: "wrong" };
    }
  } catch (error) {
    return { ok: false, reason: "offline" };
  } finally {
    clearTimeout(timer);
  }
  await chrome.storage.local.set({ token });
  await chrome.action.setBadgeText({ text: "" }); // remove the global "PAIR" badge
  return { ok: true };
}

/**
 * What the popup shows for a tab. If we already have (or are still getting) an answer
 * for this URL, return it as it is: when a "checking" entry later becomes a verdict,
 * the popup sees the change through chrome.storage.onChanged. Starting a second check
 * here would make the first one look "stale" and it would then not block the page.
 *
 * Only if we know nothing about the URL (e.g. the tab was opened before the extension
 * was installed or paired) do we check it now, without redirecting the tab.
 */
async function stateForTab(tabId, url) {
  const entry = await getTabEntry(tabId);
  if (entry && entry.url === url) {
    return entry;
  }
  return (await checkTab(tabId, url, { allowBlock: false })) || { url, state: "checking" };
}

/** Handle one message. Returns the reply (or undefined for no reply). */
async function handleMessage(message, sender) {
  // The Gmail content script may ask for exactly one thing: an email check.
  if (message.type === "checkEmail") {
    if (!isFromGmailOriginal(sender)) {
      return null;
    }
    const raw = String(message.raw || "").slice(0, 1000000); // API limit: 1 MB
    return callEngine("/check-email", {
      method: "POST",
      body: { raw },
      timeoutMs: TIMEOUTS.email,
    });
  }
  // Everything else is only for our own pages (popup, warning page).
  if (!isFromOurPages(sender)) {
    return null;
  }

  switch (message.type) {
    case "status":
      return engineStatus();

    case "pair":
      return pair(message.token);

    case "unpair":
      await chrome.storage.local.remove("token");
      return { ok: true };

    case "tabState":
      return stateForTab(message.tabId, message.url);

    case "checkMessage": {
      const text = String(message.text || "").slice(0, 5000); // API limit: 5,000 chars
      return callEngine("/check-message", {
        method: "POST",
        body: { text },
        timeoutMs: TIMEOUTS.message,
      });
    }

    case "warningData": {
      // The warning page asks for the verdict that made us block its URL.
      if (!isFromWarningPage(sender)) {
        return null;
      }
      const entry = await getTabEntry(sender.tab.id);
      if (entry && entry.state === "ok" && entry.url === message.url) {
        return entry; // normal case: we stored the result just before redirecting
      }
      // Session storage was cleared (rare): ask the engine again.
      return callEngine("/scan", {
        method: "POST",
        body: { url: String(message.url).slice(0, 2048) },
        timeoutMs: TIMEOUTS.scan,
      }).then((answer) => (answer.state === "ok" ? { state: "ok", result: answer.data } : answer));
    }

    case "proceed": {
      // "Proceed anyway (not recommended)": allowed only from our warning page, and
      // only for normal web URLs. The site is trusted until Chrome is closed.
      if (!isFromWarningPage(sender) || !isCheckableUrl(message.url)) {
        return { ok: false };
      }
      await addBypassedHost(hostOf(message.url));
      await chrome.tabs.update(sender.tab.id, { url: message.url });
      return { ok: true };
    }

    case "goBack":
      // "Go back to safety": open Chrome's New Tab page in this tab. (Going "back" in
      // history could land on the dangerous page again.)
      if (isFromWarningPage(sender)) {
        await chrome.tabs.update(sender.tab.id, { url: "chrome://newtab/" });
      }
      return { ok: true };

    default:
      return undefined;
  }
}

// Chrome's message API is callback-based: returning `true` tells Chrome that we will
// call sendResponse later (after our async work finishes).
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender).then(sendResponse, () => sendResponse(null));
  return true;
});

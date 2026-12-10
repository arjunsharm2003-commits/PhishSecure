/*
 * gmail_original.js — content script for Gmail's "Show original" page ONLY.
 *
 * manifest.json runs this file only on mail.google.com pages whose address contains
 * "view=om" (that is the "Show original" page: More (⋮) > Show original). It never
 * runs on the inbox or on any other site.
 *
 * What it does:
 *   1. Reads the raw email text that Gmail shows on that page (headers + body).
 *   2. Sends it to background.js, which passes it to the PhishSecure app on this PC
 *      (POST http://127.0.0.1:8000/check-email). Content scripts can't call the app
 *      themselves (the page's own rules would block it), and only background.js holds
 *      the pairing token.
 *   3. Shows a verdict banner at the top of the page: Safe / Suspicious / Dangerous,
 *      the English + Hindi explanation and the reasons.
 *
 * Privacy: the email goes only to the app on this PC (127.0.0.1), never to the internet.
 * Safety: the email is never rendered as HTML. Every text uses textContent (el() in
 * shared.js), so nothing in the email or in the answer can run as code on this page.
 * Styles come from gmail_banner.css; every class starts with "ps-" or sits inside
 * #phishsecure-banner, so we don't break Gmail and Gmail doesn't break us.
 */

"use strict";

// The engine rejects emails over 1 MB (docs/security.md). The headers come first,
// so a cut-off body still leaves everything the sender checks need.
const MAX_EMAIL_CHARS = 1000000;
// If Gmail fills the page in late, wait at most this long for the email text.
const WAIT_FOR_TEXT_MS = 10000;
// Reasons shown before the "Show all reasons" toggle.
const TOP_REASONS = 3;

// =====================================================================
// 1. Find the raw email on the page
// =====================================================================

/**
 * The raw email text, or "" if it isn't on the page (yet).
 * Gmail shows it in <pre id="raw_message_text">. If Gmail ever renames that, we fall
 * back to the longest <pre> block on the page.
 */
function findRawEmail() {
  const pre = document.getElementById("raw_message_text");
  if (pre && pre.textContent.trim()) {
    return pre.textContent;
  }
  let longest = "";
  for (const block of document.querySelectorAll("pre")) {
    if (block.textContent.length > longest.length) {
      longest = block.textContent;
    }
  }
  // An email's headers always contain "From:". Anything else isn't the email.
  return /^from:/im.test(longest) ? longest : "";
}

/**
 * Call onFound(text) as soon as the email text is on the page. Event-driven: a
 * MutationObserver tells us when the page changes (no polling loop). Gives up after
 * WAIT_FOR_TEXT_MS and calls onFound("").
 */
function whenEmailReady(onFound) {
  const text = findRawEmail();
  if (text) {
    onFound(text);
    return;
  }
  const observer = new MutationObserver(() => {
    const found = findRawEmail();
    if (found) {
      observer.disconnect();
      clearTimeout(timer);
      onFound(found);
    }
  });
  const timer = setTimeout(() => {
    observer.disconnect();
    onFound("");
  }, WAIT_FOR_TEXT_MS);
  observer.observe(document.documentElement, { childList: true, subtree: true });
}

// =====================================================================
// 2. The banner
// =====================================================================

/** Create the (empty) banner once, at the very top of the page. */
function getBanner() {
  let banner = document.getElementById("phishsecure-banner");
  if (!banner) {
    banner = el("section", "ps-banner");
    banner.id = "phishsecure-banner";
    banner.setAttribute("role", "region");
    banner.setAttribute("aria-label", "PhishSecure email check");
    banner.setAttribute("aria-live", "polite"); // screen readers hear the verdict arrive
    document.body.prepend(banner);
  }
  return banner;
}

/** The top row: product name, verdict chip (if any) and a close button. */
function headerRow(verdictKey, score) {
  const row = el("div", "ps-header");
  const name = el("div", "ps-title");
  name.appendChild(el("strong", "", "PhishSecure email check"));
  name.appendChild(el("span", "hi ps-title-hi", "ईमेल जाँच"));
  row.appendChild(name);
  if (verdictKey) {
    row.appendChild(verdictChip(verdictKey, score));
  }
  const close = el("button", "ps-close", "×");
  close.type = "button";
  close.setAttribute("aria-label", "Close / बंद करें");
  close.addEventListener("click", () => getBanner().remove());
  row.appendChild(close);
  return row;
}

/**
 * A simple banner with one English line and one Hindi line (checking, offline, ...).
 * `tone` picks the colour: "neutral" (grey) or a verdict key.
 */
function showNotice(tone, english, hindi) {
  const banner = getBanner();
  banner.replaceChildren();
  banner.className = "ps-banner ps-" + tone;
  banner.appendChild(headerRow(null));
  banner.appendChild(el("p", "en ps-line", english));
  banner.appendChild(el("p", "hi ps-line", hindi));
}

/** The full result: chip, explanation (EN + HI), top reasons, the rest behind a toggle. */
function showResult(result) {
  const banner = getBanner();
  banner.replaceChildren();
  banner.className = "ps-banner ps-" + result.verdict;
  banner.appendChild(headerRow(result.verdict, result.score));

  banner.appendChild(el("p", "en ps-explanation", result.explanation.en));
  banner.appendChild(el("p", "hi ps-explanation", result.explanation.hi));

  const reasons = result.reasons || [];
  banner.appendChild(reasonList(reasons, TOP_REASONS));
  if (reasons.length > TOP_REASONS) {
    const more = el("details", "ps-more");
    const count = reasons.length - TOP_REASONS;
    more.appendChild(el("summary", "", "Show " + count + " more reason(s) / और कारण देखें"));
    more.appendChild(reasonList(reasons.slice(TOP_REASONS), count));
    banner.appendChild(more);
  }

  banner.appendChild(
    el(
      "p",
      "muted ps-footer",
      "Checked on this PC by the PhishSecure app. Warnings are also saved in the app's History tab."
    )
  );
  banner.appendChild(
    el("p", "hi ps-footer", "यह जाँच आपके PC पर हुई। चेतावनियाँ ऐप के History टैब में भी दिखेंगी।")
  );
}

// =====================================================================
// 3. Run once when the page has loaded
// =====================================================================

async function checkThisEmail() {
  showNotice("neutral", "Checking this email…", "इस ईमेल की जाँच हो रही है…");

  whenEmailReady(async (raw) => {
    if (!raw.trim()) {
      showNotice(
        "neutral",
        "Couldn't find the email text on this page.",
        "इस पेज पर ईमेल का टेक्स्ट नहीं मिला।"
      );
      return;
    }

    let answer;
    try {
      answer = await chrome.runtime.sendMessage({
        type: "checkEmail",
        raw: raw.slice(0, MAX_EMAIL_CHARS),
      });
    } catch (error) {
      answer = null; // the extension was reloaded or updated while this page was open
    }

    if (answer && answer.state === "ok") {
      showResult(answer.data);
    } else if (answer && answer.state === "unpaired") {
      showNotice(
        "neutral",
        "PhishSecure isn't paired yet: click the PhishSecure icon in Chrome's toolbar to pair it, then reload this page.",
        "PhishSecure अभी जुड़ा नहीं है: Chrome टूलबार में PhishSecure आइकन पर क्लिक करके जोड़ें, फिर पेज रीलोड करें।"
      );
    } else if (answer && answer.status === 400) {
      showNotice(
        "neutral",
        "This doesn't look like an email (no sender address found).",
        "यह ईमेल नहीं लगता (भेजने वाले का पता नहीं मिला)।"
      );
    } else {
      // Offline, timeout or any error: "unknown", never "dangerous".
      showNotice(
        "neutral",
        "The PhishSecure app isn't running, so this email wasn't checked. Start it and reload this page.",
        "PhishSecure ऐप चालू नहीं है, इसलिए इस ईमेल की जाँच नहीं हुई। ऐप चालू करके पेज रीलोड करें।"
      );
    }
  });
}

checkThisEmail();

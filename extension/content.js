/*
 * content.js — Layer 5 page check. Reads three facts from the page that just loaded.
 *
 * It is NOT listed in manifest.json. background.js injects it into the main frame
 * with chrome.scripting.executeScript (the "scripting" permission + "<all_urls>" host
 * access we already have) once a page has finished loading. The value of the last
 * expression in this file is handed back to background.js as the injection result.
 *
 * What it reads (and nothing else):
 *   title        the page title, cut to 300 characters
 *   hasPassword  is there a password box (<input type="password">) on the page?
 *   formTargets  where the page's POST forms send what you type (full addresses)
 *
 * It does not read what you type, cookies, or any other page text, and it changes
 * nothing on the page. background.js passes the facts only to the PhishSecure app
 * on this PC (127.0.0.1), which decides the score.
 */

(() => {
  "use strict";

  const MAX_TITLE_CHARS = 300; // same limits as the engine's /check-page API
  const MAX_FORMS = 10;

  const hasPassword = document.querySelector('input[type="password" i]') !== null;

  const formTargets = [];
  for (const form of document.forms) {
    if (formTargets.length >= MAX_FORMS) {
      break;
    }
    // form.method is "get" or "post" (lowercase). The PRD rule is about forms that
    // POST data; GET forms (search boxes) only put words into the address.
    // getAttribute("action") is the raw text; form.action is the full address the
    // browser would really use (relative paths resolved), which is what we need.
    if (form.method === "post" && form.getAttribute("action")) {
      formTargets.push(String(form.action).slice(0, 2048));
    }
  }

  return {
    title: String(document.title || "").slice(0, MAX_TITLE_CHARS),
    hasPassword,
    formTargets,
  };
})();

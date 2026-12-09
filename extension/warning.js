/*
 * warning.js — fills in warning.html.
 *
 * 1. Read the blocked URL from our own query string (?url=...).
 * 2. Ask background.js for the verdict it stored before redirecting here.
 * 3. Show the score dial, the verdict chip, the English + Hindi explanation and the
 *    reasons. Every piece of text is set with textContent (see el() in shared.js).
 * 4. "Go back to safety" → New Tab page.  "Proceed anyway" → asks for confirmation,
 *    then background.js remembers the site until Chrome closes and opens it.
 */

"use strict";

// --- 1. The blocked URL -----------------------------------------------------
// URLSearchParams decodes the ?url= value for us. We only ever DISPLAY it as text.
const blockedUrl = new URLSearchParams(window.location.search).get("url") || "";
document.getElementById("blocked-url").textContent = blockedUrl || "(unknown address)";

// --- 3. Drawing helpers -------------------------------------------------------

/**
 * The score dial. Both circles in warning.html are rotated 135° so the arc starts at
 * the bottom-left. A stroke-dasharray of "<drawn length> <gap>" draws only part of
 * the circle: 75% of the circumference = a 270° arc.
 */
function drawDial(score, colour) {
  const radius = 56;
  const circumference = 2 * Math.PI * radius;
  const arcLength = circumference * 0.75; // 270° out of 360°
  const filled = arcLength * (Math.min(Math.max(score, 0), 100) / 100);

  const track = document.querySelector(".dial-track");
  track.setAttribute("stroke-dasharray", arcLength + " " + circumference);

  const fill = document.getElementById("dial-fill");
  fill.setAttribute("stroke-dasharray", filled + " " + circumference);
  fill.style.stroke = colour;

  document.getElementById("score").textContent = String(score);
  document.getElementById("dial").setAttribute("aria-label", "Risk score " + score + " out of 100");
}

/** Show the engine's answer (result = the /scan response). */
function showResult(result) {
  const info = VERDICTS[result.verdict] || VERDICTS.dangerous;
  drawDial(result.score, info.colour);

  const chipHolder = document.getElementById("chip-holder");
  chipHolder.replaceChildren(verdictChip(result.verdict, result.score));

  document.getElementById("explanation-en").textContent = result.explanation.en;
  document.getElementById("explanation-hi").textContent = result.explanation.hi;

  const holder = document.getElementById("reasons-holder");
  if (result.reasons.length === 0) {
    holder.replaceChildren(el("p", "muted", "No details were given."));
  } else {
    holder.replaceChildren(reasonList(result.reasons, 10));
  }
}

/** The verdict couldn't be loaded (engine stopped right after blocking, ...). */
function showUnavailable() {
  drawDial(0, VERDICTS.offline.colour);
  document.getElementById("score").textContent = "?";
  document.getElementById("explanation-en").textContent =
    "PhishSecure blocked this website, but the details could not be loaded. " +
    "Is the PhishSecure app still running?";
  document.getElementById("explanation-hi").textContent =
    "PhishSecure ने यह वेबसाइट रोकी, पर जानकारी लोड नहीं हो सकी। क्या PhishSecure ऐप चल रहा है?";
}

// --- 2. Load the verdict ------------------------------------------------------
async function load() {
  const answer = await chrome.runtime.sendMessage({ type: "warningData", url: blockedUrl });
  if (answer && answer.state === "ok") {
    showResult(answer.result);
  } else {
    showUnavailable();
  }
}

// --- 4. The two actions ---------------------------------------------------------
document.getElementById("go-back").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "goBack" });
});

document.getElementById("proceed").addEventListener("click", async (event) => {
  event.preventDefault(); // it's a link: don't jump to "#"
  const sure = window.confirm(
    "This website looks dangerous. Open it anyway?\n" +
      "PhishSecure will not block this site again until you close Chrome.\n\n" +
      "यह वेबसाइट खतरनाक लगती है। क्या फिर भी खोलें?"
  );
  if (sure) {
    await chrome.runtime.sendMessage({ type: "proceed", url: blockedUrl });
  }
});

load();

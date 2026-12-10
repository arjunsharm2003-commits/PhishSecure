// Safety for the demo: the login form must NEVER send anything anywhere.
// (Its action address is a reserved .example name that can't exist anyway.)
"use strict";

document.getElementById("login").addEventListener("submit", (event) => {
  event.preventDefault();
  const message = document.getElementById("demo-message");
  message.textContent =
    "Demo only: nothing was sent. A real phishing page would now steal what you typed.";
  message.hidden = false;
});

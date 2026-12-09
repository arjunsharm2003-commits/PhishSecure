# Project Brief: PhishSecure

> Source document. It captures what was decided in the planning conversation, largely in the founder's own words. `docs/PRD.md`, `docs/tech-stack.md`, `docs/design-system.md` and `docs/security.md` are all derived from it. If something in those files looks wrong, check it against this file.
>
> Generated 2026-12-09. Earlier working name: PhishNetra (renamed to PhishSecure).

## What is this project?

PhishSecure protects Indian internet users from fake bank websites, scam messages, spoofed emails and dangerous downloads, and explains every warning in plain English and Hindi. It has two parts: **PhishSecure Desktop**, a Windows system-tray app that does all the checking, and **PhishSecure Browser Companion**, a Chrome extension that asks the desktop app about every website before it opens.

## Who is it for?

Everyday Indian internet users: people who bank online, use UPI, and get SMS, WhatsApp messages and emails that pretend to come from banks, government services or big brands. A secondary audience is the B.Tech examiners who grade it as a final-year major project.

## Why does it need to exist / what problem does it solve?

Most Indian online fraud starts with something that looks real: a "bank" login page, a KYC-update SMS, an email from "SBI Alerts", or a cracked app that hides malware. Free tools mostly block only sites that someone has already reported, and rarely explain *why* something is dangerous. New scam domains appear and disappear within hours. RBI now requires banks to use the restricted `.bank.in` domain, which gives a strong trust anchor that almost no tool uses yet.

## Scope for this version

A working Windows desktop app plus a Chrome extension, with seven detection layers: official sites list, lookalike detection, an ML URL model, live threat intelligence (one DNS provider: Cloudflare 1.1.1.2), a page check, a download guard, and an email check. Also a scam-message checker, a "Protect my whole PC" DNS switch, a quarantine folder, and English/Hindi explanations. See `PRD.md` for priorities and the cut order.

## Constraints & context

- **Team:** solo (Arjun Sharma). Code is written phase by phase with Claude Code; the founder must be able to explain every file in a viva.
- **Timeline:** about 24 hours. A working product, report, presentation and viva are due by 11 December 2026 (B.Tech CSE Cybersecurity major project, JECRC University).
- **Existing assets/brand:** none. Design uses sensible defaults (see `design-system.md`, marked DEFAULT).
- **Explicitly out of scope:** websites (the college rules don't allow a website as the project), the Gmail API/OAuth, kernel drivers, sandboxing or running page JavaScript, mobile apps, browsers other than Chrome.

## Raw notes

- "A website is not allowed" for the project. A plugin and an app are fine.
- The founder knows Python, Java, C and C++ (not mastered) and has no hands-on web development experience, so keep Python as the main language and keep the JavaScript small and well commented.
- The founder chose a desktop app plus an extension (like AdGuard's app + Browser Assistant) for more control over files and system-wide protection.
- **Use only ONE DNS provider:** Cloudflare 1.1.1.2. Never query several resolvers. This was chosen to keep overhead and traffic minimal.
- "We want real-time protection": no battery or power-saving exceptions. Never skip scanning to save power.
- Above 5 GB, skip the full hash only for plain media. Programs above 5 GB are still hashed and flagged, because attackers pad files to evade scanners (MITRE T1027.001).
- Email: the paste/upload approach is the base, plus a one-click check on Gmail's "Show original" page. No Gmail API.
- Optimise for low CPU and RAM: event-driven only, no polling loops, cache everything, cheapest checks first.
- Demo laptop: Windows 11 Pro with admin rights, Python 3.11+ and Chrome installed.
- Keys available or obtainable: Gemini (Google AI Studio), Google Safe Browsing, VirusTotal (free public API: 4 requests/min, 500/day, non-commercial).

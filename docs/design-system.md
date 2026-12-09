# Design System: PhishSecure

> Generated 2026-12-09. **DEFAULT:** no brand existed, so these are sensible defaults that the founder can adjust. They apply to the warning page, the popup, the Gmail banner and the CustomTkinter app window.

## Brand personality

Calm, trustworthy, clear, serious. PhishSecure speaks like a helpful bank officer, not an alarm siren: short sentences, plain words, no jargon in user-facing text. Danger states must be unmistakable at a glance; safe states stay quiet.

## Colors

| Name | Hex | Usage |
|---|---|---|
| Navy | `#0A2540` | App window background (dark), headers, primary text on light surfaces |
| Navy-2 | `#0F2F50` | Panels and cards on navy |
| Sky | `#8FD3FF` | Primary accent: links, focus rings, active tab, primary buttons on navy |
| Ink | `#14202E` | Body text on light surfaces |
| Paper | `#FFFFFF` | Light surfaces: warning page card, popup, Gmail banner |
| Muted | `#4A5B6D` | Secondary text on light |
| Danger | `#E0245E` | Dangerous verdict, dial fill ≥ 70, quarantine |
| Danger-bg | `#FFF0F4` | Warning page background tint |
| Warn | `#D99100` | Suspicious verdict, 30–69 |
| Warn-bg | `#FFF8E6` | Suspicious banner background |
| Safe | `#1A9E6A` | Safe verdict, < 30, success toasts |
| Safe-bg | `#EEFBF4` | Safe banner background |
| Offline | `#8A97A6` | Engine-offline badge |

Badge colours: green = safe, yellow = suspicious, red = dangerous, grey = engine offline. **Always pair a colour with the verdict word.**

## Typography

- **Headings:** Segoe UI Semibold (Windows system font). Fallback: `system-ui, sans-serif`.
- **Body:** Segoe UI. Fallback: `system-ui, sans-serif`.
- **Hindi:** Nirmala UI (ships with Windows). Fallback: `"Noto Sans Devanagari", sans-serif`.
- **Monospace (URLs, hashes):** Cascadia Mono / Consolas.
- **Scale/notes:** 4 sizes only: 28 px (warning title), 18 px (section/verdict), 15 px (body), 13 px (labels, minimum). Line height 1.5 for body. No remote fonts (MV3 + offline).

## Spacing & layout

- 4 px base unit; common steps 8 / 12 / 16 / 24 / 32.
- Popup width 360 px. Warning page: a centred card, max-width 640 px, on a full-viewport tinted background.
- App window: 900 × 600 default, a left tab rail and a content area. Tables use the full width.
- Border radius 10 px (cards), 8 px (inputs, buttons), 999 px (badges, chips).

## Components & conventions

- **Score dial:** a 270° arc, the number in the centre, "risk / 100" below; the fill colour follows the verdict.
- **Reason row:** points on the left (right-aligned, `+60` in Danger, negative in Safe), text on the right.
- **Buttons:** primary = filled (Sky on navy, Navy on paper); secondary = outline. Minimum height 40 px; visible focus ring (2 px Sky).
- **Warning page actions:** "Go back to safety" (big, primary) · "Proceed anyway (not recommended)" (small text link, never a button).
- **States to always handle:** loading ("Checking…"), engine offline, API key missing (template explanation instead of Gemini), empty history/quarantine.
- **Language:** English first, then the Hindi sentence below it in Nirmala UI.

## Imagery / iconography

- Icon: a simple shield with an eye or check mark, flat and single-colour (16/32/48/128 px PNGs for the extension; ICO for the tray).
- No stock photos, mascots or illustrations of hackers.
- Status icons are plain shapes (check, exclamation, cross) next to the verdict word.

## What to avoid

- Fear tactics, all-caps shouting, flashing or animated warnings.
- Copying any real bank's colours, logo or layout, **including on the demo page** (use the fictional "Bharat Demo Bank").
- Emoji as icons; red/green as the only signal.
- Technical jargon in user-facing text ("SPF fail" → "This email didn't pass the sender's security check").
- Remote fonts, CDNs or external images in the extension.

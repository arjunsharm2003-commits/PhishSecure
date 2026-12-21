# ruff: noqa: E501  (long lines here are diagram label texts; splitting them hurts readability)
"""Draw the report's design diagrams into report/figures/ (matplotlib, 200 dpi).

Run from the project folder:  python report/make_figures.py

Every diagram is drawn on an axis measured in INCHES (1 unit = 1 inch on paper), with
the figure exactly as wide as it will be printed (at most 5.7 inches, the A4 text width
with 1.5" + 1" margins). So font sizes in this file are the real printed sizes.
Black text on white, plain boxes and arrows: readable in black-and-white print.
"""

from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # draw to files, no window
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Circle, Ellipse, FancyBboxPatch, Polygon, Rectangle  # noqa: E402

OUT = Path(__file__).resolve().parent / "figures"
DPI = 200
FS = 7  # default font size (points) inside boxes
WHITE = {"facecolor": "white", "edgecolor": "none", "pad": 0.3}  # label background
plt.rcParams.update({"font.family": "DejaVu Sans", "savefig.facecolor": "white"})


# --- Small drawing helpers ----------------------------------------------------------
def canvas(width: float, height: float):
    """A blank figure where 1 axis unit = 1 inch."""
    fig = plt.figure(figsize=(width, height))
    ax = fig.add_axes((0, 0, 1, 1))
    ax.set_xlim(0, width)
    ax.set_ylim(0, height)
    ax.axis("off")
    return fig, ax


def save(fig, name: str) -> None:
    OUT.mkdir(exist_ok=True)
    fig.savefig(OUT / name, dpi=DPI)
    plt.close(fig)
    print("  saved", name)


def box(ax, x, y, w, h, text, fs=FS, bold=False, fill="white", ls="-", lw=0.9, round_=True,
        align="center"):  # fmt: skip
    """Rectangle centred on (x, y) with text inside."""
    style = "round,pad=0,rounding_size=0.06" if round_ else "square,pad=0"
    ax.add_patch(FancyBboxPatch((x - w / 2, y - h / 2), w, h, boxstyle=style, facecolor=fill,
                                edgecolor="black", linewidth=lw, linestyle=ls))  # fmt: skip
    tx = x if align == "center" else x - w / 2 + 0.06
    ax.text(tx, y, text, ha=align, va="center", fontsize=fs,
            fontweight="bold" if bold else "normal", linespacing=1.25)  # fmt: skip


def frame(ax, x0, y0, x1, y1, title, fs=7.5, ls="-"):
    """A large container rectangle (corners given) with its title at the top-left."""
    ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, facecolor="none", edgecolor="black",
                           linewidth=1.1, linestyle=ls))  # fmt: skip
    ax.text(x0 + 0.06, y1 - 0.06, title, ha="left", va="top", fontsize=fs, fontweight="bold")


def diamond(ax, x, y, w, h, text, fs=FS):
    pts = [(x, y + h / 2), (x + w / 2, y), (x, y - h / 2), (x - w / 2, y)]
    ax.add_patch(Polygon(pts, closed=True, facecolor="white", edgecolor="black", linewidth=0.9))
    ax.text(x, y, text, ha="center", va="center", fontsize=fs, linespacing=1.15)


def ellipse(ax, x, y, w, h, text, fs=FS):
    ax.add_patch(Ellipse((x, y), w, h, facecolor="white", edgecolor="black", linewidth=0.9))
    ax.text(x, y, text, ha="center", va="center", fontsize=fs, linespacing=1.15)


def arrow(ax, x1, y1, x2, y2, text=None, ls="-", both=False, fs=6.3, tx=None, ty=None,
          ha="center", va="center", lw=0.8):  # fmt: skip
    """Straight arrow from (x1, y1) to (x2, y2), with an optional label."""
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                arrowprops={"arrowstyle": "<|-|>" if both else "-|>", "color": "black",
                            "lw": lw, "linestyle": ls, "mutation_scale": 7,
                            "shrinkA": 0, "shrinkB": 0})  # fmt: skip
    if text:
        lx = (x1 + x2) / 2 if tx is None else tx
        ly = (y1 + y2) / 2 if ty is None else ty
        ax.text(lx, ly, text, ha=ha, va=va, fontsize=fs, linespacing=1.15,
                bbox={"facecolor": "white", "edgecolor": "none", "pad": 0.6})  # fmt: skip


def line(ax, pts, ls="-", lw=0.8):
    """A polyline without an arrow head (used for elbow connectors)."""
    xs, ys = zip(*pts, strict=True)
    ax.plot(xs, ys, color="black", linewidth=lw, linestyle=ls)


def elbow(ax, pts, text=None, ls="-", fs=6.3, tx=None, ty=None, ha="center"):
    """Polyline whose LAST segment ends in an arrow head."""
    line(ax, pts[:-1], ls=ls)
    arrow(ax, *pts[-2], *pts[-1], ls=ls)
    if text:
        ax.text(tx, ty, text, ha=ha, va="center", fontsize=fs,
                bbox={"facecolor": "white", "edgecolor": "none", "pad": 0.6})  # fmt: skip


def actor(ax, x, y, name, fs=7):
    """UML stick figure; (x, y) is the centre of the body."""
    ax.add_patch(Circle((x, y + 0.24), 0.07, facecolor="white", edgecolor="black", lw=0.9))
    line(ax, [(x, y + 0.17), (x, y - 0.07)])
    line(ax, [(x - 0.14, y + 0.08), (x + 0.14, y + 0.08)])
    line(ax, [(x, y - 0.07), (x - 0.11, y - 0.25)])
    line(ax, [(x, y - 0.07), (x + 0.11, y - 0.25)])
    ax.text(x, y - 0.33, name, ha="center", va="top", fontsize=fs, linespacing=1.1)


def store(ax, x, y, w, h, label, text, fs=FS):
    """DFD data store: open-ended box with an ID compartment on the left."""
    x0, y0 = x - w / 2, y - h / 2
    line(ax, [(x0 + w, y0), (x0, y0), (x0, y0 + h), (x0 + w, y0 + h)])
    line(ax, [(x0 + 0.32, y0), (x0 + 0.32, y0 + h)])
    ax.text(x0 + 0.16, y, label, ha="center", va="center", fontsize=fs, fontweight="bold")
    ax.text(x0 + 0.38, y, text, ha="left", va="center", fontsize=fs, linespacing=1.1)


def start_dot(ax, x, y):
    ax.add_patch(Circle((x, y), 0.07, facecolor="black", edgecolor="black"))


def end_dot(ax, x, y):
    ax.add_patch(Circle((x, y), 0.09, facecolor="white", edgecolor="black", lw=0.9))
    ax.add_patch(Circle((x, y), 0.055, facecolor="black", edgecolor="black"))


# --- Figure 1.1: phishing attack chain --------------------------------------------------
def attack_chain():
    fig, ax = canvas(5.7, 2.75)
    w, h = 1.55, 0.62
    top = [
        (0.95, 2.2, '1. Scam SMS / WhatsApp\n"Your KYC expires today,\nupdate now: sbi-kyc..."'),
        (2.85, 2.2, "2. User taps the link"),
        (4.75, 2.2, "3. Fake bank login page\non a lookalike domain"),
    ]
    bottom = [
        (4.75, 0.95, "4. User types user ID,\npassword and the OTP"),
        (2.85, 0.95, "5. Attacker logs in to the\nreal bank with the stolen\ndetails and OTP"),
        (0.95, 0.95, "6. Money moved out\n(UPI / net banking)"),
    ]
    for x, y, t in top + bottom:
        box(ax, x, y, w, h, t, fs=6.8)
    arrow(ax, 0.95 + w / 2, 2.2, 2.85 - w / 2, 2.2)
    arrow(ax, 2.85 + w / 2, 2.2, 4.75 - w / 2, 2.2)
    arrow(ax, 4.75, 2.2 - h / 2, 4.75, 0.95 + h / 2)
    arrow(ax, 4.75 - w / 2, 0.95, 2.85 + w / 2, 0.95)
    arrow(ax, 2.85 - w / 2, 0.95, 0.95 + w / 2, 0.95)
    # Where PhishSecure steps in (dashed notes).
    notes = [
        (0.95, 1.62, "Message checker"),
        (2.85, 1.62, "URL check before the page loads"),
        (4.0, 1.58, "Page check\n(Layer 5)"),
    ]
    for x, y, t in notes:
        ax.text(x, y, t, ha="center", va="center", fontsize=6.3, style="italic",
                bbox={"facecolor": "white", "edgecolor": "black", "linestyle": "--",
                      "boxstyle": "round,pad=0.25", "linewidth": 0.7})  # fmt: skip
    ax.text(2.85, 0.22, "Dashed notes: where PhishSecure checks along the chain",
            ha="center", fontsize=6.3, style="italic")  # fmt: skip
    save(fig, "fig1_1_attack_chain.png")


# --- Figure 3.1: system architecture -----------------------------------------------------
def architecture():
    fig, ax = canvas(5.7, 4.9)
    # Left: Chrome with the extension
    frame(ax, 0.05, 0.95, 1.65, 4.85, "Google Chrome +\nPhishSecure\nextension (MV3)", fs=7)
    ext = [
        (3.95, "background.js\n(service worker:\nnavigation hook)"),
        (3.3, "warning.html\n(block page)"),
        (2.7, "popup.html\n(status, pairing,\nmessage check)"),
        (2.0, "content.js\n(page check, L5)"),
        (1.4, "gmail_original.js\n(Show original\nbanner, L7b)"),
    ]
    for y, t in ext:
        box(ax, 0.85, y, 1.4, 0.5 if "\n" in t else 0.36, t, fs=6.2)

    # Middle: desktop app
    frame(ax, 1.9, 0.95, 3.95, 4.85, "PhishSecure Desktop (Python)")
    mid = [
        (4.1, 0.5, "Local API (FastAPI)\n127.0.0.1:8000\nHost + Origin + token"),
        (
            3.35,
            0.62,
            "Scan engine\nL1 official · L2 lookalike\nL2b hidden URL · L3 ML\nL4 intel · L5 page · L7 email",
        ),
        (2.6, 0.42, "Download guard (L6)\n+ quarantine"),
        (2.0, 0.42, "Tray icon + app window\n(CustomTkinter)"),
        (1.4, 0.42, "DNS switch +\nelevated helper (UAC)"),
    ]
    for y, h, t in mid:
        box(ax, 2.925, y, 1.85, h, t, fs=6.2)
    box(ax, 2.925, 0.55, 1.6, 0.36, "SQLite: caches, history,\nquarantine index", fs=6.0,
        round_=False)  # fmt: skip
    arrow(ax, 2.925, 0.95, 2.925, 0.73, both=True)

    # Right: external services
    frame(ax, 4.15, 0.95, 5.65, 4.85, "External services\n(free tiers)", ls="--")
    right = [
        (4.05, "Cloudflare DNS\n1.1.1.2 (only resolver)"),
        (3.45, "Google Safe\nBrowsing v4"),
        (2.9, "OpenPhish feed"),
        (2.4, "RDAP + TLS\ncertificate (age)"),
        (1.85, "VirusTotal v3\n(file hash only)"),
        (1.3, "Gemini API\n(reason sentences)"),
    ]
    for y, t in right:
        box(ax, 4.9, y, 1.35, 0.42 if "\n" in t else 0.3, t, fs=6.0)

    # Windows at the bottom
    box(ax, 0.85, 0.45, 1.5, 0.4, "Windows: Downloads\nfolder (watchdog)", fs=6.0, round_=False)
    box(ax, 4.9, 0.45, 1.4, 0.4, "Windows network\nDNS settings", fs=6.0, round_=False)

    # Arrows
    arrow(ax, 1.55, 3.98, 2.0, 4.08, both=True)
    ax.text(1.77, 3.62, "HTTP\nJSON +\ntoken", ha="center", fontsize=5.4)
    arrow(ax, 2.925, 3.85, 2.925, 3.66)
    arrow(ax, 3.85, 3.35, 4.22, 3.6)  # to services
    ax.text(4.0, 3.9, "domain /\nhash", ha="center", fontsize=5.0)
    arrow(ax, 3.85, 2.6, 4.22, 1.9)
    arrow(ax, 3.85, 3.2, 4.22, 1.35)
    arrow(ax, 1.6, 0.45, 2.925 - 0.925, 2.6, ls="--")
    ax.text(1.76, 0.6, "new files", fontsize=5.4, ha="left")
    elbow(ax, [(3.85, 1.4), (4.05, 1.4), (4.05, 0.45), (4.2, 0.45)])
    ax.text(4.02, 0.78, "sets\nDNS", fontsize=5.4, ha="right")
    save(fig, "fig3_1_architecture.png")


# --- Figure 3.2: scan pipeline --------------------------------------------------------
def pipeline():
    fig, ax = canvas(5.7, 7.6)
    cx, w = 2.05, 3.5
    steps = [
        (7.25, 0.36, "URL from the extension (POST /scan)", True),
        (6.7, 0.42, "Verdict cache (SQLite, 1 hour): hit = answer in ~2 ms", False),
        (
            6.05,
            0.62,
            "L1 Official registry: allow-list or .bank.in / .gov.in / .nic.in = official (0)\n"
            "Bank or brand name on an unofficial domain  +60",
            False,
        ),
        (
            5.25,
            0.78,
            "L2 Lookalike: skeleton match +75 · one edit +45 · punycode +35\n"
            "IP host +30 · '@' +20 · pressure words up to +20 · risky TLD +15\n"
            "brand in subdomain +10 · 2+ hyphens +10 · >4 host parts +8",
            False,
        ),
        (
            4.45,
            0.62,
            "L2b Hidden URL in ?url= / ?next= ... +10 + the inner URL's score\n"
            "Attack code in the URL (<script, javascript:, onerror=)  +40",
            False,
        ),
        (3.65, 0.42, "L4a DNS via Cloudflare 1.1.1.2: answer 0.0.0.0  +60", False),
        (
            3.05,
            0.62,
            "L3 ML model (HistGradientBoosting): up to +30\n"
            "never on an official site; ML alone capped at 29",
            False,
        ),
        (2.4, 0.42, "L4b OpenPhish / Google Safe Browsing: a hit sets the score to 100", False),
        (
            1.8,
            0.62,
            "L4c Domain info, only if the score is 30-69:\n"
            "domain under 30 days +25 · certificate under 7 days +10",
            False,
        ),
        (
            1.05,
            0.62,
            "Total (max 100): < 30 SAFE · 30-69 SUSPICIOUS · >= 70 DANGEROUS\n"
            "+ English and Hindi explanation (Gemini or template)",
            True,
        ),
    ]
    for y, h, t, bold in steps:
        box(ax, cx, y, w, h, t, fs=5.9 if bold else 6.3, bold=bold)
    for (y1, h1, *_), (y2, h2, *_) in zip(steps, steps[1:], strict=False):
        arrow(ax, cx, y1 - h1 / 2, cx, y2 + h2 / 2)
    # Early stops on the right
    sx = 4.75
    box(ax, sx, 4.45, 1.55, 0.62, "Score >= 70 already:\nSTOP EARLY\n(skip the network)", fs=6.3)
    for y in (4.45, 3.65, 3.05):
        line(ax, [(cx + w / 2, y), (sx - 0.55, y if y == 4.45 else y)], ls="--")
    line(ax, [(sx - 0.55, 3.05), (sx - 0.55, 4.14)], ls="--")
    arrow(ax, sx - 0.55, 3.65, sx - 0.55, 4.14, ls="--")
    box(ax, sx, 2.4, 1.55, 0.42, "Feed hit: score 100\n(stop)", fs=6.3)
    line(ax, [(cx + w / 2, 2.4), (sx - 0.78, 2.4)], ls="--")
    # Cache hit shortcut on the left
    elbow(ax, [(cx - w / 2, 6.7), (0.12, 6.7), (0.12, 1.05), (cx - w / 2, 1.05)], ls="--")
    ax.text(0.17, 3.9, "cache hit", rotation=90, fontsize=6.2, va="center")
    # Layer 5 after page load
    box(ax, sx, 1.05, 1.55, 0.78, "After the page loads:\nL5 page check\npassword + brand in\ntitle +30 · form to\nother site +15", fs=6.0, ls="--")  # fmt: skip
    box(ax, cx, 0.3, w, 0.36, "Save in cache (safe or Gemini) and History (not safe)", fs=6.3)
    arrow(ax, cx, 1.05 - 0.31, cx, 0.48)
    save(fig, "fig3_2_pipeline.png")


# --- Figure 3.3: use case -------------------------------------------------------------
def use_case():
    fig, ax = canvas(5.7, 5.2)
    frame(ax, 1.25, 0.08, 4.25, 5.12, "PhishSecure (app + extension)")
    cases = [
        ("Open a website\n(automatic URL check)", "intel"),
        ("See the warning page /\nproceed anyway", "gemini"),
        ("Check a message\n(SMS / WhatsApp)", "both"),
        ("Check an email\n(paste or .eml file)", "both"),
        ("Check an email in Gmail\n(Show original banner)", "both"),
        ("Download a file\n(automatic check)", "intel"),
        ("Restore or delete a\nquarantined file", None),
        ("Pair the extension", None),
        ("View History", None),
        ("Turn whole-PC protection\non / off / pause", None),
    ]
    ux, uy = 0.55, 2.6
    actor(ax, ux, uy, "User")
    actor(ax, 5.1, 3.6, "Online threat\nservices")
    actor(ax, 5.1, 1.5, "Gemini API")
    for i, (text, other) in enumerate(cases):
        y = 4.62 - i * 0.47
        ellipse(ax, 2.75, y, 2.25, 0.42, text, fs=6.0)
        line(ax, [(ux + 0.17, uy + 0.05), (1.62, y)], lw=0.55)
        if other in ("intel", "both"):
            line(ax, [(3.88, y), (4.93, 3.62)], lw=0.55, ls="--")
        if other in ("gemini", "both"):
            line(ax, [(3.88, y), (4.93, 1.52)], lw=0.55, ls=":")
    ax.text(5.1, 0.55, "dashed: domain / hash\ndotted: reason sentences", ha="center",
            fontsize=5.6, style="italic")  # fmt: skip
    save(fig, "fig3_3_use_case.png")


# --- Figure 3.4: activity diagram (URL check) ----------------------------------------
def activity():
    fig, ax = canvas(5.7, 7.4)
    cx = 2.3
    start_dot(ax, cx, 7.25)
    box(ax, cx, 6.85, 2.3, 0.34, "User opens a link in Chrome", fs=6.5)
    box(ax, cx, 6.3, 2.6, 0.42, "background.js: onBeforeNavigate\n(main frame, http/https)", fs=6.5)
    diamond(ax, cx, 5.6, 2.0, 0.62, "Engine online\nand paired?", fs=6.3)
    box(ax, 4.75, 5.6, 1.5, 0.42, "Grey OFF / PAIR badge,\npage loads normally", fs=6.0)
    box(ax, cx, 4.9, 2.6, 0.42, "POST /scan {url} with the token\n(timeout 8 s)", fs=6.5)
    diamond(ax, cx, 4.2, 2.0, 0.62, "Verdict\ncached?", fs=6.3)
    box(
        ax,
        4.75,
        4.2,
        1.5,
        0.48,
        "Run layers L1, L2, L2b,\nL4a, L3, L4b, L4c;\nsave verdict",
        fs=6.0,
    )
    diamond(ax, cx, 3.45, 2.0, 0.62, "Verdict?", fs=6.5)
    box(ax, 0.65, 2.65, 1.15, 0.48, "SAFE: green\nbadge, page\nloads", fs=6.0)
    box(ax, cx, 2.65, 1.45, 0.48, "SUSPICIOUS:\nyellow WARN\nbadge", fs=6.0)
    box(ax, 4.6, 2.65, 1.6, 0.48, "DANGEROUS: tab sent\nto warning.html\n(red STOP badge)", fs=6.0)
    box(ax, 1.45, 1.85, 2.2, 0.42, "Page loaded: content.js reads title,\npassword box, form targets (L5)", fs=6.0)  # fmt: skip
    diamond(ax, 1.45, 1.15, 1.9, 0.6, "Page check makes\nit dangerous?", fs=6.0)
    diamond(ax, 4.6, 1.75, 1.7, 0.6, "User choice", fs=6.3)
    box(ax, 3.85, 0.85, 1.25, 0.42, "Go back to safety\n(new tab)", fs=6.0)
    box(ax, 5.15, 0.85, 1.0, 0.48, "Proceed anyway:\nsession bypass", fs=5.8)
    end_dot(ax, 2.5, 0.25)

    arrow(ax, cx, 7.18, cx, 7.02)
    arrow(ax, cx, 6.68, cx, 6.51)
    arrow(ax, cx, 6.09, cx, 5.91)
    arrow(ax, cx + 1.0, 5.6, 4.0, 5.6, "no", tx=3.55, ty=5.7)
    arrow(ax, cx, 5.29, cx, 5.11, "yes", tx=cx + 0.18, ty=5.2)
    arrow(ax, cx, 4.69, cx, 4.51)
    arrow(ax, cx + 1.0, 4.2, 4.0, 4.2, "no", tx=3.55, ty=4.3)
    elbow(ax, [(4.75, 3.96), (4.75, 3.45), (cx + 1.0, 3.45)])
    arrow(ax, cx, 3.89, cx, 3.76, "yes", tx=cx + 0.2, ty=3.84)
    elbow(ax, [(cx - 1.0, 3.45), (0.65, 3.45), (0.65, 2.89)], "safe", tx=0.95, ty=3.55)
    arrow(ax, cx, 3.14, cx, 2.89, "suspicious", tx=cx + 0.38, ty=3.0)
    elbow(ax, [(cx + 1.0, 3.45), (cx + 1.0, 3.2), (4.6, 3.2), (4.6, 2.89)])
    ax.text(3.9, 3.3, "dangerous", fontsize=6.3)
    elbow(ax, [(0.65, 2.41), (0.65, 2.06)])
    elbow(ax, [(cx, 2.41), (cx, 2.06)])
    elbow(ax, [(1.45, 1.64), (1.45, 1.45)])
    elbow(ax, [(2.4, 1.15), (3.2, 1.15), (3.2, 2.65), (3.8, 2.65)], "yes", tx=2.75, ty=1.25)
    elbow(ax, [(1.45, 0.85), (1.45, 0.25), (2.41, 0.25)], "no: keep badge", tx=1.85, ty=0.48)
    arrow(ax, 4.6, 2.41, 4.6, 2.05)
    elbow(ax, [(4.3, 1.52), (3.85, 1.06)])
    elbow(ax, [(4.9, 1.52), (5.15, 1.09)])
    elbow(ax, [(3.85, 0.64), (3.85, 0.25), (2.59, 0.25)])
    save(fig, "fig3_4_activity.png")


# --- Figure 3.5: sequence diagram -----------------------------------------------------
def sequence():
    fig, ax = canvas(5.7, 6.1)
    lanes = ["User", "Chrome\ntab", "Extension\n(background.js)", "Local API +\nscan engine",
             "SQLite", "Online\nchecks", "warning\n.html"]  # fmt: skip
    xs = [0.38, 1.12, 1.98, 2.95, 3.8, 4.55, 5.28]
    top, bottom = 5.8, 0.15
    for x, name in zip(xs, lanes, strict=True):
        box(ax, x, top, 0.66 if x != 1.98 else 0.92, 0.42, name, fs=5.6, round_=False)
        line(ax, [(x, top - 0.21), (x, bottom)], ls=(0, (3, 2)), lw=0.6)
    msgs = [
        (0, 1, "1. clicks a link", False),
        (1, 2, "2. onBeforeNavigate(url)", False),
        (2, 3, "3. POST /scan {url}\n+ X-PhishSecure-Token", False),
        (3, 4, "4. look up verdict cache", False),
        (4, 3, "5. not cached", True),
        (3, 3, "6. L1, L2, L2b (offline)", False),
        (3, 5, "7. DNS 1.1.1.2, OpenPhish,\nSafe Browsing (domain only)", False),
        (5, 3, "8. answers (or unknown)", True),
        (3, 4, "9. save verdict + History", False),
        (3, 2, "10. {score, verdict, reasons,\nexplanation EN + HI}", True),
        (2, 2, "11. STOP badge; verdict in\nstorage.session", False),
        (2, 6, "12. tabs.update(warning.html)", False),
        (6, 0, "13. score dial, reasons, English + Hindi", True),
    ]
    y = 5.28
    for a, b, text, reply in msgs:
        tall = "\n" in text
        if a == b:  # self call: small loop to the right
            x = xs[a]
            line(ax, [(x, y + 0.06), (x + 0.28, y + 0.06), (x + 0.28, y - 0.1)], lw=0.7)
            arrow(ax, x + 0.28, y - 0.1, x + 0.02, y - 0.1)
            ax.text(x + 0.33, y - 0.02, text, fontsize=5.6, va="center", ha="left",
                    linespacing=1.1, bbox=WHITE)  # fmt: skip
            y -= 0.5 if tall else 0.42
            continue
        x1, x2 = xs[a], xs[b]
        arrow(ax, x1, y, x2, y, ls="--" if reply else "-", lw=0.7)
        ax.text((x1 + x2) / 2, y + 0.05, text, ha="center", va="bottom", fontsize=5.6,
                linespacing=1.1, bbox=WHITE)  # fmt: skip
        y -= 0.45 if tall else 0.36
    ax.text(5.65, 0.2, "solid = call, dashed = reply", ha="right", fontsize=5.6, style="italic")
    save(fig, "fig3_5_sequence.png")


# --- Figure 3.6: DFD level 0 ----------------------------------------------------------
def dfd0():
    fig, ax = canvas(5.7, 4.3)
    cx, cy, r = 2.85, 1.95, 0.72
    ax.add_patch(Circle((cx, cy), r, facecolor="white", edgecolor="black", lw=1.1))
    ax.text(cx, cy, "0\nPhishSecure\nsystem", ha="center", va="center", fontsize=7.5,
            fontweight="bold")  # fmt: skip
    box(ax, cx, 3.95, 1.3, 0.42, "User", fs=7, round_=False)
    box(ax, 0.75, 3.3, 1.3, 0.48, "Windows Downloads\nfolder", fs=6.3, round_=False)
    box(ax, 0.75, 1.95, 1.3, 0.48, "Windows DNS\nsettings", fs=6.5, round_=False)
    box(ax, 0.75, 0.55, 1.3, 0.48, "Websites and\nGmail (in Chrome)", fs=6.5, round_=False)
    box(ax, 4.95, 1.95, 1.3, 0.48, "Online threat\nservices", fs=6.5, round_=False)
    box(ax, 4.95, 0.55, 1.3, 0.48, "Gemini API", fs=6.5, round_=False)
    arrow(ax, 2.6, 3.74, 2.6, 2.62, "URLs, messages,\nemails, settings", tx=2.0, ty=3.3)
    arrow(ax, 3.1, 2.62, 3.1, 3.74, "verdicts, reasons,\nEN + HI text, alerts", tx=3.75, ty=3.3)
    arrow(ax, 1.4, 3.15, 2.3, 2.4, "new files", tx=1.6, ty=2.68)
    arrow(ax, 2.13, 1.95, 1.4, 1.95, "DNS servers", tx=1.77, ty=2.08)
    arrow(ax, 1.4, 0.7, 2.3, 1.5, "page URL, title,\npassword box,\nraw email", tx=1.45, ty=1.18)
    arrow(ax, 3.57, 2.05, 4.3, 2.05, "domains,\nfile hashes", tx=3.95, ty=2.38)
    arrow(ax, 4.3, 1.85, 3.57, 1.85, "reputation", tx=3.95, ty=1.68)
    arrow(ax, 3.5, 1.5, 4.3, 0.72, "reason\nsentences", tx=4.25, ty=1.2)
    arrow(ax, 4.3, 0.4, 3.15, 1.27, "EN + HI\nsentences", tx=3.4, ty=0.62)
    save(fig, "fig3_6_dfd0.png")


# --- Figure 3.7: DFD level 1 ----------------------------------------------------------
def dfd1():
    fig, ax = canvas(5.7, 5.9)
    r = 0.42

    def proc(x, y, num, text):
        ax.add_patch(Circle((x, y), r, facecolor="white", edgecolor="black", lw=0.9))
        ax.text(x, y + 0.2, num, ha="center", va="center", fontsize=6.5, fontweight="bold")
        ax.text(x, y - 0.06, text, ha="center", va="center", fontsize=5.8, linespacing=1.1)

    box(ax, 0.6, 5.45, 1.05, 0.44, "User /\nextension", fs=6.3, round_=False)
    box(ax, 5.15, 3.3, 1.0, 0.44, "Online threat\nservices", fs=6.0, round_=False)
    box(ax, 5.15, 1.65, 1.0, 0.44, "Gemini API", fs=6.3, round_=False)
    box(ax, 0.6, 0.35, 1.05, 0.44, "Downloads\nfolder", fs=6.3, round_=False)
    box(ax, 5.15, 0.45, 1.0, 0.44, "Windows DNS\nsettings", fs=6.0, round_=False)

    proc(1.9, 4.75, "1.0", "Check request\n(Host, Origin,\ntoken)")
    proc(3.6, 5.05, "3.0", "Check page\n(L5)")
    proc(1.9, 3.25, "4.0", "Check message\n/ email (L7)")
    proc(3.6, 3.3, "2.0", "Scan URL\n(L1-L4)")
    proc(1.9, 1.65, "5.0", "Guard\ndownloads\n(L6)")
    proc(3.6, 1.65, "6.0", "Explain\nverdict")
    proc(4.0, 0.45, "7.0", "Switch\nwhole-PC DNS")

    store(ax, 4.95, 4.3, 1.3, 0.38, "D1", "verdict_cache,\ndns_cache", fs=5.8)
    store(ax, 4.95, 2.45, 1.3, 0.26, "D5", "explain_cache", fs=5.8)
    store(ax, 0.72, 2.4, 1.1, 0.26, "D2", "history", fs=5.8)
    store(ax, 0.72, 1.2, 1.25, 0.38, "D3", "quarantine,\ntrusted_files", fs=5.8)
    store(ax, 2.75, 0.75, 1.0, 0.26, "D4", "file_cache", fs=5.8)

    arrow(ax, 1.13, 5.3, 1.53, 4.95, "request", fs=5.6, tx=1.05, ty=5.0)
    arrow(ax, 2.32, 4.82, 3.18, 5.0, "page data", fs=5.6, tx=2.7, ty=5.08)
    arrow(ax, 2.2, 4.45, 3.3, 3.6, "URL", fs=5.6, tx=2.85, ty=4.15)
    arrow(ax, 1.9, 4.33, 1.9, 3.67, "text /\nraw email", fs=5.6, tx=1.55, ty=4.0)
    arrow(ax, 3.6, 3.72, 3.6, 4.63, "URL score", fs=5.6, tx=3.6, ty=4.2)
    arrow(ax, 2.32, 3.27, 3.18, 3.27, "links", fs=5.6, both=True, tx=2.75, ty=3.4)
    arrow(ax, 4.02, 3.4, 4.65, 3.4, None)
    arrow(ax, 4.65, 3.2, 4.02, 3.2, None)
    ax.text(4.33, 3.55, "domain", fontsize=5.4, ha="center")
    ax.text(4.33, 3.05, "answer", fontsize=5.4, ha="center")
    arrow(ax, 3.9, 3.6, 4.3, 4.11, both=True)
    arrow(ax, 1.55, 3.0, 1.0, 2.53, "not-safe\nresults", fs=5.4, tx=1.05, ty=2.9)
    arrow(ax, 3.6, 2.88, 3.6, 2.07, "reasons (2.0,\n3.0, 4.0)", fs=5.4, tx=3.6, ty=2.48)
    arrow(ax, 2.2, 1.95, 3.3, 3.0, "source page URL", fs=5.4, tx=2.6, ty=2.55)
    arrow(ax, 1.0, 0.57, 1.6, 1.35, "new file", fs=5.6, tx=1.0, ty=0.85)
    arrow(ax, 1.48, 1.55, 1.36, 1.4, both=True)
    arrow(ax, 2.2, 1.35, 2.5, 0.89, "hash", fs=5.6, both=True, tx=2.55, ty=1.2)
    arrow(ax, 4.02, 1.75, 4.3, 2.3, both=True)
    arrow(ax, 4.02, 1.65, 4.65, 1.65, None)
    ax.text(4.33, 1.48, "reasons", fontsize=5.4, ha="center")
    arrow(ax, 4.42, 0.45, 4.65, 0.45, None)
    arrow(ax, 3.0, 0.25, 3.6, 0.35, "on / off / pause\n(Settings tab)", fs=5.4, tx=2.75, ty=0.32)
    ax.text(0.08, 4.4, "1.0 returns every\nverdict and EN/HI\nexplanation to the\nuser / extension",
            fontsize=5.4, style="italic", va="top")  # fmt: skip
    save(fig, "fig3_7_dfd1.png")


# --- Figure 3.8: ER diagram -----------------------------------------------------------
def er():
    fig, ax = canvas(5.7, 4.5)

    def table(x, y, name, cols, w=1.65):
        """x, y = top-left corner. cols: list of (name, type, is_pk)."""
        row = 0.19
        h = row * (len(cols) + 1)
        ax.add_patch(Rectangle((x, y - row), w, row, facecolor="lightgray", edgecolor="black"))
        ax.text(x + w / 2, y - row / 2, name, ha="center", va="center", fontsize=6.6,
                fontweight="bold")  # fmt: skip
        ax.add_patch(Rectangle((x, y - h), w, h - row, facecolor="white", edgecolor="black"))
        for i, (col, typ, pk) in enumerate(cols):
            yy = y - row * (i + 1.5)
            ax.text(x + 0.05, yy, ("PK " if pk else "     ") + col, fontsize=5.9, va="center",
                    fontweight="bold" if pk else "normal")  # fmt: skip
            ax.text(x + w - 0.05, yy, typ, fontsize=5.6, va="center", ha="right")
        return (x, y, w, h)

    vc = table(0.05, 4.4, "verdict_cache", [("url", "TEXT", True), ("result", "TEXT (JSON)", False), ("created", "REAL", False)])  # fmt: skip
    dc = table(2.0, 4.4, "dns_cache", [("host", "TEXT", True), ("status", "TEXT", False), ("created", "REAL", False)])  # fmt: skip
    ec = table(3.95, 4.4, "explain_cache", [("domain", "TEXT", True), ("verdict", "TEXT", True), ("en", "TEXT", False), ("hi", "TEXT", False), ("created", "REAL", False)])  # fmt: skip
    table(0.05, 2.75, "history", [("id", "INTEGER", True), ("kind", "TEXT", False), ("target", "TEXT", False), ("verdict", "TEXT", False), ("score", "INTEGER", False), ("reasons", "TEXT (JSON)", False), ("created", "REAL", False)])  # fmt: skip
    qu = table(2.0, 2.75, "quarantine", [("id", "INTEGER", True), ("sha256", "TEXT", False), ("original_path", "TEXT", False), ("stored_name", "TEXT", False), ("score", "INTEGER", False), ("reasons", "TEXT (JSON)", False), ("status", "TEXT", False), ("created", "REAL", False)])  # fmt: skip
    fc = table(3.95, 2.75, "file_cache", [("sha256", "TEXT", True), ("result", "TEXT (JSON)", False), ("created", "REAL", False)])  # fmt: skip
    tf = table(3.95, 1.55, "trusted_files", [("sha256", "TEXT", True), ("created", "REAL", False)])  # fmt: skip

    # Logical links (same value, no SQL foreign key).
    def mid_right(t, frac):
        return (t[0] + t[2], t[1] - t[3] * frac)

    def mid_left(t, frac):
        return (t[0], t[1] - t[3] * frac)

    a, b = mid_right(qu, 0.3), mid_left(fc, 0.35)
    line(ax, [a, b], ls="--")
    ax.text(4.78, 1.77, "same sha256 as quarantine", fontsize=5.6, ha="center", style="italic")
    a, b = mid_right(qu, 0.75), mid_left(tf, 0.5)
    line(ax, [a, b], ls="--")
    a, b = mid_right(vc, 0.5), mid_left(dc, 0.5)
    line(ax, [a, b], ls="--")
    ax.text(1.85, 4.22, "host\nof url", fontsize=5.2, ha="center", style="italic")
    a, b = mid_right(dc, 0.5), mid_left(ec, 0.4)
    line(ax, [a, b], ls="--")
    ax.text(3.8, 4.15, "domain", fontsize=5.2, ha="center", style="italic")
    ax.text(0.05, 0.15, "Dashed lines: logical links by equal values. The tables have no SQL foreign keys:\n"
            "caches expire on their own and History is capped at 1,000 rows.", fontsize=5.8)  # fmt: skip
    save(fig, "fig3_8_er.png")


# --- Figure 4.4: threading model ------------------------------------------------------
def threading_model():
    fig, ax = canvas(5.7, 4.0)
    box(ax, 2.85, 3.65, 4.2, 0.46, "MAIN THREAD: Tk / CustomTkinter mainloop\n"
        "(app window and dialogs: the only thread that touches the UI)", fs=6.5, bold=True)  # fmt: skip
    box(ax, 2.85, 2.9, 4.2, 0.34, "ui_call(fn) = root.after(0, fn): other threads hand UI work to the main thread", fs=6.0, ls="--")  # fmt: skip
    arrow(ax, 2.85, 3.07, 2.85, 3.42)
    row1 = [
        (0.7, "watchdog observer\n+ 2 s quiet timers"),
        (2.13, "uvicorn API server\n(FastAPI)"),
        (3.56, "pystray tray icon\n(run_detached)"),
        (4.99, "worker thread per\nmessage / email check"),
    ]
    for x, t in row1:
        box(ax, x, 2.05, 1.25, 0.46, t, fs=5.8)
        arrow(ax, x, 2.28, x, 2.73, lw=0.6)
    row2 = [
        (1.42, "2 hasher threads\n(below-normal priority)"),
        (2.85, "VirusTotal queue worker\n(4 requests / minute)"),
        (4.28, "DNS switch waiter\n(WaitForSingleObject)"),
    ]
    for x, t in row2:
        box(ax, x, 0.95, 1.3, 0.46, t, fs=5.8)
        arrow(ax, x, 1.18, x, 2.73, lw=0.6)
    arrow(ax, 0.7, 1.82, 0.95, 1.18, lw=0.6)
    ax.text(0.45, 1.45, "file\nqueue", fontsize=5.4, ha="center")
    ax.text(2.13, 0.55, "hash queue: hasher -> VirusTotal worker", fontsize=5.4, ha="center")
    ax.text(2.85, 0.15, "All background threads are daemon threads. Event-driven: no while-True polling loop.",
            ha="center", fontsize=6.0, style="italic")  # fmt: skip
    save(fig, "fig4_4_threading.png")


# --- Figure 4.5: download guard flowchart ---------------------------------------------
def download_guard():
    fig, ax = canvas(5.7, 7.7)
    cx = 2.2
    w = 2.9
    start_dot(ax, cx, 7.6)
    nodes = [
        ("box", 7.25, 0.36, "watchdog: file created / modified / renamed"),
        ("dia", 6.65, 0.56, "Temp name (.crdownload, .part,\n.tmp), 0 bytes or quarantine?"),
        ("box", 6.05, 0.36, "Wait until quiet for 2 s and the file opens"),
        (
            "box",
            5.45,
            0.5,
            "Name: double extension +50, right-to-left\ncharacter +60 · Real type (magic bytes) +40",
        ),
        (
            "box",
            4.8,
            0.5,
            "Mark-of-the-Web source page -> URL layers 1-4\n(its score is added) · Authenticode: unsigned\n+10, bad signature +40",
        ),  # fmt: skip
        ("dia", 4.1, 0.56, "Bigger than 5 GB?"),
        ("box", 3.45, 0.36, "SHA-256 in 1 MB pieces"),
        ("dia", 2.85, 0.5, "Hash restored by the\nuser before (trusted)?"),
        (
            "box",
            2.25,
            0.46,
            "Risky type: VirusTotal hash lookup (cached)\n3+ engines +100 · 1-2 engines +40",
        ),
        ("box", 1.65, 0.36, "Total score -> verdict (safe / suspicious / dangerous)"),
        (
            "box",
            1.05,
            0.46,
            "Dangerous: move to quarantine (renamed, read-only)\n+ toast · Suspicious: toast only",
        ),  # fmt: skip
        ("box", 0.45, 0.36, "Record in History"),
    ]
    prev = (cx, 7.53)
    for kind, y, h, text in nodes:
        if kind == "box":
            box(ax, cx, y, w, h, text, fs=6.1)
        else:
            diamond(ax, cx, y, w * 0.85, h + 0.1, text, fs=5.9)
            h += 0.1
        arrow(ax, prev[0], prev[1], cx, y + h / 2)
        prev = (cx, y - h / 2)
    # side branches
    box(ax, 4.75, 6.65, 1.35, 0.36, "Ignore (until renamed)", fs=6.0)
    arrow(ax, cx + w * 0.425, 6.65, 4.07, 6.65, "yes", tx=3.9, ty=6.75)
    box(ax, 4.75, 3.85, 1.55, 1.0, "Program/script: hash\n+ flag +30 (padding,\nT1027.001)\nArchive: hash the\nprograms inside\nPlain media: no full hash", fs=5.7)  # fmt: skip
    arrow(ax, cx + w * 0.425, 4.1, 3.97, 4.1, "yes", tx=3.75, ty=4.2)
    elbow(ax, [(5.53, 3.85), (5.63, 3.85), (5.63, 2.25), (cx + w / 2, 2.25)])
    box(ax, 4.75, 2.85, 1.2, 0.36, "Safe (trusted)", fs=6.0)
    arrow(ax, cx + w * 0.425, 2.85, 4.15, 2.85, "yes", tx=3.9, ty=2.95)
    ax.text(cx + 0.12, 3.75, "no", fontsize=6)
    ax.text(cx + 0.12, 6.27, "no", fontsize=6)
    ax.text(cx + 0.12, 2.52, "no", fontsize=6)
    save(fig, "fig4_5_download_guard.png")


# --- Figure 4.6: email check flow ------------------------------------------------------
def email_flow():
    fig, ax = canvas(5.7, 6.6)
    box(ax, 1.4, 6.3, 2.5, 0.46, "Gmail \"Show original\" page:\ngmail_original.js reads the raw text", fs=6.1)  # fmt: skip
    box(ax, 4.3, 6.3, 2.5, 0.46, "App Email check tab: paste headers\nor \"Open .eml file...\" (max 1 MB)", fs=6.1)  # fmt: skip
    box(ax, 1.4, 5.6, 2.5, 0.36, "background.js -> POST /check-email", fs=6.1)
    arrow(ax, 1.4, 6.07, 1.4, 5.78)
    cx, w = 2.85, 4.4
    box(ax, cx, 4.95, w, 0.36, "Parse with Python's email module (never rendered)", fs=6.3)
    arrow(ax, 1.4, 5.42, 1.9, 5.13)
    arrow(ax, 4.3, 6.07, 3.9, 5.13)
    diamond(ax, cx, 4.35, 2.0, 0.55, "Has a From\naddress?", fs=6.1)
    arrow(ax, cx, 4.77, cx, 4.625)
    box(ax, 5.05, 4.35, 1.1, 0.36, '"Not an email"', fs=6.0)
    arrow(ax, cx + 1.0, 4.35, 4.5, 4.35, "no", tx=4.2, ty=4.45)
    steps = [
        (
            3.7,
            "Top Authentication-Results only: SPF fail +20 / softfail +10,\nDKIM fail +20, DMARC fail +30",
        ),  # fmt: skip
        (3.1, "From vs Reply-To domain +20 · From vs Return-Path domain +10"),
        (
            2.55,
            "Brand in the sender name on a non-official domain +40\n+ the sender domain's own Layer 1 + 2 score",
        ),  # fmt: skip
        (1.95, "Received hops: count and first server (information only)"),
        (1.4, "Body links (max 5) through Layers 1-4; the riskiest adds its score"),
        (
            0.8,
            "Total -> verdict + English / Hindi explanation\n(Gemini gets only our reason sentences)",
        ),  # fmt: skip
        (0.25, "Banner in Gmail (top 3 reasons) or result card in the app"),
    ]
    arrow(ax, cx, 4.075, cx, 3.7 + 0.23, "yes", tx=cx + 0.15, ty=4.0)
    prev = None
    for y, t in steps:
        h = 0.46 if "\n" in t else 0.34
        box(ax, cx, y, w, h, t, fs=6.1)
        if prev:
            arrow(ax, cx, prev, cx, y + h / 2)
        prev = y - h / 2
    save(fig, "fig4_6_email_flow.png")


def main() -> None:
    print("Drawing diagrams into report/figures/ ...")
    attack_chain()
    architecture()
    pipeline()
    use_case()
    activity()
    sequence()
    dfd0()
    dfd1()
    er()
    threading_model()
    download_guard()
    email_flow()


if __name__ == "__main__":
    main()

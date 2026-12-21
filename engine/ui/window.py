"""The PhishSecure app window (CustomTkinter): History, Quarantine, Email check,
Message check and Settings, with a tab rail on the left.

Everything in this file runs on the main (Tk) thread. Slow work (the message and email
checks, which use the network) goes to a background thread through app.run_in_background(), and its
result comes back here through root.after (app.ui_call).

Colours and fonts come from docs/design-system.md. A verdict is always shown as a word,
never only as a colour. English first, Hindi underneath in Nirmala UI.
"""

import time
import tkinter
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

from engine import api_keys, config, db, email_check, key_check, message_check
from engine.download_guard import quarantine

# --- Design tokens (docs/design-system.md) -----------------------------------
NAVY = "#0A2540"
NAVY_2 = "#0F2F50"
SKY = "#8FD3FF"
PAPER = "#FFFFFF"
MUTED_ON_NAVY = "#A9B8C8"  # muted text that keeps AA contrast on navy
DANGER = "#E0245E"
WARN = "#D99100"
SAFE = "#1A9E6A"
OFFLINE = "#8A97A6"

VERDICT_COLOURS = {"safe": SAFE, "suspicious": WARN, "dangerous": DANGER, "scam": DANGER}
VERDICT_WORDS = {
    "safe": ("Safe", "सुरक्षित"),
    "suspicious": ("Suspicious", "संदिग्ध"),
    "dangerous": ("Dangerous", "खतरनाक"),
    "scam": ("Scam", "धोखाधड़ी"),
}
KIND_WORDS = {"url": "Website", "file": "File", "message": "Message", "email": "Email"}

FONT_TITLE = ("Segoe UI Semibold", 18)
FONT_BODY = ("Segoe UI", 15)
FONT_LABEL = ("Segoe UI", 13)
FONT_HINDI = ("Nirmala UI", 15)
FONT_HINDI_SMALL = ("Nirmala UI", 13)
FONT_MONO = ("Cascadia Mono", 13)

HISTORY_ROWS_SHOWN = 100
TABS = ["History", "Quarantine", "Email check", "Message check", "Settings"]


def _when(created: float) -> str:
    return time.strftime("%d %b %Y, %H:%M", time.localtime(created))


def _short(text: str, limit: int = 80) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


class AppWindow:
    def __init__(self, root: ctk.CTk, app):
        self.root = root
        self.app = app  # PhishSecureApp: run_in_background(), set_extra_folder(), ...
        self._dirty = {"History": True, "Quarantine": True}  # rebuilt when next shown
        self._current = ""

        root.title("PhishSecure")
        root.geometry("900x600")
        root.minsize(760, 480)
        root.configure(fg_color=NAVY)
        root.protocol("WM_DELETE_WINDOW", root.withdraw)  # X hides; Quit is in the tray
        root.grid_columnconfigure(1, weight=1)
        root.grid_rowconfigure(0, weight=1)

        rail = ctk.CTkFrame(root, fg_color=NAVY_2, corner_radius=0, width=180)
        rail.grid(row=0, column=0, sticky="ns")
        ctk.CTkLabel(rail, text="PhishSecure", font=FONT_TITLE, text_color=PAPER).pack(
            padx=16, pady=(24, 16), anchor="w"
        )
        self._rail_buttons: dict[str, ctk.CTkButton] = {}
        for name in TABS:
            button = ctk.CTkButton(
                rail,
                text=name,
                font=FONT_BODY,
                anchor="w",
                height=40,
                corner_radius=8,
                fg_color="transparent",
                hover_color=NAVY,
                text_color=PAPER,
                command=lambda n=name: self.show(n),
            )
            button.pack(fill="x", padx=12, pady=4)
            self._rail_buttons[name] = button

        self._pages: dict[str, ctk.CTkFrame] = {}
        for name in TABS:
            page = ctk.CTkFrame(root, fg_color=NAVY, corner_radius=0)
            page.grid(row=0, column=1, sticky="nsew", padx=24, pady=24)
            page.grid_columnconfigure(0, weight=1)
            self._pages[name] = page

        self._build_history(self._pages["History"])
        self._build_quarantine(self._pages["Quarantine"])
        self._build_email(self._pages["Email check"])
        self._build_message(self._pages["Message check"])
        self._build_settings(self._pages["Settings"])
        self.show("History")

    # --- Navigation ----------------------------------------------------------
    def show(self, name: str) -> None:
        self._current = name
        for tab, button in self._rail_buttons.items():
            selected = tab == name
            button.configure(
                fg_color=SKY if selected else "transparent",
                text_color=NAVY if selected else PAPER,
                hover_color=SKY if selected else NAVY,
            )
        self._pages[name].tkraise()
        # History is always re-read when its tab is clicked: website, message and Gmail
        # email warnings are added by the API thread without telling the window.
        if self._dirty.get(name) or name == "History":
            self.refresh(name)

    def refresh(self, name: str) -> None:
        self._dirty[name] = False
        if name == "History":
            self._fill_history()
        elif name == "Quarantine":
            self._fill_quarantine()

    def data_changed(self) -> None:
        """Called (on the Tk thread) when a file was checked or a list changed."""
        for name in self._dirty:
            if name == self._current:
                self.refresh(name)
            else:
                self._dirty[name] = True

    # --- Small builders ------------------------------------------------------
    def _title(self, page, text_en: str, text_hi: str) -> None:
        ctk.CTkLabel(page, text=text_en, font=FONT_TITLE, text_color=PAPER, anchor="w").grid(
            row=0, column=0, sticky="w"
        )
        ctk.CTkLabel(
            page, text=text_hi, font=FONT_HINDI_SMALL, text_color=MUTED_ON_NAVY, anchor="w"
        ).grid(row=1, column=0, sticky="w", pady=(0, 12))

    def _chip(self, parent, verdict: str, score: int | None = None) -> ctk.CTkLabel:
        word = VERDICT_WORDS.get(verdict, (verdict, ""))[0]
        text = f" {word} · {score}/100 " if score is not None else f" {word} "
        return ctk.CTkLabel(
            parent,
            text=text,
            font=FONT_LABEL,
            fg_color=VERDICT_COLOURS.get(verdict, OFFLINE),
            text_color=PAPER,
            corner_radius=10,
        )

    def _card(self, parent) -> ctk.CTkFrame:
        card = ctk.CTkFrame(parent, fg_color=NAVY_2, corner_radius=10)
        card.pack(fill="x", padx=4, pady=6)
        card.grid_columnconfigure(1, weight=1)
        return card

    def _wrap_to_card(self, card, labels: list, right_margin: int) -> None:
        """Make long labels wrap at the card's real width instead of a fixed number.

        A fixed wraplength (we used 600) is wider than the card on a small window or on a
        high-DPI screen, so long Hindi lines were cut off at the right edge. Instead, every
        time the card changes size (<Configure>), each label gets
            wraplength = card width - where the label starts (its x) - right_margin.
        We measure x instead of guessing it, because column 0 is as wide as the verdict
        chip, so the text starts further right than the "+60" alone would suggest.

        event.width and winfo_x() are real screen pixels, but CustomTkinter multiplies
        wraplength by the Windows display scaling (e.g. 1.25 at 125%), so we divide by it.
        """

        def rewrap() -> None:
            if not card.winfo_exists():  # the card was destroyed (list refreshed)
                return
            scaling = card._get_widget_scaling()  # 1.0, 1.25, 1.5 ...
            for label in labels:
                free_pixels = card.winfo_width() - label.winfo_x()
                width = max(int(free_pixels / scaling) - right_margin, 150)
                if label.cget("wraplength") != width:  # avoid needless re-layouts
                    label.configure(wraplength=width)

        # after_idle: measure once Tk has finished placing the widgets, so x is final.
        card.bind("<Configure>", lambda event: card.after_idle(rewrap), add="+")

    def _reason_lines(self, card, reasons: list[dict], row: int, limit: int = 2) -> None:
        text_labels = []
        for reason in reasons[:limit]:
            points = reason["points"]
            ctk.CTkLabel(
                card,
                text=f"+{points}" if points > 0 else str(points),
                font=FONT_LABEL,
                text_color=DANGER if points > 0 else SAFE,
                width=40,
                anchor="e",
            ).grid(row=row, column=0, sticky="ne", padx=(12, 8))
            english = ctk.CTkLabel(
                card,
                text=reason["text_en"],
                font=FONT_LABEL,
                text_color=PAPER,
                anchor="w",
                justify="left",
                wraplength=500,  # starting value; _wrap_to_card sets the real one
            )
            english.grid(row=row, column=1, columnspan=2, sticky="w", padx=(0, 12))
            hindi = ctk.CTkLabel(
                card,
                text=reason["text_hi"],
                font=FONT_HINDI_SMALL,
                text_color=MUTED_ON_NAVY,
                anchor="w",
                justify="left",
                wraplength=500,
            )
            hindi.grid(row=row + 1, column=1, columnspan=2, sticky="w", padx=(0, 12), pady=(0, 6))
            text_labels += [english, hindi]
            row += 2
        # Right of the text: 12 px padding plus a little spare.
        self._wrap_to_card(card, text_labels, right_margin=20)

    def _empty(self, parent, text_en: str, text_hi: str) -> None:
        ctk.CTkLabel(parent, text=text_en, font=FONT_BODY, text_color=PAPER).pack(pady=(40, 4))
        ctk.CTkLabel(parent, text=text_hi, font=FONT_HINDI, text_color=MUTED_ON_NAVY).pack()

    # --- History -------------------------------------------------------------
    def _build_history(self, page) -> None:
        self._title(page, "History", "इतिहास: क्या जाँचा गया और क्या पकड़ा गया")
        page.grid_rowconfigure(2, weight=1)
        self._history_list = ctk.CTkScrollableFrame(page, fg_color=NAVY)
        self._history_list.grid(row=2, column=0, sticky="nsew")

    def _fill_history(self) -> None:
        for child in self._history_list.winfo_children():
            child.destroy()
        items = db.list_history(HISTORY_ROWS_SHOWN)
        if not items:
            self._empty(
                self._history_list,
                "Nothing checked yet. Downloaded files and warnings will appear here.",
                "अभी तक कुछ नहीं जाँचा गया। डाउनलोड की गई फ़ाइलें और चेतावनियाँ यहाँ दिखेंगी।",
            )
            return
        for item in items:
            card = self._card(self._history_list)
            self._chip(card, item["verdict"], item["score"]).grid(
                row=0, column=0, padx=12, pady=(10, 4), sticky="w"
            )
            target = item["target"]
            if item["kind"] == "file":
                target = Path(target).name
            ctk.CTkLabel(
                card,
                text=f"{KIND_WORDS.get(item['kind'], item['kind'])}: {_short(target)}",
                font=FONT_BODY,
                text_color=PAPER,
                anchor="w",
            ).grid(row=0, column=1, sticky="w", pady=(10, 4))
            ctk.CTkLabel(
                card, text=_when(item["created"]), font=FONT_LABEL, text_color=MUTED_ON_NAVY
            ).grid(row=0, column=2, sticky="e", padx=12, pady=(10, 4))
            self._reason_lines(card, item["reasons"], row=1, limit=1)

    # --- Quarantine ----------------------------------------------------------
    def _build_quarantine(self, page) -> None:
        self._title(page, "Quarantine", "क्वारंटीन: खतरनाक फ़ाइलें यहाँ सुरक्षित रखी गई हैं")
        page.grid_rowconfigure(2, weight=1)
        self._quarantine_list = ctk.CTkScrollableFrame(page, fg_color=NAVY)
        self._quarantine_list.grid(row=2, column=0, sticky="nsew")

    def _fill_quarantine(self) -> None:
        for child in self._quarantine_list.winfo_children():
            child.destroy()
        items = db.list_quarantine()
        if not items:
            self._empty(
                self._quarantine_list,
                "No files in quarantine.",
                "क्वारंटीन में कोई फ़ाइल नहीं है।",
            )
            return
        for item in items:
            card = self._card(self._quarantine_list)
            original = Path(item["original_path"])
            self._chip(card, "dangerous", item["score"]).grid(
                row=0, column=0, padx=12, pady=(10, 4), sticky="w"
            )
            ctk.CTkLabel(
                card, text=_short(original.name, 60), font=FONT_BODY, text_color=PAPER, anchor="w"
            ).grid(row=0, column=1, sticky="w", pady=(10, 4))
            ctk.CTkLabel(
                card, text=_when(item["created"]), font=FONT_LABEL, text_color=MUTED_ON_NAVY
            ).grid(row=0, column=2, sticky="e", padx=12, pady=(10, 4))
            ctk.CTkLabel(
                card,
                text=f"From: {_short(str(original.parent), 90)}",
                font=FONT_MONO,
                text_color=MUTED_ON_NAVY,
                anchor="w",
            ).grid(row=1, column=1, columnspan=2, sticky="w")
            self._reason_lines(card, item["reasons"], row=2, limit=3)
            buttons = ctk.CTkFrame(card, fg_color="transparent")
            buttons.grid(row=10, column=1, columnspan=2, sticky="e", padx=12, pady=(4, 10))
            ctk.CTkButton(
                buttons,
                text="Restore",
                font=FONT_LABEL,
                height=40,
                width=110,
                corner_radius=8,
                fg_color="transparent",
                border_width=2,
                border_color=SKY,
                text_color=SKY,
                hover_color=NAVY,
                command=lambda i=item: self._restore(i),
            ).pack(side="left", padx=4)
            ctk.CTkButton(
                buttons,
                text="Delete",
                font=FONT_LABEL,
                height=40,
                width=110,
                corner_radius=8,
                fg_color=DANGER,
                hover_color="#B81D4C",
                text_color=PAPER,
                command=lambda i=item: self._delete(i),
            ).pack(side="left", padx=4)

    def _restore(self, item: dict) -> None:
        name = Path(item["original_path"]).name
        if not messagebox.askyesno(
            "Restore file?",
            f"Restore '{name}'?\n\nOnly do this if you are sure the file is safe. "
            "PhishSecure will trust this exact file from now on.\n\n"
            "केवल तभी वापस लाएँ जब आपको पूरा भरोसा हो कि फ़ाइल सुरक्षित है।",
            icon="warning",
            parent=self.root,
        ):
            return
        try:
            destination = quarantine.restore(item["id"])
        except (OSError, ValueError) as error:
            messagebox.showerror("PhishSecure", f"Could not restore the file: {error}")
            return
        messagebox.showinfo("PhishSecure", f"Restored to:\n{destination}", parent=self.root)
        self.data_changed()

    def _delete(self, item: dict) -> None:
        name = Path(item["original_path"]).name
        if not messagebox.askyesno(
            "Delete file?",
            f"Delete '{name}' for good? This can't be undone.\n\n"
            "क्या इस फ़ाइल को हमेशा के लिए डिलीट करें?",
            parent=self.root,
        ):
            return
        try:
            quarantine.delete(item["id"])
        except (OSError, ValueError) as error:
            messagebox.showerror("PhishSecure", f"Could not delete the file: {error}")
            return
        self.data_changed()

    # --- Email check (Layer 7) ------------------------------------------------
    def _build_email(self, page) -> None:
        self._title(page, "Email check", "ईमेल जाँच: ईमेल के हेडर पेस्ट करें या .eml फ़ाइल खोलें")
        page.grid_rowconfigure(5, weight=1)
        self._email_box = ctk.CTkTextbox(
            page, height=140, font=FONT_MONO, fg_color=NAVY_2, text_color=PAPER, wrap="none"
        )
        self._email_box.grid(row=2, column=0, sticky="ew")
        self._email_box.insert(
            "1.0",
            "Paste the email's headers here. In Gmail: open the email > More (⋮) > Show "
            "original > Copy to clipboard.",
        )
        # The hint text disappears on the first click into the box.
        self._email_box.bind("<FocusIn>", self._clear_email_hint, add="+")
        self._email_hint = True

        row = ctk.CTkFrame(page, fg_color="transparent")
        row.grid(row=3, column=0, sticky="ew", pady=8)
        self._email_button = ctk.CTkButton(
            row,
            text="Check email",
            font=FONT_BODY,
            height=40,
            corner_radius=8,
            fg_color=SKY,
            text_color=NAVY,
            hover_color="#B5E2FF",
            command=self._check_pasted_email,
        )
        self._email_button.pack(side="left")
        self._email_open_button = ctk.CTkButton(
            row,
            text="Open .eml file…",
            font=FONT_BODY,
            height=40,
            corner_radius=8,
            fg_color="transparent",
            border_width=2,
            border_color=SKY,
            text_color=SKY,
            hover_color=NAVY_2,
            command=self._open_eml,
        )
        self._email_open_button.pack(side="left", padx=(8, 0))
        self._email_status = ctk.CTkLabel(
            row,
            text="The email is checked on this PC and is not saved.",
            font=FONT_LABEL,
            text_color=MUTED_ON_NAVY,
        )
        self._email_status.pack(side="left", padx=12)
        self._email_result = ctk.CTkScrollableFrame(page, fg_color=NAVY)
        self._email_result.grid(row=5, column=0, sticky="nsew")

    def _clear_email_hint(self, _event=None) -> None:
        if self._email_hint:
            self._email_box.delete("1.0", "end")
            self._email_hint = False

    def _check_pasted_email(self) -> None:
        text = "" if self._email_hint else self._email_box.get("1.0", "end-1c").strip()
        if not text:
            self._email_status.configure(text="Paste the headers first. / पहले हेडर पेस्ट करें।")
            return
        if len(text) > email_check.MAX_EMAIL_CHARS:
            self._email_status.configure(text="Too long: 1 MB at most. / बहुत लंबा है।")
            return
        self._start_email_check(text)

    def _open_eml(self) -> None:
        path = filedialog.askopenfilename(
            parent=self.root,
            title="Open an email (.eml)",
            filetypes=[("Email files", "*.eml"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            text = email_check.read_eml_file(path)  # read only; never opened in another program
        except ValueError:
            self._email_status.configure(text="That file is too big (1 MB at most).")
            return
        except OSError:
            self._email_status.configure(text="Could not read that file.")
            return
        # Show the file's text in the box, so the user sees what was checked.
        self._email_hint = False
        self._email_box.delete("1.0", "end")
        self._email_box.insert("1.0", text)
        self._start_email_check(text)

    def _start_email_check(self, text: str) -> None:
        self._email_button.configure(state="disabled")
        self._email_open_button.configure(state="disabled")
        self._email_status.configure(text="Checking… / जाँच हो रही है…")
        self.app.run_in_background(lambda: email_check.check_email(text), self._show_email_result)

    def _show_email_result(self, result) -> None:
        self._email_button.configure(state="normal")
        self._email_open_button.configure(state="normal")
        for child in self._email_result.winfo_children():
            child.destroy()
        if isinstance(result, email_check.NotAnEmail):
            self._email_status.configure(
                text="No sender (From) found: paste the full headers. / पूरे हेडर पेस्ट करें।"
            )
            return
        if isinstance(result, Exception):
            self._email_status.configure(text="The check failed. Please try again.")
            return
        self._email_status.configure(text="Done. The email was not saved.")
        self._result_card(self._email_result, result, f"From: {result['from_domain']}")

    # --- Message check -------------------------------------------------------
    def _build_message(self, page) -> None:
        self._title(page, "Message check", "मैसेज जाँच: SMS या WhatsApp मैसेज पेस्ट करें")
        page.grid_rowconfigure(5, weight=1)
        self._message_box = ctk.CTkTextbox(
            page, height=120, font=FONT_BODY, fg_color=NAVY_2, text_color=PAPER, wrap="word"
        )
        self._message_box.grid(row=2, column=0, sticky="ew")
        row = ctk.CTkFrame(page, fg_color="transparent")
        row.grid(row=3, column=0, sticky="ew", pady=8)
        self._message_button = ctk.CTkButton(
            row,
            text="Check message",
            font=FONT_BODY,
            height=40,
            corner_radius=8,
            fg_color=SKY,
            text_color=NAVY,
            hover_color="#B5E2FF",
            command=self._check_message,
        )
        self._message_button.pack(side="left")
        self._message_status = ctk.CTkLabel(
            row,
            text="The message is checked on this PC and is not saved.",
            font=FONT_LABEL,
            text_color=MUTED_ON_NAVY,
        )
        self._message_status.pack(side="left", padx=12)
        self._message_result = ctk.CTkScrollableFrame(page, fg_color=NAVY)
        self._message_result.grid(row=5, column=0, sticky="nsew")

    def _check_message(self) -> None:
        text = self._message_box.get("1.0", "end-1c").strip()
        if not text:
            self._message_status.configure(text="Paste a message first. / पहले मैसेज पेस्ट करें।")
            return
        if len(text) > 5000:
            self._message_status.configure(text="Too long: 5,000 characters at most.")
            return
        self._message_button.configure(state="disabled")
        self._message_status.configure(text="Checking… / जाँच हो रही है…")
        self.app.run_in_background(
            lambda: message_check.check_message(text), self._show_message_result
        )

    def _show_message_result(self, result) -> None:
        self._message_button.configure(state="normal")
        for child in self._message_result.winfo_children():
            child.destroy()
        if isinstance(result, Exception):
            self._message_status.configure(text="The check failed. Please try again.")
            return
        self._message_status.configure(text="Done. The message was not saved.")
        self._result_card(self._message_result, result)

    def _result_card(self, parent, result: dict, subtitle: str = "") -> None:
        """Verdict chip, the English + Hindi explanation and all reasons (message / email)."""
        card = self._card(parent)
        self._chip(card, result["verdict"], result["score"]).grid(
            row=0, column=0, columnspan=2, padx=12, pady=(10, 6), sticky="w"
        )
        if subtitle:
            ctk.CTkLabel(
                card, text=_short(subtitle), font=FONT_MONO, text_color=MUTED_ON_NAVY, anchor="w"
            ).grid(row=0, column=2, sticky="e", padx=12, pady=(10, 6))
        explanation = result["explanation"]
        explanation_en = ctk.CTkLabel(
            card,
            text=explanation["en"],
            font=FONT_BODY,
            text_color=PAPER,
            anchor="w",
            justify="left",
            wraplength=500,
        )
        explanation_en.grid(row=1, column=0, columnspan=3, sticky="w", padx=12)
        explanation_hi = ctk.CTkLabel(
            card,
            text=explanation["hi"],
            font=FONT_HINDI,
            text_color=MUTED_ON_NAVY,
            anchor="w",
            justify="left",
            wraplength=500,
        )
        explanation_hi.grid(row=2, column=0, columnspan=3, sticky="w", padx=12, pady=(0, 8))
        self._wrap_to_card(card, [explanation_en, explanation_hi], right_margin=20)
        self._reason_lines(card, result["reasons"], row=3, limit=12)

    # --- Settings ------------------------------------------------------------
    def _build_settings(self, page) -> None:
        self._title(page, "Settings", "सेटिंग्स")
        # Settings is taller than the window, so everything below the title goes into a
        # scrollable area. (`page` now means that area for the rest of this method.)
        page.grid_rowconfigure(2, weight=1)
        body = ctk.CTkScrollableFrame(page, fg_color=NAVY)
        body.grid(row=2, column=0, sticky="nsew")
        body.grid_columnconfigure(0, weight=1)
        page = body
        self._section(page, 2, "Watched folders")
        ctk.CTkLabel(
            page,
            text=f"Downloads: {config.downloads_folder()}",
            font=FONT_LABEL,
            text_color=PAPER,
            anchor="w",
        ).grid(row=3, column=0, sticky="w")
        folder_row = ctk.CTkFrame(page, fg_color="transparent")
        folder_row.grid(row=4, column=0, sticky="ew", pady=6)
        folder_row.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(folder_row, text="Extra folder:", font=FONT_LABEL, text_color=PAPER).grid(
            row=0, column=0, padx=(0, 8)
        )
        self._folder_entry = ctk.CTkEntry(folder_row, font=FONT_LABEL, height=36)
        self._folder_entry.insert(0, config.extra_watch_folder())
        self._folder_entry.grid(row=0, column=1, sticky="ew")
        ctk.CTkButton(
            folder_row,
            text="Browse…",
            width=90,
            height=36,
            font=FONT_LABEL,
            fg_color="transparent",
            border_width=2,
            border_color=SKY,
            text_color=SKY,
            hover_color=NAVY_2,
            command=self._browse_folder,
        ).grid(row=0, column=2, padx=6)
        ctk.CTkButton(
            folder_row,
            text="Save",
            width=80,
            height=36,
            font=FONT_LABEL,
            fg_color=SKY,
            text_color=NAVY,
            hover_color="#B5E2FF",
            command=self._save_folder,
        ).grid(row=0, column=3)
        self._watching_label = ctk.CTkLabel(
            page, text="", font=FONT_LABEL, text_color=MUTED_ON_NAVY, anchor="w", justify="left"
        )
        self._watching_label.grid(row=5, column=0, sticky="w")

        self._build_first_run_card(page)  # row 0 of this area, hidden once a key is active
        self._build_api_keys(page, first_row=6)  # rows 6-10
        self._api_label = ctk.CTkLabel(
            page, text="Local engine: starting…", font=FONT_LABEL, text_color=PAPER
        )
        self._api_label.grid(row=11, column=0, sticky="w", pady=(4, 0))
        ctk.CTkLabel(
            page,
            text="Only a file's fingerprint (SHA-256) is sent to VirusTotal, never the file.\n"
            "फ़ाइल नहीं, केवल उसका फ़िंगरप्रिंट (SHA-256) VirusTotal को भेजा जाता है।",
            font=FONT_HINDI_SMALL,
            text_color=MUTED_ON_NAVY,
            justify="left",
        ).grid(row=12, column=0, sticky="w", pady=(4, 0))

        self._build_pairing(page, first_row=13)

        self._build_protect(page, first_row=17)

    # --- API keys (optional) -----------------------------------------------------
    def _small_button(self, parent, text: str, command, primary: bool = False, width: int = 80):
        """Save / Remove / Test buttons: filled for the main action, outlined otherwise."""
        if primary:
            colours = {"fg_color": SKY, "text_color": NAVY, "hover_color": "#B5E2FF"}
        else:
            colours = {
                "fg_color": "transparent",
                "border_width": 2,
                "border_color": SKY,
                "text_color": SKY,
                "hover_color": NAVY_2,
            }
        return ctk.CTkButton(
            parent, text=text, width=width, height=36, font=FONT_LABEL, command=command, **colours
        )

    def _build_first_run_card(self, page) -> None:
        """Short "you don't need keys" card for people who start with no key at all."""
        self._first_run_card = ctk.CTkFrame(page, fg_color=NAVY_2, corner_radius=10)
        self._first_run_card.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        self._first_run_card.grid_columnconfigure(0, weight=1)
        lines = [
            (api_keys.NO_KEY_CARD_EN, FONT_LABEL, PAPER),
            (api_keys.NO_KEY_CARD_HI, FONT_HINDI_SMALL, MUTED_ON_NAVY),
        ]
        for name, adds_en, adds_hi in api_keys.SERVICE_INFO.values():
            lines.append((f"• {name}: {adds_en}", FONT_LABEL, PAPER))
            lines.append((f"   {adds_hi}", FONT_HINDI_SMALL, MUTED_ON_NAVY))
        for row, (text, font, colour) in enumerate(lines):
            ctk.CTkLabel(
                self._first_run_card,
                text=text,
                font=font,
                text_color=colour,
                justify="left",
                anchor="w",
                wraplength=600,
            ).grid(row=row, column=0, sticky="w", padx=14, pady=(10 if row == 0 else 2, 2))
        self._small_button(
            self._first_run_card, "Got it", self._dismiss_first_run_card, primary=True
        ).grid(row=len(lines), column=0, sticky="w", padx=14, pady=(8, 12))
        self._refresh_first_run_card()

    def _refresh_first_run_card(self) -> None:
        """Show the card only while no key is active and it has not been dismissed."""
        if api_keys.any_active() or config.app_setting("keys_card_dismissed", False):
            self._first_run_card.grid_remove()
        else:
            self._first_run_card.grid()

    def _dismiss_first_run_card(self) -> None:
        config.save_app_setting("keys_card_dismissed", True)
        self._refresh_first_run_card()

    def _build_api_keys(self, page, first_row: int) -> None:
        """One card per service: masked box, Save / Remove / Test, and a status line.

        A saved key is shown only as "Active", never again as text. The box is emptied
        after Save. The work is done by engine/api_keys.py (storage) and
        engine/key_check.py (Test); this only shows it and forwards clicks.
        """
        self._section(page, first_row, "API keys (optional)")
        ctk.CTkLabel(
            page,
            text="Keys are saved in Windows Credential Manager, never in the project folder. "
            "A key in .env is used first.\n"
            "Keys Windows Credential Manager में सेव होती हैं, प्रोजेक्ट फ़ोल्डर में नहीं। "
            ".env की key पहले इस्तेमाल होती है।",
            font=FONT_HINDI_SMALL,
            text_color=MUTED_ON_NAVY,
            justify="left",
            anchor="w",
            wraplength=600,
        ).grid(row=first_row + 1, column=0, sticky="w")

        self._key_widgets: dict[str, dict] = {}
        for offset, (service, info) in enumerate(api_keys.SERVICE_INFO.items()):
            name, adds_en, adds_hi = info
            card = ctk.CTkFrame(page, fg_color=NAVY_2, corner_radius=10)  # not _card(): it packs
            card.grid(row=first_row + 2 + offset, column=0, sticky="ew", pady=4)
            card.grid_columnconfigure(0, weight=1)
            ctk.CTkLabel(card, text=name, font=FONT_BODY, text_color=PAPER, anchor="w").grid(
                row=0, column=0, columnspan=4, sticky="w", padx=14, pady=(10, 0)
            )
            ctk.CTkLabel(
                card,
                text=f"{adds_en}\n{adds_hi}",
                font=FONT_HINDI_SMALL,
                text_color=MUTED_ON_NAVY,
                justify="left",
                anchor="w",
                wraplength=560,
            ).grid(row=1, column=0, columnspan=4, sticky="w", padx=14)
            entry = ctk.CTkEntry(
                card, font=FONT_LABEL, height=36, show="•", placeholder_text="Paste a key here"
            )
            entry.grid(row=2, column=0, sticky="ew", padx=(14, 6), pady=6)
            buttons = (
                ("Save", lambda s=service: self._save_key(s), True),
                ("Remove", lambda s=service: self._remove_key(s), False),
                ("Test", lambda s=service: self._test_key(s), False),
            )
            test_button = None
            for column, (text, command, primary) in enumerate(buttons, start=1):
                button = self._small_button(card, text, command, primary=primary)
                button.grid(row=2, column=column, padx=(0, 6 if column < 3 else 14))
                if text == "Test":
                    test_button = button
            widgets = {"entry": entry, "test_button": test_button}
            next_row = 3
            if service == "gemini":
                model_row = ctk.CTkFrame(card, fg_color="transparent")
                model_row.grid(row=3, column=0, columnspan=4, sticky="ew", padx=14)
                model_row.grid_columnconfigure(1, weight=1)
                ctk.CTkLabel(model_row, text="Model:", font=FONT_LABEL, text_color=PAPER).grid(
                    row=0, column=0, padx=(0, 8)
                )
                model_entry = ctk.CTkEntry(model_row, font=FONT_LABEL, height=32)
                model_entry.insert(0, config.gemini_model())
                model_entry.grid(row=0, column=1, sticky="ew")
                widgets["model_entry"] = model_entry
                next_row = 4
            status = ctk.CTkLabel(
                card,
                text="",
                font=FONT_HINDI_SMALL,
                text_color=PAPER,
                justify="left",
                anchor="w",
                wraplength=560,
            )
            status.grid(row=next_row, column=0, columnspan=4, sticky="w", padx=14, pady=(6, 0))
            result = ctk.CTkLabel(
                card,
                text="",
                font=FONT_HINDI_SMALL,
                text_color=PAPER,
                justify="left",
                anchor="w",
                wraplength=560,
            )
            result.grid(row=next_row + 1, column=0, columnspan=4, sticky="w", padx=14, pady=(0, 10))
            widgets["status"] = status
            widgets["result"] = result
            self._key_widgets[service] = widgets
        self._refresh_key_status()

    def _refresh_key_status(self) -> None:
        """Re-read where each key comes from, and show or hide the first-run card."""
        for service, widgets in self._key_widgets.items():
            en, hi = api_keys.describe(service)
            active = api_keys.key_source(service) != "none"
            widgets["status"].configure(
                text=f"{en}\n{hi}", text_color=SAFE if active else MUTED_ON_NAVY
            )
        self._refresh_first_run_card()

    def _key_message(self, service: str, en: str, hi: str, good: bool | None = None) -> None:
        colour = PAPER if good is None else (SAFE if good else DANGER)
        self._key_widgets[service]["result"].configure(text=f"{en}\n{hi}", text_color=colour)

    def _save_key(self, service: str) -> None:
        widgets = self._key_widgets[service]
        saved_something = False
        if service == "gemini":
            model = widgets["model_entry"].get().strip()
            if model != config.gemini_model():  # only write when it was changed
                config.save_app_setting("gemini_model", model)
                saved_something = True
        typed = widgets["entry"].get().strip()
        if typed:
            problem = api_keys.save_key(service, typed)
            if problem:
                self._key_message(service, *problem, good=False)
                return
            widgets["entry"].delete(0, tkinter.END)  # the key is never kept on screen
            saved_something = True
        if saved_something:
            self._key_message(
                service,
                "Saved. It is used from the next check, no restart needed.",
                "सेव हो गया। अगली जाँच से इस्तेमाल होगा, रीस्टार्ट की ज़रूरत नहीं।",
                good=True,
            )
        else:
            self._key_message(service, "Nothing new to save.", "सेव करने के लिए कुछ नया नहीं है।")
        self._refresh_key_status()

    def _remove_key(self, service: str) -> None:
        source = api_keys.key_source(service)
        if source == "none":
            self._key_message(service, "No key is saved.", "कोई key सेव नहीं है।")
            return
        if source == "env":
            self._key_message(
                service,
                "This key comes from .env or the environment. Delete it there to remove it.",
                "यह key .env या एनवायरनमेंट से आ रही है। हटाने के लिए उसे वहाँ से मिटाएँ।",
            )
            return
        name = api_keys.SERVICE_INFO[service][0]
        if not messagebox.askyesno(
            "PhishSecure",
            f"Remove the saved {name} key from this PC?\n\nइस PC से सेव की हुई {name} key हटाएँ?",
            parent=self.root,
        ):
            return
        still_active = api_keys.remove_key(service)
        if still_active:
            self._key_message(
                service,
                "Saved key removed. A key from .env is still in use.",
                "सेव की हुई key हट गई। .env की key अब भी इस्तेमाल हो रही है।",
            )
        else:
            self._key_message(service, "Key removed.", "Key हटा दी गई।", good=True)
        self._refresh_key_status()

    def _test_key(self, service: str) -> None:
        """Test the typed key, or the active one if the box is empty. Runs off the Tk thread."""
        widgets = self._key_widgets[service]
        key = widgets["entry"].get().strip() or api_keys.get_key(service)
        problem = api_keys.check_value(key) if key else None
        if not key:
            self._key_message(
                service, "Paste a key (or save one) first.", "पहले key पेस्ट करें या सेव करें।"
            )
            return
        if problem:
            self._key_message(service, *problem, good=False)
            return
        model = ""
        if service == "gemini":
            model = widgets["model_entry"].get().strip() or config.gemini_model()
        widgets["test_button"].configure(state="disabled")
        self._key_message(service, "Testing…", "जाँच हो रही है…")

        def show(outcome) -> None:
            widgets["test_button"].configure(state="normal")
            if isinstance(outcome, Exception):  # key_check never raises, but be safe
                self._key_message(service, "The test could not run.", "जाँच नहीं हो सकी।", good=False)
                return
            ok, en, hi = outcome
            self._key_message(service, en, hi, good=ok)

        self.app.run_in_background(lambda: key_check.run_test(service, key, model), show)

    # --- "Protect my whole PC" ----------------------------------------------------
    def _build_protect(self, page, first_row: int) -> None:
        """The whole-PC DNS switch, Pause / Turn back on, and its status lines.
        The work happens in engine/dns_switch.py; this only shows it and forwards clicks."""
        self._section(page, first_row, "Protect my whole PC")
        ctk.CTkLabel(
            page,
            text="Makes every app on this PC use Cloudflare's malware-blocking DNS (1.1.1.2). "
            "Windows asks for permission each time. Your own settings are saved and put "
            "back when you switch this off or quit PhishSecure.\n"
            "इस PC के हर ऐप के लिए Cloudflare का मैलवेयर रोकने वाला DNS (1.1.1.2) चालू करता है। "
            "बंद करने या ऐप छोड़ने पर आपकी अपनी सेटिंग वापस आ जाती है।",
            font=FONT_HINDI_SMALL,
            text_color=PAPER,
            justify="left",
            anchor="w",
            wraplength=600,
        ).grid(row=first_row + 1, column=0, sticky="w")

        controls = ctk.CTkFrame(page, fg_color="transparent")
        controls.grid(row=first_row + 2, column=0, sticky="w", pady=6)
        self._protect_switch = ctk.CTkSwitch(
            controls,
            text="Protect my whole PC",
            font=FONT_BODY,
            text_color=PAPER,
            progress_color=SAFE,
            command=self.app.toggle_protection,
        )
        self._protect_switch.grid(row=0, column=0, padx=(0, 16))
        self._pause_button = ctk.CTkButton(
            controls,
            text="Pause 10 minutes",
            width=150,
            height=36,
            font=FONT_LABEL,
            fg_color="transparent",
            border_width=2,
            border_color=SKY,
            text_color=SKY,
            hover_color=NAVY_2,
            command=self.app.dns.pause,
        )
        self._pause_button.grid(row=0, column=1, padx=(0, 8))
        self._resume_button = ctk.CTkButton(
            controls,
            text="Turn back on now",
            width=150,
            height=36,
            font=FONT_LABEL,
            fg_color=SKY,
            text_color=NAVY,
            hover_color="#B5E2FF",
            command=self.app.dns.resume,
        )
        self._protect_label = ctk.CTkLabel(
            page,
            text="Checking…",
            font=FONT_HINDI_SMALL,
            text_color=MUTED_ON_NAVY,
            justify="left",
            anchor="w",
            wraplength=600,
        )
        self._protect_label.grid(row=first_row + 3, column=0, sticky="w")
        ctk.CTkLabel(
            page,
            text="Use Pause for hotel, railway or airport Wi-Fi login pages that don't open.\n"
            "होटल, रेलवे या एयरपोर्ट Wi-Fi का लॉगिन पेज न खुले तो Pause दबाएँ।",
            font=FONT_HINDI_SMALL,
            text_color=MUTED_ON_NAVY,
            justify="left",
            anchor="w",
        ).grid(row=first_row + 4, column=0, sticky="w", pady=(4, 0))

    def show_protect_status(self, status) -> None:
        """Called on the Tk thread with a dns_switch.ProtectStatus."""
        from engine.dns_switch import describe

        # select()/deselect() only move the switch; they don't call toggle_protection.
        if status.on or status.paused_until:
            self._protect_switch.select()
        else:
            self._protect_switch.deselect()
        self._protect_switch.configure(state="disabled" if status.busy else "normal")
        can_pause = status.on and not status.busy and not status.paused_until
        self._pause_button.configure(state="normal" if can_pause else "disabled")
        if status.paused_until and not status.busy:
            self._resume_button.grid(row=0, column=2)
        else:
            self._resume_button.grid_remove()
        en, hi = describe(status)
        self._protect_label.configure(text=f"{en}\n{hi}")

    # --- Pairing with the Chrome extension -------------------------------------
    def _build_pairing(self, page, first_row: int) -> None:
        """Shows the pairing token so the user can copy it into the extension popup.

        The token is the secret the extension must send with every request
        (X-PhishSecure-Token). It is hidden by default (dots) so it is not visible over
        someone's shoulder; "Show" reveals it, "Copy token" puts it on the clipboard.
        """
        self._section(page, first_row, "Browser extension (pairing)")
        ctk.CTkLabel(
            page,
            text="1. Click 'Copy token'.  2. Open the PhishSecure extension in Chrome.  "
            "3. Paste the token and click Pair.\n"
            "टोकन कॉपी करें, Chrome में PhishSecure एक्सटेंशन खोलें, टोकन पेस्ट करें और Pair दबाएँ।",
            font=FONT_HINDI_SMALL,
            text_color=PAPER,
            justify="left",
            anchor="w",
        ).grid(row=first_row + 1, column=0, sticky="w")

        token_row = ctk.CTkFrame(page, fg_color="transparent")
        token_row.grid(row=first_row + 2, column=0, sticky="ew", pady=6)
        token_row.grid_columnconfigure(0, weight=1)
        self._token_shown = False
        self._token_label = ctk.CTkLabel(
            token_row, text="", font=FONT_MONO, text_color=PAPER, anchor="w"
        )
        self._token_label.grid(row=0, column=0, sticky="ew")
        self._token_button = ctk.CTkButton(
            token_row,
            text="Show",
            width=80,
            height=36,
            font=FONT_LABEL,
            fg_color="transparent",
            border_width=2,
            border_color=SKY,
            text_color=SKY,
            hover_color=NAVY_2,
            command=self._toggle_token,
        )
        self._token_button.grid(row=0, column=1, padx=6)
        ctk.CTkButton(
            token_row,
            text="Copy token",
            width=110,
            height=36,
            font=FONT_LABEL,
            fg_color=SKY,
            text_color=NAVY,
            hover_color="#B5E2FF",
            command=self._copy_token,
        ).grid(row=0, column=2)
        self._show_token_text()
        ctk.CTkLabel(
            page,
            text=f"Allowed extension ID: {config.EXTENSION_ID}",
            font=FONT_LABEL,
            text_color=MUTED_ON_NAVY,
            anchor="w",
        ).grid(row=first_row + 3, column=0, sticky="w")

    def _show_token_text(self) -> None:
        token = config.api_token()
        if self._token_shown:
            text = token
        else:
            text = token[:4] + "•" * 20  # only the first 4 characters, as a hint
        self._token_label.configure(text=text)

    def _toggle_token(self) -> None:
        self._token_shown = not self._token_shown
        self._token_button.configure(text="Hide" if self._token_shown else "Show")
        self._show_token_text()

    def _copy_token(self) -> None:
        """Put the token on the Windows clipboard (Tk's clipboard is the system one)."""
        self.root.clipboard_clear()
        self.root.clipboard_append(config.api_token())
        messagebox.showinfo(
            "PhishSecure",
            "Token copied. Paste it into the PhishSecure extension and click Pair.\n\n"
            "टोकन कॉपी हो गया। इसे एक्सटेंशन में पेस्ट करें और Pair दबाएँ।",
            parent=self.root,
        )

    def _section(self, page, row: int, text: str) -> None:
        ctk.CTkLabel(page, text=text, font=FONT_BODY, text_color=SKY, anchor="w").grid(
            row=row, column=0, sticky="w", pady=(16, 4)
        )

    def _browse_folder(self) -> None:
        chosen = filedialog.askdirectory(parent=self.root, title="Choose a folder to watch")
        if chosen:
            self._folder_entry.delete(0, tkinter.END)
            self._folder_entry.insert(0, str(Path(chosen)))

    def _save_folder(self) -> None:
        folders = self.app.set_extra_folder(self._folder_entry.get().strip())
        self.show_watched(folders)

    def show_watched(self, folders: list[Path]) -> None:
        text = "Now watching:\n" + "\n".join(f"  {f}" for f in folders) if folders else ""
        self._watching_label.configure(text=text or "Not watching any folder.")

    def show_api_status(self, running: bool) -> None:
        if running:
            text = f"Local engine: running on {config.API_HOST}:{config.API_PORT}"
        else:
            text = "Local engine: not running"
        self._api_label.configure(text=text)

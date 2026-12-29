import tkinter as tk
from tkinter import ttk
import re
import secrets
import string
import math
import os
import datetime

# =========================================================
# Helpers
# =========================================================
def load_common_passwords(filename="common_passwords.txt"):
    if os.path.exists(filename):
        with open(filename, "r", encoding="utf-8", errors="ignore") as f:
            return set(line.strip() for line in f if line.strip())
    return set()

COMMON_PASSWORDS = load_common_passwords()

def character_pool_size(pw):
    pool = 0
    if re.search(r'[a-z]', pw): pool += 26
    if re.search(r'[A-Z]', pw): pool += 26
    if re.search(r'\d', pw): pool += 10
    if re.search(r'[^A-Za-z0-9\s]', pw): pool += 33
    return pool

def estimate_entropy(pw):
    pool = character_pool_size(pw)
    if not pool:
        return 0
    return len(pw) * math.log2(pool)

def timestamp():
    return datetime.datetime.now().strftime("[%H:%M:%S]")

# =========================================================
# Analyzer
# =========================================================
def analyze_password(pw):
    score = 0
    tips = []

    if not pw:
        return "Very Weak", ["Password is empty."]

    if pw in COMMON_PASSWORDS:
        return "Very Weak", ["This password is extremely common — avoid it."]

    L = len(pw)
    if L < 8:
        tips.append("Use at least 8 characters.")
    elif L < 12:
        score += 2
    else:
        score += 4

    lowers = re.search(r"[a-z]", pw)
    uppers = re.search(r"[A-Z]", pw)
    digits = re.search(r"\d", pw)
    specials = re.search(r"[^A-Za-z0-9\s]", pw)

    score += sum(bool(x) for x in [lowers, uppers, digits, specials])

    if not lowers:
        tips.append("Add lowercase letters.")
    if not uppers:
        tips.append("Add uppercase letters.")
    if not digits:
        tips.append("Add digits.")
    if not specials:
        tips.append("Add special characters (!@#$ etc).")

    entropy = estimate_entropy(pw)

    if score >= 8 and entropy >= 60:
        return "Very Strong", tips
    elif score >= 6:
        return "Strong", tips
    elif score >= 4:
        return "Moderate", tips
    elif score >= 2:
        return "Weak", tips
    else:
        return "Very Weak", tips

# =========================================================
# Password generator
# =========================================================
def generate_password(length=16):
    chars = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{};:,./?"
    return ''.join(secrets.choice(chars) for _ in range(length))

# =========================================================
# GUI App
# =========================================================
class PasswordApp:
    def __init__(self, root):
        self.root = root
        root.title("Password Strength Analyzer")
        root.geometry("540x480")
        root.resizable(False, False)

        self.password_history = []  # store masked passwords

        # -----------------------------------------------
        # PASSWORD ENTRY + BUTTONS
        # -----------------------------------------------
        tk.Label(root, text="Enter Password:", font=("Arial", 11)).pack(pady=(10, 4))

        entry_frame = tk.Frame(root)
        entry_frame.pack()

        self.entry = tk.Entry(entry_frame, show="*", font=("Arial", 12), width=30)
        self.entry.grid(row=0, column=0, padx=5)
        self.entry.bind("<KeyRelease>", self.auto_analyze_handler)

        # right-click menu
        self.menu = tk.Menu(self.entry, tearoff=0)
        self.menu.add_command(label="Copy", command=self.copy_password)
        self.menu.add_command(label="Paste", command=self.paste_password)
        self.menu.add_command(label="Clear", command=lambda: self.entry.delete(0, tk.END))
        self.menu.add_command(label="Select All", command=lambda: self.entry.select_range(0, tk.END))
        self.entry.bind("<Button-3>", self.show_right_click)

        self.showing = False
        self.toggle_btn = tk.Button(entry_frame, text="Show", width=6, command=self.toggle_password)
        self.toggle_btn.grid(row=0, column=1, padx=3)

        tk.Button(entry_frame, text="Copy", width=6, command=self.copy_password).grid(row=0, column=2, padx=3)
        tk.Button(entry_frame, text="Paste", width=6, command=self.paste_password).grid(row=0, column=3, padx=3)
        tk.Button(entry_frame, text="Clear", width=6, command=self.clear_password).grid(row=0, column=4, padx=3)

        # -----------------------------------------------
        # BUTTONS — Analyze / Generate / Clear Log
        # -----------------------------------------------
        btn_frame = tk.Frame(root)
        btn_frame.pack(pady=7)

        tk.Button(btn_frame, text="Analyze", width=10,
                  command=lambda: self.check_password(from_auto=False)).grid(row=0, column=0, padx=5)
        tk.Button(btn_frame, text="Generate", width=10, command=self.generate_and_insert).grid(row=0, column=1, padx=5)
        tk.Button(btn_frame, text="Clear Log", width=10, command=self.clear_log).grid(row=0, column=2, padx=5)

        # -----------------------------------------------
        # OPTIONS: auto analyze + show generated pw
        # -----------------------------------------------
        options_frame = tk.Frame(root)
        options_frame.pack(pady=3)

        self.auto_analyze = tk.BooleanVar()
        tk.Checkbutton(options_frame, text="Auto Analyze", variable=self.auto_analyze).grid(row=0, column=0, padx=5)

        self.show_generated_pw = tk.BooleanVar()
        tk.Checkbutton(options_frame, text="Show Generated in Log",
                       variable=self.show_generated_pw).grid(row=0, column=1, padx=5)

        # -----------------------------------------------
        # LOG BOX + SCROLLBAR
        # -----------------------------------------------
        log_frame = tk.Frame(root)
        log_frame.pack()

        scrollbar = tk.Scrollbar(log_frame)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        self.log = tk.Text(log_frame, height=16, width=70, font=("Consolas", 10), yscrollcommand=scrollbar.set)
        self.log.pack(side=tk.LEFT)
        scrollbar.config(command=self.log.yview)

        self.log_message("Password Analyzer ready.")

        # -----------------------------------------------
        # KEYBOARD SHORTCUTS
        # -----------------------------------------------
        root.bind("<Return>", lambda e: self.check_password(from_auto=False))
        root.bind("<Control-g>", lambda e: self.generate_and_insert())
        root.bind("<Control-l>", lambda e: self.clear_log())

    # =========================================================
    # Helpers
    # =========================================================
    def log_message(self, msg, color=None):
        start_index = self.log.index("end-1c")
        self.log.insert(tk.END, f"{timestamp()} {msg}\n")
        if color:
            # tag the last inserted line
            line_start = float(self.log.index("end-2l"))
            line_end = float(self.log.index("end-1l"))
            self.log.tag_add(color, f"{int(line_start)}.0", f"{int(line_end)}.end")
            self.log.tag_config(color, foreground=color)
        self.log.see(tk.END)

    def show_right_click(self, event):
        self.menu.tk_popup(event.x_root, event.y_root)

    def toggle_password(self):
        self.showing = not self.showing
        self.entry.config(show="" if self.showing else "*")
        self.toggle_btn.config(text="Hide" if self.showing else "Show")

    def clear_password(self):
        self.entry.delete(0, tk.END)
        self.log_message("Password field cleared.")

    def copy_password(self):
        pw = self.entry.get()
        if pw:
            self.root.clipboard_clear()
            self.root.clipboard_append(pw)
            self.log_message("Password copied to clipboard.")

    def paste_password(self):
        try:
            pw = self.root.clipboard_get()
            self.entry.delete(0, tk.END)
            self.entry.insert(0, pw)
            self.log_message("Password pasted from clipboard.")
        except:
            self.log_message("Clipboard empty or invalid.")

    # =========================================================
    # Main Features
    # =========================================================
    def auto_analyze_handler(self, event):
        if self.auto_analyze.get():
            # Auto mode: check password but DO NOT show suggestions
            self.check_password(from_auto=True)

    def check_password(self, from_auto=False):
        pw = self.entry.get()
        label, tips = analyze_password(pw)

        # store in history (masked) if not empty
        if pw:
            masked = "*" * len(pw)
            self.password_history.append(masked)
            self.password_history = self.password_history[-10:]  # keep last 10

        color_map = {
            "Very Weak": "red",
            "Weak": "orange",
            "Moderate": "gold",
            "Strong": "green",
            "Very Strong": "blue"
        }

        self.log_message("Analyzed password (hidden).")
        self.log_message(f"Strength: {label}", color=color_map.get(label))

        # Only show suggestions when:
        # - password does NOT meet criteria (tips list not empty)
        # - and the user explicitly analyzed (not from auto analyze)
        if not from_auto and tips:
            self.log_message("Suggestions:")
            for t in tips:
                self.log_message(f" - {t}")
            self.log_message("")
        else:
            # just add a blank line for spacing when no suggestions printed
            self.log_message("")

    def generate_and_insert(self):
        pw = generate_password()
        self.entry.delete(0, tk.END)
        self.entry.insert(0, pw)

        if self.show_generated_pw.get():
            self.log_message(f"Generated Password: {pw}")
        else:
            self.log_message("Generated a new password (hidden).")

    def clear_log(self):
        self.log.delete("1.0", tk.END)
        self.log_message("Log cleared.")

# =========================================================
# Run
# =========================================================
if __name__ == "__main__":
    root = tk.Tk()
    PasswordApp(root)
    root.mainloop()

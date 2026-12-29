"""Desktop interface for local JWT analysis and reporting."""
from __future__ import annotations
import json, sys, os
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
from tkinter import font as tkfont
from .core import parse_token, verify_with_error, JWTError
from .jwk import verify_with_jwks
from .policy import audit_claim_policy
from .report import write_html
from .workspace import generate_symmetric_key, parse_json_draft, save_key_file

BG = "#F1F4F8"
SURFACE = "#FFFFFF"
INK = "#172033"
MUTED = "#43536A"
BLUE = "#174EAF"
BORDER = "#C6D0DE"
CODE = "#102039"

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("JWT Sentinel | Offline JWT Workspace")
        self.geometry("1120x850")
        self.minsize(780, 670)
        self.configure(bg=BG)
        self.option_add("*Font", ("Segoe UI", 11))
        self.option_add("*Text.Font", ("TkFixedFont", 11))
        default_font = tkfont.nametofont("TkDefaultFont")
        default_font.configure(size=11)
        fixed_font = tkfont.nametofont("TkFixedFont")
        fixed_font.configure(size=11)
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=INK, font=("Segoe UI", 11))
        style.configure("Muted.TLabel", foreground=MUTED)
        style.configure("Title.TLabel", font=("Segoe UI", 23, "bold"), foreground=INK)
        style.configure("Section.TLabel", font=("Segoe UI", 12, "bold"))
        style.configure("TButton", padding=(12, 8), background=SURFACE, foreground=INK, bordercolor=BORDER)
        style.map("TButton", background=[("active", "#E1E8F4"), ("pressed", "#D2DDED")])
        style.configure("Primary.TButton", background=BLUE, foreground="white")
        style.map("Primary.TButton", background=[("active", "#123D8B"), ("pressed", "#123D8B")], foreground=[("active", "white")])
        style.configure("TEntry", padding=5, fieldbackground=SURFACE, foreground=INK, bordercolor=BORDER)
        style.configure("TCombobox", padding=5, fieldbackground=SURFACE, foreground=INK)
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", padding=(14, 8), font=("Segoe UI", 11), background="#DCE3ED", foreground=INK)
        style.map("TNotebook.Tab", background=[("selected", SURFACE)], foreground=[("selected", BLUE)])
        outer = ttk.Frame(self, padding=(20, 14))
        outer.pack(fill="both", expand=True)
        ttk.Label(outer, text="JWT Sentinel", style="Title.TLabel").pack(anchor="w")
        ttk.Label(outer, text="Offline JWT security workspace", style="Muted.TLabel").pack(anchor="w", pady=(0, 10))
        footer = ttk.Frame(outer)
        footer.pack(side="bottom", fill="x", pady=(10, 0))
        ttk.Label(footer, text="Credit to: Maloy Roy Orko", style="Section.TLabel").pack(side="left")
        ttk.Label(footer, text="Web Security Insights  •  Local processing", style="Muted.TLabel").pack(side="right")
        self.workspace = ttk.Notebook(outer)
        self.workspace.pack(fill="both", expand=True)
        analyzer = ttk.Frame(self.workspace, padding=12)
        drafts = ttk.Frame(self.workspace, padding=16)
        keys = ttk.Frame(self.workspace, padding=16)
        self.workspace.add(analyzer, text="Token analyzer")
        self.workspace.add(drafts, text="JSON editor")
        self.workspace.add(keys, text="Symmetric keys")
        self._build_analyzer(analyzer)
        self._build_drafts(drafts)
        self._build_keys(keys)
        self.result = None
        self.result_input = None
        self.token.edit_modified(False)
        self.token.bind("<<Modified>>", self._token_changed)
        self.issuer.trace_add("write", self._input_changed)
        self.audience.trace_add("write", self._input_changed)

    def _text(self, parent, height=5, readonly=False):
        field = scrolledtext.ScrolledText(parent, height=height, wrap="word",
            bg=SURFACE, fg=CODE, insertbackground=INK, selectbackground="#B2CDF7",
            selectforeground=INK, relief="solid", bd=1, highlightthickness=1,
            highlightbackground=BORDER, highlightcolor=BLUE, padx=10, pady=8,
            font=("TkFixedFont", 11), undo=not readonly)
        if readonly:
            field.configure(state="disabled")
        return field

    def _build_analyzer(self, parent):
        ttk.Label(parent, text="Compact JWT", style="Section.TLabel").pack(anchor="w")
        self.token = self._text(parent, height=4)
        self.token.pack(fill="x", pady=(5, 8))
        fields = ttk.Frame(parent)
        fields.pack(fill="x")
        self.issuer = tk.StringVar()
        self.audience = tk.StringVar()
        for column, (label, var) in enumerate((("Expected issuer (optional)", self.issuer),
                ("Expected audience (optional)", self.audience))):
            ttk.Label(fields, text=label).grid(row=0, column=column, sticky="w")
            ttk.Entry(fields, textvariable=var).grid(row=1, column=column, sticky="ew", padx=(0, 8))
            fields.columnconfigure(column, weight=1)
        bar = ttk.Frame(parent)
        bar.pack(fill="x", pady=(9, 4))
        actions = [("Analyze token", self.analyze), ("Load file", self.load_token),
                   ("Verify key", self.verify_key), ("Verify JWKS", self.verify_jwks),
                   ("Export JSON", self.save_json), ("Export HTML", self.save_html)]
        for i, (label, command) in enumerate(actions):
            ttk.Button(bar, text=label, command=command,
                       style="Primary.TButton" if i == 0 else "TButton").grid(
                       row=i//3, column=i%3, sticky="ew", padx=3, pady=3)
            bar.columnconfigure(i%3, weight=1)
        self.status = tk.StringVar(value="Ready — paste or load a token.")
        ttk.Label(parent, textvariable=self.status, style="Muted.TLabel", wraplength=720).pack(anchor="w", pady=(3, 6))
        tabs = ttk.Notebook(parent)
        tabs.pack(fill="both", expand=True)
        self.views = {}
        for name in ("Summary", "Header", "Claims", "Findings", "Full report"):
            pane = ttk.Frame(tabs, padding=5)
            tabs.add(pane, text=name)
            text = self._text(pane, height=7, readonly=True)
            text.pack(fill="both", expand=True)
            self.views[name] = text
        self.output = self.views["Full report"]

    def _build_drafts(self, parent):
        ttk.Label(parent, text="JSON document editor", style="Section.TLabel").pack(anchor="w")
        ttk.Label(parent, text="Format and edit local JSON documents or decoded token data. Drafts do not change the analyzed token or create a signed JWT.", wraplength=650, style="Muted.TLabel").pack(anchor="w", pady=(5, 12))
        row = ttk.Frame(parent)
        row.pack(fill="x")
        ttk.Button(row, text="Load decoded header", command=lambda: self._load_draft("header")).pack(side="left", padx=(0, 6))
        ttk.Button(row, text="Load decoded claims", command=lambda: self._load_draft("claims")).pack(side="left", padx=(0, 6))
        self.draft = self._text(parent, height=12)
        self.draft.pack(fill="both", expand=True, pady=12)
        row = ttk.Frame(parent)
        row.pack(fill="x")
        ttk.Button(row, text="Format JSON", command=self._format_draft, style="Primary.TButton").pack(side="left", padx=(0, 6))
        ttk.Button(row, text="Save JSON document", command=self._save_draft).pack(side="left")
        self.draft_status = tk.StringVar(value="Ready")
        ttk.Label(parent, textvariable=self.draft_status, wraplength=650, style="Muted.TLabel").pack(anchor="w", pady=10)

    def _build_keys(self, parent):
        ttk.Label(parent, text="New symmetric key", style="Section.TLabel").pack(anchor="w")
        ttk.Label(parent, text="Generate a fresh, cryptographically random local HMAC key for your own application or test environment.", wraplength=650, style="Muted.TLabel").pack(anchor="w", pady=(5, 12))
        ttk.Label(parent, text="Key strength").pack(anchor="w")
        self.key_algorithm = tk.StringVar(value="HS256")
        ttk.Combobox(parent, state="readonly", values=("HS256", "HS384", "HS512"), textvariable=self.key_algorithm, width=16).pack(anchor="w", pady=(5, 12))
        ttk.Button(parent, text="Generate and save new key", command=self._save_new_key, style="Primary.TButton").pack(anchor="w")
        ttk.Label(parent, text="Raw binary key file. The generated secret is never displayed or copied to the clipboard. Keep it private and do not publish it in a public JWKS.", wraplength=650, style="Muted.TLabel").pack(anchor="w", pady=16)
        self.key_status = tk.StringVar(value="No key generated.")
        ttk.Label(parent, textvariable=self.key_status, wraplength=650).pack(anchor="w")

    def _load_draft(self, field):
        if not self._has_current_result():
            self.draft_status.set("Analyze a token first.")
            return
        value = getattr(self.result, field)
        self.draft.delete("1.0", "end")
        self.draft.insert("1.0", json.dumps(value, indent=2, ensure_ascii=True))
        self.draft_status.set("Loaded a separate, editable JSON copy.")

    def _format_draft(self):
        try:
            value = parse_json_draft(self.draft.get("1.0", "end"))
            self.draft.delete("1.0", "end")
            self.draft.insert("1.0", json.dumps(value, indent=2, ensure_ascii=True))
            self.draft_status.set("Valid JSON object.")
            return value
        except (ValueError, RecursionError, UnicodeError) as exc:
            self.draft_status.set("Invalid JSON: " + str(exc))
            return None

    def _save_draft(self):
        value = self._format_draft()
        if value is None:
            return
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")])
        if path:
            try:
                Path(path).write_text(json.dumps(value, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
                self.draft_status.set("JSON document saved locally.")
            except OSError as exc:
                messagebox.showerror("Save error", str(exc))

    def _save_new_key(self):
        path = filedialog.asksaveasfilename(defaultextension=".key", filetypes=[("Binary key", "*.key")], title="Save new private key")
        if not path:
            return
        try:
            key = generate_symmetric_key(self.key_algorithm.get())
            save_key_file(path, key)
            self.key_status.set(f"New {len(key)*8}-bit key saved locally. Keep the file private.")
        except (ValueError, OSError) as exc:
            messagebox.showerror("Key save error", str(exc))

    @staticmethod
    def _replace_readonly(text, value):
        text.configure(state="normal")
        text.delete("1.0", "end")
        text.insert("1.0", value)
        text.configure(state="disabled")

    def _snapshot(self):
        return (self.token.get("1.0","end").strip(), self.issuer.get().strip(), self.audience.get().strip())

    def _invalidate_result(self):
        self.result=None
        self.result_input=None
        for text in self.views.values():
            self._replace_readonly(text, "")
        self.status.set("Input changed — analyze again before verification or export.")

    def _input_changed(self, *_):
        if self.result is not None and self.result_input != self._snapshot():
            self._invalidate_result()

    def _token_changed(self, _event=None):
        if self.token.edit_modified():
            self.token.edit_modified(False)
            self._input_changed()

    def _has_current_result(self):
        self._input_changed()
        return self.result is not None

    def load_token(self):
        path=filedialog.askopenfilename(title="Select JWT text file",filetypes=[("Text files","*.txt"),("All files","*.*")])
        if path:
            try:
                with open(path,"rb") as stream: data=stream.read(1_048_577)
                if len(data)>1_048_576: raise JWTError("Token file exceeds 1 MiB")
                data=data.decode("utf-8")
                self._invalidate_result()
                self.token.delete("1.0","end"); self.token.insert("1.0",data)
                self.status.set("Token loaded locally.")
            except (OSError,UnicodeError,JWTError) as exc: messagebox.showerror("File error",str(exc))

    def analyze(self):
        self._invalidate_result()
        try:
            snapshot=self._snapshot()
            self.result=parse_token(snapshot[0])
            self._apply_policy(); self.result_input=snapshot; self.render()
        except (JWTError,OSError,ValueError,OverflowError,RecursionError) as exc:
            self._invalidate_result()
            messagebox.showerror("Analysis error",str(exc))

    def _apply_policy(self):
        if not self.result: return
        issuer=self.issuer.get().strip() or None
        audience=self.audience.get().strip() or None
        self.result.findings.extend(audit_claim_policy(self.result,issuer,audience))

    def verify_key(self):
        self.analyze()
        if not self._has_current_result(): return
        path=filedialog.askopenfilename(title="Select HMAC secret or PEM key")
        if path:
            try:
                with open(path,"rb") as stream: key=stream.read(1_048_577)
                if len(key)>1_048_576: raise JWTError("Key file exceeds 1 MiB")
                verify_with_error(self.result,key); self.render()
            except (OSError,JWTError) as exc: messagebox.showerror("Key error",str(exc))

    def verify_jwks(self):
        self.analyze()
        if not self._has_current_result(): return
        path=filedialog.askopenfilename(title="Select local JWKS JSON",filetypes=[("JSON files","*.json"),("All files","*.*")])
        if path:
            try:
                with open(path,"rb") as stream: raw=stream.read(1_048_577)
                if len(raw)>1_048_576: raise JWTError("JWKS file exceeds 1 MiB")
                document=json.loads(raw.decode("utf-8"))
                verify_with_jwks(self.result,document); self.render()
            except (OSError,UnicodeError,ValueError,JWTError,RecursionError,AttributeError,TypeError) as exc:
                self.result.verified=False
                self.result.verification="invalid: JWKS verification unsuccessful"
                self.render()
                messagebox.showerror("JWKS verification error",str(exc))

    def render(self):
        report = self.result.to_dict()
        findings = report.get("findings", [])
        summary = [
            "TOKEN ANALYSIS",
            "",
            "Signature verification: " + str(self.result.verification),
            "Algorithm: " + str(self.result.header.get("alg", "Not specified")),
            "Findings: " + str(len(findings)),
            "",
            "Decoded claims remain untrusted until signature and application policy are validated."
        ]
        details = "\n\n".join(f"[{str(item['severity']).upper()}] {item['title']}\n{item['detail']}\n{item['code']}" for item in findings) or "No token-side findings."
        content = {"Summary": "\n".join(summary),
                   "Header": json.dumps(self.result.header, indent=2, ensure_ascii=True),
                   "Claims": json.dumps(self.result.claims, indent=2, ensure_ascii=True),
                   "Findings": details,
                   "Full report": json.dumps(report, indent=2, ensure_ascii=True)}
        for name, text in self.views.items():
            self._replace_readonly(text, content[name])
        self.status.set(f"Analysis ready | Signature: {self.result.verification} | Findings: {len(findings)}")

    def save_json(self):
        if not self._has_current_result(): return
        path=filedialog.asksaveasfilename(defaultextension=".json",filetypes=[("JSON","*.json")])
        if path:
            try:
                with open(path,"w",encoding="utf-8") as stream: json.dump(self.result.to_dict(),stream,indent=2,ensure_ascii=False)
            except OSError as exc: messagebox.showerror("Save error",str(exc))

    def save_html(self):
        if not self._has_current_result(): return
        path=filedialog.asksaveasfilename(defaultextension=".html",filetypes=[("HTML","*.html")])
        if path:
            try: write_html(self.result.to_dict(),path)
            except OSError as exc: messagebox.showerror("Save error",str(exc))

def main():
    if len(sys.argv)==3 and sys.argv[1]=="--smoke-test":
        from .core import b64url_encode
        app=App()
        try:
            app.update_idletasks()
            app.update()
            parts=[b64url_encode(b'{"alg":"HS256"}'),b64url_encode(b'{"sub":"synthetic-gui-smoke"}'),""]
            app.token.insert("1.0",".".join(parts))
            app.analyze()
            if not app._has_current_result() or app.result.claims.get("sub")!="synthetic-gui-smoke":
                raise RuntimeError("Desktop analysis smoke check failed")
            if "synthetic-gui-smoke" not in app.views["Claims"].get("1.0", "end"):
                raise RuntimeError("Desktop claims view smoke check failed")
            app._load_draft("claims")
            if app._format_draft().get("sub") != "synthetic-gui-smoke":
                raise RuntimeError("JSON editor smoke check failed")
            app.workspace.select(2)
            app.update_idletasks()
            app.workspace.select(0)
            app.issuer.set("changed")
            if app._has_current_result():
                raise RuntimeError("Desktop stale-state smoke check failed")
            Path(sys.argv[2]).write_text("JWT Sentinel GUI smoke passed",encoding="utf-8")
        finally:
            app.destroy()
        return
    App().mainloop()

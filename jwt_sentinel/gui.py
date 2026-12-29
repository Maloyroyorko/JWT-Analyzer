"""Desktop interface for local JWT analysis and reporting."""
from __future__ import annotations
import json, sys
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
from tkinter import font as tkfont
from .core import parse_token, verify_with_error, JWTError, b64url_decode, b64url_encode
from .jwk import verify_with_jwks, verify_with_jwk
from .policy import audit_claim_policy
from .report import write_html
from .workspace import generate_symmetric_key, parse_json_draft, json_matches, signature_metadata, encryption_metadata, KEY_BYTES

BG = "#111111"
SURFACE = "#202020"
INK = "#FFFFFF"
MUTED = "#D3D3D3"
BLUE = "#FFFFFF"
BORDER = "#7A7A7A"
CODE = "#FFFFFF"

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
        style.map("TButton", background=[("active", "#383838"), ("pressed", "#4A4A4A")])
        style.configure("Primary.TButton", background=BLUE, foreground="#101010")
        style.map("Primary.TButton", background=[("active", "#D9D9D9"), ("pressed", "#D9D9D9")], foreground=[("active", "#101010"), ("pressed", "#101010")])
        style.configure("TCheckbutton", background=BG, foreground=INK)
        style.map("TCheckbutton", background=[("active", BG)], foreground=[("active", INK)])
        style.configure("TEntry", padding=5, fieldbackground=SURFACE, foreground=INK, bordercolor=BORDER)
        style.configure("TCombobox", padding=5, fieldbackground=SURFACE, foreground=INK, arrowcolor=INK)
        style.map("TCombobox", fieldbackground=[("readonly", SURFACE)], foreground=[("readonly", INK)])
        self.option_add("*TCombobox*Listbox.background", SURFACE)
        self.option_add("*TCombobox*Listbox.foreground", INK)
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", padding=(14, 8), font=("Segoe UI", 11), background="#303030", foreground=INK)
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
        self.workspace.add(keys, text="Keys & verification")
        self._build_analyzer(analyzer)
        self._build_drafts(drafts)
        self._build_keys(keys)
        self.result = None
        self.result_input = None
        self.memory_key = None
        self.memory_algorithm = None
        self.token.edit_modified(False)
        self.token.bind("<<Modified>>", self._token_changed)
        self.issuer.trace_add("write", self._input_changed)
        self.audience.trace_add("write", self._input_changed)

    def _text(self, parent, height=5, readonly=False):
        field = scrolledtext.ScrolledText(parent, height=height, wrap="word",
            bg=SURFACE, fg=CODE, insertbackground=INK, selectbackground="#BEBEBE",
            selectforeground="#111111", relief="solid", bd=1, highlightthickness=1,
            highlightbackground=BORDER, highlightcolor=BLUE, padx=10, pady=8,
            font="TkFixedFont", undo=not readonly)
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
                   ("Verify key file", self.verify_key), ("Verify JWKS file", self.verify_jwks),
                   ("Export JSON", self.save_json), ("Export HTML", self.save_html), ("Clear token", self.clear_token)]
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
        self.result_tabs = tabs
        for name in ("Summary", "Header", "Claims", "Signature / JWE", "Findings", "Full report"):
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
        ttk.Button(row, text="Save JSON", command=self._save_draft).pack(side="left", padx=(0, 6))
        ttk.Button(row, text="Compare header", command=lambda: self._compare_draft("header")).pack(side="left", padx=(0, 6))
        ttk.Button(row, text="Compare claims", command=lambda: self._compare_draft("claims")).pack(side="left")
        self.draft_status = tk.StringVar(value="Ready")
        ttk.Label(parent, textvariable=self.draft_status, wraplength=650, style="Muted.TLabel").pack(anchor="w", pady=10)

    def _build_keys(self, parent):
        ttk.Label(parent, text="In-app symmetric keys", style="Section.TLabel").pack(anchor="w")
        row = ttk.Frame(parent)
        row.pack(fill="x", pady=(7, 3))
        self.key_algorithm = tk.StringVar(value="HS256")
        ttk.Combobox(row, state="readonly", values=("HS256", "HS384", "HS512"), textvariable=self.key_algorithm, width=12).pack(side="left", padx=(0, 6))
        ttk.Button(row, text="Generate key", command=self._generate_memory_key, style="Primary.TButton").pack(side="left", padx=(0, 6))
        ttk.Button(row, text="Verify token", command=self._verify_memory_key).pack(side="left", padx=(0, 6))
        ttk.Button(row, text="Clear key", command=self._clear_memory_key).pack(side="left")
        self.key_status = tk.StringVar(value="No key loaded. Keys stay in app memory.")
        ttk.Label(parent, textvariable=self.key_status, wraplength=680).pack(anchor="w", pady=(2, 4))
        row = ttk.Frame(parent)
        row.pack(fill="x", pady=(3, 8))
        self.key_text = tk.StringVar()
        self.key_entry = ttk.Entry(row, textvariable=self.key_text, show="*")
        self.key_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        ttk.Button(row, text="Load Base64url key", command=self._load_memory_key).pack(side="left", padx=(0, 6))
        self.show_key = tk.BooleanVar(value=False)
        ttk.Checkbutton(row, text="Reveal", variable=self.show_key, command=lambda: self.key_entry.configure(show="" if self.show_key.get() else "*")).pack(side="left")
        ttk.Separator(parent).pack(fill="x", pady=(4, 10))
        ttk.Label(parent, text="Trusted verification key (paste JSON or PEM public key)", style="Section.TLabel").pack(anchor="w")
        self.key_document = self._text(parent, height=8)
        self.key_document.pack(fill="both", expand=True, pady=(6, 8))
        row = ttk.Frame(parent)
        row.pack(fill="x")
        ttk.Button(row, text="Verify with JWK / JWKS", command=self._verify_pasted_json, style="Primary.TButton").pack(side="left", padx=(0, 6))
        ttk.Button(row, text="Verify with PEM public key", command=self._verify_pasted_pem).pack(side="left", padx=(0, 6))
        ttk.Button(row, text="Clear input", command=lambda: self.key_document.delete("1.0", "end")).pack(side="left")
        ttk.Label(parent, text="Only use trusted keys. Verification results appear in Token analyzer. No key is saved automatically.", wraplength=660, style="Muted.TLabel").pack(anchor="w", pady=(8, 0))

    def _generate_memory_key(self):
        self.memory_algorithm = self.key_algorithm.get()
        self.memory_key = generate_symmetric_key(self.memory_algorithm)
        self.key_text.set(b64url_encode(self.memory_key))
        self.show_key.set(False)
        self.key_entry.configure(show="*")
        self.key_status.set(f"{self.memory_algorithm} | {len(self.memory_key)*8} bits | generated in memory")

    def _load_memory_key(self):
        try:
            alg = self.key_algorithm.get()
            source = self.key_text.get().strip()
            if len(source) > 4096:
                raise JWTError("Key input exceeds allowed size")
            key = b64url_decode(source)
            if len(key) < KEY_BYTES[alg]:
                raise JWTError("Key is shorter than the selected HMAC minimum")
            self.memory_key, self.memory_algorithm = key, alg
            self.key_status.set(f"{alg} | {len(key)*8} bits | loaded in memory")
        except (JWTError, ValueError, KeyError) as exc:
            self.memory_key = self.memory_algorithm = None
            self.key_status.set("Key not loaded: " + str(exc))

    def _clear_memory_key(self):
        self.memory_key = self.memory_algorithm = None
        self.key_text.set("")
        self.show_key.set(False)
        self.key_entry.configure(show="*")
        self.key_status.set("Key cleared from the app.")

    def _verify_memory_key(self):
        if self.memory_key is None:
            self.key_status.set("Generate or load a key first.")
            return
        if self.key_algorithm.get() != self.memory_algorithm or self.key_text.get().strip() != b64url_encode(self.memory_key):
            self.key_status.set("Key input changed. Load the current key first.")
            return
        self.analyze()
        if not self._has_current_result(): return
        if self.result.header.get("alg") != self.memory_algorithm:
            self.key_status.set("Token algorithm does not match the loaded key.")
            return
        verify_with_error(self.result, self.memory_key)
        self.render()
        self.workspace.select(0)

    def _verify_pasted_json(self):
        self.analyze()
        if not self._has_current_result(): return
        try:
            document = parse_json_draft(self.key_document.get("1.0", "end"))
            if "keys" in document:
                verify_with_jwks(self.result, document)
            else:
                verify_with_jwk(self.result, document)
            self.render()
            self.workspace.select(0)
        except (ValueError, TypeError, AttributeError, RecursionError, OverflowError) as exc:
            self.result.verified = False
            self.result.verification = "invalid: local JWK verification unsuccessful"
            self.render()
            messagebox.showerror("Verification error", str(exc))

    def _verify_pasted_pem(self):
        self.analyze()
        if not self._has_current_result(): return
        try:
            from cryptography.hazmat.primitives import serialization
            pem = self.key_document.get("1.0", "end").strip().encode("utf-8")
            if len(pem) > 1_048_576:
                raise JWTError("Key input exceeds 1 MiB")
            alg = self.result.header.get("alg")
            if not isinstance(alg, str) or alg not in ("RS256","RS384","RS512","PS256","PS384","PS512","ES256","ES384","ES512","EdDSA"):
                raise JWTError("PEM public keys require an asymmetric signature algorithm")
            key = serialization.load_pem_public_key(pem)
            public = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            verify_with_error(self.result, public)
            self.render()
            self.workspace.select(0)
        except (ValueError, TypeError, ImportError) as exc:
            self.result.verified = False
            self.result.verification = "invalid: PEM verification unsuccessful"
            self.render()
            messagebox.showerror("Verification error", str(exc))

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

    def _compare_draft(self, field):
        if not self._has_current_result():
            self.draft_status.set("Analyze a signed token first.")
            return
        value = self._format_draft()
        if value is None: return
        try:
            matches = json_matches(getattr(self.result, field), value)
            self.draft_status.set(f"{field.capitalize()}: " + ("exact JSON match" if matches else "JSON does not match") + " (not a signature check).")
        except (ValueError, TypeError, RecursionError) as exc:
            self.draft_status.set("Comparison failed: " + str(exc))

    def clear_token(self):
        self.token.delete("1.0", "end")
        self.issuer.set("")
        self.audience.set("")
        self._invalidate_result()
        self.status.set("Ready — paste or load a token.")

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
        if self.result_input is not None and self.result_input != self._snapshot():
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
            if snapshot[0].count(".") == 4:
                metadata = encryption_metadata(snapshot[0])
                self.result_input = snapshot
                self._replace_readonly(self.views["Summary"], "Encrypted compact JWE — metadata only. Claims are not decrypted or verified.")
                self._replace_readonly(self.views["Header"], json.dumps(metadata["protected_header"], indent=2, ensure_ascii=True))
                self._replace_readonly(self.views["Signature / JWE"], json.dumps(metadata, indent=2, ensure_ascii=True))
                self.result_tabs.select(3)
                self.status.set("JWE metadata ready | no decryption or authentication performed")
                return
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
                document=parse_json_draft(raw.decode("utf-8"))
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
                   "Signature / JWE": json.dumps(signature_metadata(self.result), indent=2, ensure_ascii=True),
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
            app._generate_memory_key()
            if len(app.memory_key) != 32:
                raise RuntimeError("In-memory key generation failed")
            app._clear_memory_key()
            if app.memory_key is not None:
                raise RuntimeError("In-memory key clear failed")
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

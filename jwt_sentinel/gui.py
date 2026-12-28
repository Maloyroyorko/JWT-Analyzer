"""Desktop interface for local JWT analysis and reporting."""
from __future__ import annotations
import json, sys
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from .core import parse_token, verify_with_error, JWTError
from .jwk import verify_with_jwks
from .policy import audit_claim_policy
from .report import write_html

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("JWT Sentinel — Web Security Insights")
        self.geometry("1080x780"); self.minsize(800,620)
        self.configure(bg="#101318")
        style=ttk.Style(self); style.theme_use("clam")
        style.configure("TFrame",background="#101318")
        style.configure("TLabel",background="#101318",foreground="#f3f4f6")
        style.configure("TButton",padding=8)
        ttk.Label(self,text="JWT SENTINEL",font=("Segoe UI",22,"bold")).pack(anchor="w",padx=18,pady=(16,2))
        ttk.Label(self,text="Local-first JWT security analysis • Maloy Roy Orko — Web Security Insights").pack(anchor="w",padx=20,pady=(0,12))
        ttk.Label(self,text="Compact JWT").pack(anchor="w",padx=18)
        self.token=tk.Text(self,height=5,wrap="word",bg="#1b2029",fg="#f3f4f6",insertbackground="white",relief="flat")
        self.token.pack(fill="x",padx=18,pady=6)
        fields=ttk.Frame(self); fields.pack(fill="x",padx=18,pady=4)
        ttk.Label(fields,text="Expected issuer").grid(row=0,column=0,sticky="w")
        self.issuer=tk.StringVar(); ttk.Entry(fields,textvariable=self.issuer,width=42).grid(row=1,column=0,sticky="ew",padx=(0,10))
        ttk.Label(fields,text="Expected audience").grid(row=0,column=1,sticky="w")
        self.audience=tk.StringVar(); ttk.Entry(fields,textvariable=self.audience,width=42).grid(row=1,column=1,sticky="ew")
        fields.columnconfigure(0,weight=1); fields.columnconfigure(1,weight=1)
        bar=ttk.Frame(self); bar.pack(fill="x",padx=18,pady=8)
        for label,command in [
            ("Analyze",self.analyze),("Load token",self.load_token),("Verify PEM/HMAC key",self.verify_key),
            ("Verify local JWKS",self.verify_jwks),("Save JSON",self.save_json),("Save HTML",self.save_html)
        ]: ttk.Button(bar,text=label,command=command).pack(side="left",padx=(0,6))
        self.status=tk.StringVar(value="Ready — token data is processed locally.")
        ttk.Label(self,textvariable=self.status).pack(anchor="w",padx=18)
        self.output=tk.Text(self,wrap="word",bg="#171b22",fg="#e5e7eb",insertbackground="white",relief="flat")
        self.output.pack(fill="both",expand=True,padx=18,pady=12)
        self.result=None
        self.result_input=None
        self.token.edit_modified(False)
        self.token.bind("<<Modified>>", self._token_changed)
        self.issuer.trace_add("write", self._input_changed)
        self.audience.trace_add("write", self._input_changed)

    def _snapshot(self):
        return (self.token.get("1.0","end").strip(), self.issuer.get().strip(), self.audience.get().strip())

    def _invalidate_result(self):
        self.result=None
        self.result_input=None
        self.output.delete("1.0","end")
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
        self.output.delete("1.0","end")
        self.output.insert("end",json.dumps(self.result.to_dict(),indent=2,ensure_ascii=False))
        self.status.set(f"Analysis ready • Signature: {self.result.verification} • Findings: {len(self.result.findings)}")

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
            app.issuer.set("changed")
            if app._has_current_result():
                raise RuntimeError("Desktop stale-state smoke check failed")
            Path(sys.argv[2]).write_text("JWT Sentinel GUI smoke passed",encoding="utf-8")
        finally:
            app.destroy()
        return
    App().mainloop()

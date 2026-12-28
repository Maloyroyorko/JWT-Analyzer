"""Desktop interface for local JWT analysis and reporting."""
from __future__ import annotations
import json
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

    def load_token(self):
        path=filedialog.askopenfilename(title="Select JWT text file",filetypes=[("Text files","*.txt"),("All files","*.*")])
        if path:
            try:
                with open(path,encoding="utf-8") as stream: data=stream.read()
                self.token.delete("1.0","end"); self.token.insert("1.0",data)
                self.status.set("Token loaded locally.")
            except OSError as exc: messagebox.showerror("File error",str(exc))

    def analyze(self):
        try:
            self.result=parse_token(self.token.get("1.0","end").strip())
            self._apply_policy(); self.render()
        except (JWTError,OSError) as exc: messagebox.showerror("Analysis error",str(exc))

    def _apply_policy(self):
        if not self.result: return
        issuer=self.issuer.get().strip() or None
        audience=self.audience.get().strip() or None
        self.result.findings.extend(audit_claim_policy(self.result,issuer,audience))

    def verify_key(self):
        if not self.result: self.analyze()
        if not self.result: return
        path=filedialog.askopenfilename(title="Select HMAC secret or PEM key")
        if path:
            try:
                with open(path,"rb") as stream: key=stream.read()
                verify_with_error(self.result,key); self.render()
            except OSError as exc: messagebox.showerror("Key error",str(exc))

    def verify_jwks(self):
        if not self.result: self.analyze()
        if not self.result: return
        path=filedialog.askopenfilename(title="Select local JWKS JSON",filetypes=[("JSON files","*.json"),("All files","*.*")])
        if path:
            try:
                with open(path,encoding="utf-8") as stream: document=json.load(stream)
                verify_with_jwks(self.result,document); self.render()
            except (OSError,json.JSONDecodeError,JWTError) as exc: messagebox.showerror("JWKS verification error",str(exc))

    def render(self):
        self.output.delete("1.0","end")
        self.output.insert("end",json.dumps(self.result.to_dict(),indent=2,ensure_ascii=False))
        self.status.set(f"Analysis ready • Signature: {self.result.verification} • Findings: {len(self.result.findings)}")

    def save_json(self):
        if not self.result: return
        path=filedialog.asksaveasfilename(defaultextension=".json",filetypes=[("JSON","*.json")])
        if path:
            try:
                with open(path,"w",encoding="utf-8") as stream: json.dump(self.result.to_dict(),stream,indent=2,ensure_ascii=False)
            except OSError as exc: messagebox.showerror("Save error",str(exc))

    def save_html(self):
        if not self.result: return
        path=filedialog.asksaveasfilename(defaultextension=".html",filetypes=[("HTML","*.html")])
        if path:
            try: write_html(self.result.to_dict(),path)
            except OSError as exc: messagebox.showerror("Save error",str(exc))

def main(): App().mainloop()

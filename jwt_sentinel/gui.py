"""Lightweight Tkinter desktop interface; no web server or telemetry."""
import json, tkinter as tk
from tkinter import ttk, filedialog, messagebox
from .core import parse_token, verify_with_error, JWTError

class App(tk.Tk):
    def __init__(self):
        super().__init__(); self.title("JWT Sentinel — Web Security Insights"); self.geometry("1000x720"); self.minsize(760,560)
        self.configure(bg="#101318"); style=ttk.Style(self); style.theme_use("clam")
        style.configure("TFrame",background="#101318"); style.configure("TLabel",background="#101318",foreground="#f3f4f6"); style.configure("TButton",padding=8)
        ttk.Label(self,text="JWT SENTINEL",font=("Segoe UI",22,"bold")).pack(anchor="w",padx=18,pady=(16,2))
        ttk.Label(self,text="JWT security analysis • Local-first • Maloy Roy Orko — Web Security Insights").pack(anchor="w",padx=20,pady=(0,12))
        ttk.Label(self,text="Compact JWT").pack(anchor="w",padx=18)
        self.token=tk.Text(self,height=5,wrap="word",bg="#1b2029",fg="#f3f4f6",insertbackground="white",relief="flat"); self.token.pack(fill="x",padx=18,pady=6)
        bar=ttk.Frame(self); bar.pack(fill="x",padx=18,pady=5)
        ttk.Button(bar,text="Analyze token",command=self.analyze).pack(side="left",padx=(0,8))
        ttk.Button(bar,text="Load token file",command=self.load).pack(side="left",padx=4)
        ttk.Button(bar,text="Verify with key…",command=self.verify).pack(side="left",padx=4)
        ttk.Button(bar,text="Save report…",command=self.save).pack(side="left",padx=4)
        self.output=tk.Text(self,wrap="word",bg="#171b22",fg="#e5e7eb",insertbackground="white",relief="flat"); self.output.pack(fill="both",expand=True,padx=18,pady=12)
        self.result=None
    def load(self):
        f=filedialog.askopenfilename();
        if f: self.token.delete("1.0","end"); self.token.insert("1.0",open(f,encoding="utf-8").read())
    def analyze(self):
        try:
            self.result=parse_token(self.token.get("1.0","end").strip()); self.render()
        except JWTError as e: messagebox.showerror("Invalid JWT",str(e))
    def verify(self):
        if not self.result: self.analyze()
        if not self.result: return
        f=filedialog.askopenfilename(title="Select HMAC or PEM key file")
        if f:
            verify_with_error(self.result,open(f,"rb").read()); self.render()
    def render(self):
        self.output.delete("1.0","end"); self.output.insert("end",json.dumps(self.result.to_dict(),indent=2,ensure_ascii=False))
    def save(self):
        if not self.result: return
        f=filedialog.asksaveasfilename(defaultextension=".json",filetypes=[("JSON","*.json")])
        if f: open(f,"w",encoding="utf-8").write(json.dumps(self.result.to_dict(),indent=2,ensure_ascii=False)+"\n")

def main(): App().mainloop()

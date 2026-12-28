"""Generate a platform-specific SHA-256 manifest for PyInstaller outputs."""
from __future__ import annotations
import hashlib, sys
from pathlib import Path

platform=sys.argv[1] if len(sys.argv)>1 else "unknown"
dist=Path("dist")
files=sorted(p for p in dist.iterdir() if p.is_file() and p.name!="SHA256SUMS-"+platform+".txt")
lines=[]
for path in files:
    digest=hashlib.sha256(path.read_bytes()).hexdigest()
    lines.append(f"{digest}  {path.name}")
(dist/f"SHA256SUMS-{platform}.txt").write_text("\n".join(lines)+"\n",encoding="utf-8")

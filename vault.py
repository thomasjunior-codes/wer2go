#!/usr/bin/env python3
"""Encrypted vault. Commands: setup | seal | open | scan | serve"""
import gzip, hashlib, http.server, io, os, pathlib, subprocess, sys, tempfile, uuid, webbrowser, zipfile, getpass
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    sys.exit("Install the one dependency first:  python -m pip install cryptography")

ROOT = pathlib.Path(__file__).resolve().parent
V = ROOT / "v"
CREDENTIALS = pathlib.Path.home() / "wer2go-credentials.txt"

def credentials():
    if os.environ.get("W2G_USER") and os.environ.get("W2G_PASS"):
        return os.environ["W2G_USER"], os.environ["W2G_PASS"]
    if CREDENTIALS.exists():
        d = dict(l.split(": ", 1) for l in CREDENTIALS.read_text(encoding="utf-8").splitlines() if ": " in l)
        return d["username"], d["password"]
    return input("Username: "), getpass.getpass("Password: ")

def cipher():
    user, password = credentials()
    text = f"{user.strip().lower()}\n{password.strip().lower()}".encode()
    return AESGCM(hashlib.pbkdf2_hmac("sha256", text, (V / "salt").read_bytes(), 600_000, 32))

def read(aes, name):
    raw = (V / name).read_bytes()
    try:
        return gzip.decompress(aes.decrypt(raw[:12], raw[12:], name.encode()))
    except Exception:
        sys.exit("Wrong username or password, or the file is damaged.")

def write(aes, name, data):
    """Encrypt, leaving the file untouched if its content has not changed (keeps git history small)."""
    if (V / name).exists() and read(aes, name) == data: return False
    iv = os.urandom(12)
    (V / name).write_bytes(iv + aes.encrypt(iv, gzip.compress(data, mtime=0), name.encode()))
    return True

def pack(paths):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for p in sorted(paths):
            if p.is_file() and "__pycache__" not in p.parts:
                z.writestr(zipfile.ZipInfo(p.relative_to(ROOT).as_posix(), (2020, 1, 1, 0, 0, 0)), p.read_bytes())
    return out.getvalue()

def seal(aes):
    if not (ROOT / "data" / "places.json").exists() or not (ROOT / "src").exists():
        sys.exit("Plain files are not here. Run:  python vault.py open")
    subprocess.run([sys.executable, str(ROOT / "src" / "prepare.py")], check=True)
    app = {k: (ROOT / "src" / f"app.{k}").read_text(encoding="utf-8") for k in ("html", "css", "js")}
    import json
    changed = [n for n, data in {
        "app.bin": json.dumps(app).encode(),
        "guide.bin": (ROOT / "build" / "guide.json").read_bytes(),
        "code.bin": pack([*(ROOT / "src").rglob("*"), *(ROOT / "scripts").rglob("*"),
                          ROOT / "SETUP.md", ROOT / "setup.bat", ROOT / "dashboard.bat"]),
        "data.bin": pack([p for p in (ROOT / "data").glob("*") if p.name != "preview-data.js"]),
    }.items() if write(aes, n, data)]
    print("Encrypted:", ", ".join(changed) or "nothing had changed")

def setup():
    if (V / "salt").exists():
        sys.exit("Already set up. Use 'seal' after changing files.")
    if not CREDENTIALS.exists():
        CREDENTIALS.write_text(f"username: {uuid.uuid4()}\npassword: {uuid.uuid4()}\n", encoding="utf-8")
    V.mkdir(exist_ok=True)
    (V / "salt").write_bytes(os.urandom(16))
    seal(cipher())
    print(f"\nYour sign-in details are in {CREDENTIALS}\nCopy them to a password manager. Without them the vault cannot be opened.")

def restore(force):
    aes = cipher()
    for name in ("code.bin", "data.bin"):
        with zipfile.ZipFile(io.BytesIO(read(aes, name))) as z:
            for member in z.namelist():
                if force or not (ROOT / member).exists(): z.extract(member, ROOT)
    print("Plain files restored (existing files kept)" if not force else "Plain files restored")

def scan(verbose):
    """Runs in GitHub Actions, whose logs are public: print nothing about the content."""
    aes = cipher()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        with zipfile.ZipFile(io.BytesIO(read(aes, "code.bin"))) as z: z.extractall(tmp)
        (tmp / "guide.json").write_bytes(read(aes, "guide.bin"))
        if (V / "fares.bin").exists(): (tmp / "fares.json").write_bytes(read(aes, "fares.bin"))
        done = subprocess.run([sys.executable, str(tmp / "src" / "scan.py"), str(tmp)], capture_output=not verbose)
        if done.returncode: sys.exit(f"scan failed (code {done.returncode})")
        write(aes, "fares.bin", (tmp / "fares.json").read_bytes())
    print("done")

def serve():
    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **k): super().__init__(*a, directory=str(ROOT), **k)
        def log_message(self, *a): pass
        def send_head(self):
            path = self.path.split("?")[0]
            if path in ("/", "/index.html") or (path.startswith("/v/") and ".." not in path and "%" not in path):
                return super().send_head()
            self.send_error(404)
    with http.server.ThreadingHTTPServer(("127.0.0.1", 8765), Handler) as server:
        print("Dashboard: http://localhost:8765   (Ctrl+C to stop)")
        webbrowser.open("http://localhost:8765")
        try: server.serve_forever()
        except KeyboardInterrupt: pass

if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "setup": setup()
    elif command == "seal": seal(cipher())
    elif command == "open": restore("--force" in sys.argv)
    elif command == "scan": scan("--verbose" in sys.argv)
    elif command == "serve": serve()
    else: print(__doc__)

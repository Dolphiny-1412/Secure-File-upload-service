"""Public demo: hardened upload service only.

Starts the hardened FastAPI service on localhost inside the Streamlit host and
talks to it over HTTP. The vulnerable service is deliberately NOT included.
A random SECRET_KEY is generated per process start.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

import requests
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    # A fixed port can still be held by a backend left over from a previous app run
    # (after a redeploy or wake-up). That old backend has a different secret, so every
    # signed download link was rejected with 403. Use a fresh free port per start.
    import socket
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@st.cache_resource
def start_backend():
    port = _free_port()
    secret = secrets.token_hex(32)
    env = dict(os.environ, SECRET_KEY=secret, MAX_UPLOAD_SIZE=str(2 * 1024 * 1024),
               CLAMD_HOST="", RATE_LIMIT_REQUESTS="10", RATE_LIMIT_WINDOW_SECONDS="60")
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "hardened_service.app.main:app",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    for _ in range(60):
        try:
            if requests.get(f"http://127.0.0.1:{port}/docs", timeout=1).status_code == 200:
                break
        except Exception:
            time.sleep(0.5)
    return secret, proc, port


SECRET, _proc, PORT = start_backend()
HARD = f"http://127.0.0.1:{PORT}"

st.set_page_config(page_title="Secure File Upload Service", page_icon="🛡️", layout="centered")
st.title("Secure File Upload Service (hardened)")
st.write(
    "Live demo of the hardened service: size limit (2 MB here), extension whitelist, "
    "magic-byte sniffing, deep image/PDF validation, per-IP rate limiting and "
    "HMAC-signed, time-limited download links. Try uploading a real JPG, PNG or PDF, "
    "then a renamed text or script file to see it rejected."
)
st.caption("Demo only. Files are stored temporarily and may be deleted at any time. Do not upload anything private.")
st.markdown("Source: [github.com/Dolphiny-1412/Secure-File-upload-service](https://github.com/Dolphiny-1412/Secure-File-upload-service)")

st.subheader("Upload")
f = st.file_uploader("Choose a file")
if st.button("Upload"):
    if not f:
        st.warning("No file selected")
    else:
        r = requests.post(f"{HARD}/upload",
                          files={"file": (f.name, f.getvalue(), f.type or "application/octet-stream")},
                          data={"uploader_id": ""}, timeout=60)
        if r.status_code == 200:
            st.session_state["last_file_id"] = r.json().get("id")
            st.success(f"Accepted. File id: {st.session_state['last_file_id']}")
        else:
            st.error(f"Rejected with HTTP {r.status_code}")
        st.code(r.text)

st.caption("No file handy?")
if st.button("⚡ Try a demo file"):
    demo = Path(__file__).resolve().parent / "assets" / "demo_sample.png"
    if not demo.exists():
        st.warning("Demo file is not bundled in this deployment.")
    else:
        r = requests.post(f"{HARD}/upload",
                          files={"file": (demo.name, demo.read_bytes(), "image/png")},
                          data={"uploader_id": ""}, timeout=60)
        if r.status_code == 200:
            st.session_state["last_file_id"] = r.json().get("id")
            st.success(f"Accepted. File id: {st.session_state['last_file_id']}")
        else:
            st.error(f"Rejected with HTTP {r.status_code}")
        st.code(r.text)

st.divider()
st.subheader("Signed download link")
fid = st.text_input("File ID", value=st.session_state.get("last_file_id", ""))
secs = st.number_input("Link expiry (seconds)", value=300, min_value=60, max_value=3600, step=60)


def sign_token(file_id: str, exp_seconds: int) -> str:
    msg = json.dumps({"file_id": file_id, "exp": int(time.time()) + int(exp_seconds)},
                     separators=(",", ":")).encode()
    sig = hmac.new(SECRET.encode(), msg, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(msg + b"." + sig).decode().rstrip("=")


if st.button("Generate and download"):
    if not fid:
        st.warning("Provide a file id")
    else:
        url = f"{HARD}/download/{fid}?token={sign_token(fid, int(secs))}"
        dr = requests.get(url, timeout=60)
        if dr.status_code == 200:
            st.success("Signed link verified, file retrieved")
            st.download_button("Save file", dr.content, file_name=fid,
                               mime=dr.headers.get("Content-Type", "application/octet-stream"))
        else:
            st.error(f"Failed: {dr.status_code}")

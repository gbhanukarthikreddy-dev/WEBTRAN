# VaultLock

A lightweight, self-hosted, encrypted remote file-locking server built with **Python + FastAPI** and an embedded single-page HTML/CSS/Vanilla JS web UI (zero frontend build step). Designed to run 24/7 on an old Android phone via **Termux** and be accessed privately from anywhere in the world over **Tailscale** without opening router ports.

---

## Security & Architecture Overview

- **Strict Folder Sandboxing**: Every path is normalized and validated against a single canonical `VAULT_DIR`. Path traversal (`../`, backslashes, null bytes, drive prefixes, reserved internal files) and symlinks escaping or residing inside the vault are rejected on every endpoint.
- **AES-256-GCM Encryption at Rest**: Every uploaded file is encrypted on disk (`*.vlock`) with AES-256-GCM and a fresh random 96-bit nonce per file. Files are decrypted on the fly in memory during download and never written to disk in plaintext.
- **Argon2id Key Derivation**: The 256-bit encryption key is derived from your master password using Argon2id (64 MiB memory cost by default — tuned for older Android phones). Neither the master password nor the raw key is ever written to disk; password verification uses an AEAD-encrypted canary in `.vault_meta.json`.
- **Vault Lock / Unlock & Auto-Lock**:
  - When **LOCKED**, the in-memory `bytearray` key is zero-filled (`0x00`) and released; all file endpoints return `423 Locked`.
  - When **UNLOCKED**, files can be listed, uploaded, downloaded, deleted, and organized into subfolders.
  - **Auto-Lock**: Automatically wipes the key and locks the vault after configurable inactivity (default: `900` seconds / 15 minutes).
- **Authentication, Rate Limiting & Audit Logging**:
  - Protected with `HttpOnly`, `SameSite=Strict` session cookies.
  - Per-IP sliding-window rate limiter on unlock/init attempts (`429 Too Many Requests` with `Retry-After`).
  - Append-only structured JSON-lines audit log recording `timestamp`, `ip`, `action`, `filename`, and `status` for every request (plus `AUTO_LOCK` events).

---

## Project Structure

```text
.
├── app.py                     # Server entrypoint (Uvicorn)
├── requirements.txt           # Minimal Python dependencies
├── vaultlock/
│   ├── config.py              # Environment variable configuration
│   ├── crypto.py              # Argon2id KDF, AES-256-GCM, key wiping, canary
│   ├── sandbox.py             # Strict path-traversal & symlink sandboxing
│   ├── vault.py               # Vault state machine & encrypted file operations
│   ├── security.py            # Cookie sessions, rate limiter, JSONL audit logger
│   ├── server.py              # FastAPI routes, security headers, auto-lock watchdog
│   └── static/
│       └── index.html         # Single-page embedded web UI (HTML/CSS/Vanilla JS)
└── tests/
    ├── test_crypto.py         # Encryption, nonce uniqueness, tamper detection, key wipe
    ├── test_sandbox.py        # Path traversal & symlink escape prevention
    ├── test_vault.py          # Init, lock/unlock, encrypted storage, inactivity auto-lock
    └── test_api.py            # End-to-end API, 401/423/429, rate limiting, audit log
```

---

## Configuration (Environment Variables)

| Variable | Default | Description |
|---|---|---|
| `VAULT_DIR` | `./vault_data` | **Single sandboxed root directory** for encrypted files |
| `AUDIT_LOG_PATH` | `./vault_audit.log` | Path to append-only JSON-lines audit log |
| `VAULT_HOST` | `127.0.0.1` | Bind address (set to your Tailscale IP `100.x.y.z` or `0.0.0.0` on Termux) |
| `VAULT_PORT` | `8443` | TCP port to listen on |
| `VAULT_LOCK_TIMEOUT` | `900` | Inactivity auto-lock timeout in seconds (15 minutes) |
| `VAULT_SESSION_TTL` | `86400` | Session cookie lifetime in seconds (24 hours) |
| `VAULT_RATE_LIMIT_MAX` | `5` | Max failed unlock attempts per IP per window |
| `VAULT_RATE_LIMIT_WINDOW` | `300` | Rate-limit window in seconds (5 minutes) |
| `VAULT_COOKIE_SECURE` | `false` | Set `true` when serving over HTTPS (e.g. Tailscale Serve) |
| `VAULT_MAX_UPLOAD_MB` | `100` | Maximum upload file size in MiB |
| `VAULT_ARGON2_MEMORY` | `65536` | Argon2id memory cost in KiB (64 MiB default) |
| `VAULT_ARGON2_TIME` | `3` | Argon2id iteration count |
| `VAULT_ARGON2_PARALLELISM` | `2` | Argon2id thread count |

---

## 1. Run & Test Locally

### Setup
```bash
python -m venv .venv

# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# macOS / Linux / Termux:
source .venv/bin/activate

pip install -r requirements.txt
```

### Run the Unit & API Test Suite
```bash
pytest -v
```

### Start the Server Locally
```bash
# Windows (PowerShell):
$env:VAULT_DIR = ".\my_vault"
$env:VAULT_LOCK_TIMEOUT = "900"
python app.py

# macOS / Linux:
VAULT_DIR=./my_vault VAULT_LOCK_TIMEOUT=900 python app.py
```

Open `http://127.0.0.1:8443` in your browser:
1. On first run, you will be prompted to **Initialize Encrypted Vault** with a master password (minimum 8 characters).
2. Upload files, create subfolders, download (decrypted on the fly), or click **Lock Now** to wipe the key from memory immediately.

---

## 2. Deploy on an Old Android Phone (Termux)

> **Tip:** Install Termux from **F-Droid** (not the Google Play Store, which is outdated and unmaintained).

### Step 1: Install Packages in Termux
Open Termux on the Android phone and run:
```bash
pkg update && pkg upgrade -y
pkg install -y python git rust binutils clang libffi openssl
```
*(Rust/clang/openssl/libffi ensure `cryptography` and `argon2-cffi` build cleanly if prebuilt ARM64 wheels aren't cached on your Android version.)*

### Step 2: Copy the Project & Create a Virtual Environment
Clone your repo (or copy the folder onto the phone via `scp`/`adb`), then:
```bash
cd ~/webtrans
python -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### Step 3: Prevent Android from Killing the Server
Android aggressively sleeps background apps and CPUs. Do both of the following:

1. **Acquire a Termux Wake Lock** (run inside Termux):
   ```bash
   termux-wake-lock
   ```
   *(You will see a persistent "Termux: wake lock held" notification — keep it active.)*

2. **Disable Android Battery Optimization for Termux (and Tailscale)**:
   - Open **Android Settings → Apps → Termux → Battery** (or **App battery usage**) → select **Unrestricted** (or **Don't optimize**).
   - Repeat for the **Tailscale** app so the VPN tunnel never sleeps.
   - *(Optional, Android 12+)* If Android's Phantom Process Killer terminates Termux under load, disable it once via ADB from a PC:
     ```bash
     adb shell "settings put global settings_enable_monitor_phantom_procs false"
     ```

### Step 4: Choose Your Sandboxed Vault Folder & Launch
Store your vault inside Termux's private home directory (`~/vault_data`) so it has proper Linux file permissions (`0600`) and is isolated from other Android apps:
```bash
mkdir -p ~/vault_data
chmod 700 ~/vault_data
```

Start VaultLock bound to your Tailscale IP (see Section 3) or `0.0.0.0`:
```bash
export VAULT_DIR="$HOME/vault_data"
export AUDIT_LOG_PATH="$HOME/vault_audit.log"
export VAULT_HOST="0.0.0.0"
export VAULT_PORT="8443"
export VAULT_LOCK_TIMEOUT="900"

source ~/webtrans/.venv/bin/activate
python ~/webtrans/app.py
```

*(Optional: install **Termux:Boot** from F-Droid and put a startup script in `~/.termux/boot/start-vaultlock.sh` that runs `termux-wake-lock` and launches `python ~/webtrans/app.py` automatically whenever the phone reboots.)*

---

## 3. Connect Securely from Anywhere via Tailscale (No Port Forwarding)

Tailscale creates a WireGuard-encrypted private mesh VPN (your "tailnet") between your Android phone and your laptop/other devices—**no router port forwarding, no public IP exposure, and no dynamic DNS required**.

### Step 1: Install & Sign In to Tailscale
1. Install the official **Tailscale** app from the Play Store or F-Droid on the old Android phone and sign in.
2. Install **Tailscale** on the devices you want to access the vault from (your laptop, primary phone, etc.) and sign in with the **same account**.
3. On the Android phone's Tailscale app, note its private Tailscale IP (e.g., `100.88.42.10`) or its **MagicDNS** name (e.g., `old-android.tail12345.ts.net`).

### Step 2: Bind VaultLock Strictly to Tailscale
For maximum isolation (so even devices on your local Wi-Fi cannot reach the port), set `VAULT_HOST` to the phone's Tailscale IP instead of `0.0.0.0`:
```bash
export VAULT_HOST="100.88.42.10"
export VAULT_PORT="8443"
python ~/webtrans/app.py
```

### Step 3: Access Your Vault from Anywhere
From any device connected to your Tailscale network (on home Wi-Fi, mobile 5G, or hotel Wi-Fi anywhere in the world), open:
```text
http://100.88.42.10:8443
```
*(or `http://old-android.tail12345.ts.net:8443` if MagicDNS is enabled).*

Because all traffic travels inside Tailscale's end-to-end encrypted WireGuard tunnel, it is encrypted in transit without exposing port `8443` to the public internet.

### Optional: End-to-End Browser HTTPS with Tailscale Serve
If you run Tailscale on a Linux host (or rooted Android with the Tailscale CLI) and want a trusted HTTPS certificate + `Secure` cookies:
```bash
export VAULT_HOST="127.0.0.1"
export VAULT_PORT="8443"
export VAULT_COOKIE_SECURE="true"
python app.py &

tailscale serve --bg https / http://127.0.0.1:8443
```
Then open `https://<your-device>.<tailnet>.ts.net` in any browser on your tailnet.
#   W E B T R A N  
 
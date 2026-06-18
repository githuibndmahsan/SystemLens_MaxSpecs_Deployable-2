# SystemLens MaxSpecs

**SystemLens MaxSpecs** is a deployable hardware intelligence dashboard with a **No-Fake Specs Policy**.

The web dashboard can be deployed on **Netlify**, **Vercel**, **Hostinger static hosting**, or **Hostinger VPS**. Deep CPU-Z style hardware detection is done by a lightweight **Local Scanner Agent** running on the same computer being inspected.

---

## Important Architecture

A hosted website cannot directly read private hardware such as BIOS, motherboard, chipset, RAM slots, SSD SMART health, battery cycle count, TPM, Secure Boot, fan speed, or thermal sensors because browsers block low-level hardware access.

SystemLens therefore uses this production-safe hybrid model:

```txt
Netlify / Vercel / Hostinger Dashboard
        ↓
Connect Local Agent
        ↓
http://127.0.0.1:8787/api/scan
        ↓
Real specs from the user's own computer
```

If the Local Agent is not running, the dashboard still works, but it will only show browser-detectable information and will clearly label missing values as **Not Available**, **Restricted**, or **Requires Local Agent**.

---

## Project Structure

```txt
SystemLens_MaxSpecs_Deployable/
├── web/
│   └── index.html                  # Static dashboard for Netlify/Vercel/Hostinger
├── agent/
│   └── systemlens_agent.py          # Local hardware scanner API
├── README.md                        # English deployment guide
├── README_URDU.md                   # Urdu setup guide
├── netlify.toml                     # Netlify publish directory config
├── vercel.json                      # Optional Vercel static routing config
└── .gitignore                       # Prevents cache/log/local scan files upload
```

---

## No-Fake Specs Policy

SystemLens must never invent hardware values.

Every value should be shown with a source/status label:

```txt
Detected
Browser
Estimated
Restricted
Not Available
Requires Local Agent
Requires Permission
```

Example:

```txt
Chipset Name: Not Available
Reason: Exact chipset is not exposed by the browser or OS API. No fake chipset name is shown.
```

Estimated values are allowed only when clearly labeled as **Estimated** and supported by detected evidence, such as CPU platform or motherboard model.

---

## Local Run in VS Code

Open the project folder in VS Code:

```txt
File → Open Folder → SystemLens_MaxSpecs_Deployable
```

### Terminal 1 — Start Local Agent

macOS / Linux:

```bash
cd agent
python3 systemlens_agent.py
```

Windows:

```bat
cd agent
py systemlens_agent.py
```

Expected output:

```txt
SystemLens Local Scanner Agent 1.0.0-no-fake-maxspecs
Listening on http://127.0.0.1:8787
Open your hosted SystemLens dashboard and click: Connect Local Agent
```

Keep this terminal open. Do not press `Ctrl+C` unless you want to stop the agent.

### Terminal 2 — Start Dashboard Locally

Open a new VS Code terminal:

```bash
cd web
python3 -m http.server 5500
```

Windows alternative:

```bat
cd web
py -m http.server 5500
```

Open in browser:

```txt
http://127.0.0.1:5500
```

Click:

```txt
Connect Local Agent
```

---

## Test Local Agent Manually

With the agent running, open these URLs in the browser:

```txt
http://127.0.0.1:8787/api/health
http://127.0.0.1:8787/api/scan
```

Or test from terminal:

```bash
curl http://127.0.0.1:8787/api/health
curl http://127.0.0.1:8787/api/scan
```

---

## One-Time JSON Export Fallback

If a browser blocks localhost access, use offline JSON import.

macOS / Linux:

```bash
cd agent
python3 systemlens_agent.py --once --out systemlens-scan.json
```

Windows:

```bat
cd agent
py systemlens_agent.py --once --out systemlens-scan.json
```

Then open the dashboard and import the JSON file from:

```txt
Settings → Import Local Agent JSON
```

---

## GitHub Upload Commands

Use these commands from the project root folder:

```bash
git init

git config --global user.name "muhammmad nadeem"
git config --global user.email "ndmahsan@gmail.com"

git add .
git commit -m "Initial commit: SystemLens MaxSpecs deployable app"

git branch -M main
git remote add origin https://github.com/ndmahsan/SystemLens-MaxSpecs.git

git push -u origin main
```

If the remote already exists:

```bash
git remote set-url origin https://github.com/ndmahsan/SystemLens-MaxSpecs.git
git push -u origin main
```

For future updates:

```bash
git add .
git commit -m "Update SystemLens"
git push
```

---

## Netlify Deployment

### Recommended Netlify Settings

When importing from GitHub:

```txt
Repository: ndmahsan/SystemLens-MaxSpecs
Branch: main
Base directory: leave empty
Build command: leave empty
Publish directory: web
```

This project includes `netlify.toml`, so Netlify should automatically use:

```toml
[build]
  publish = "web"
```

### Manual Drag-and-Drop Deployment

You can also deploy manually:

```txt
Netlify Dashboard → Add new site → Deploy manually → drag/drop the web folder
```

Only the dashboard is deployed to Netlify. The Local Agent still runs on the user's own computer.

---

## Vercel Deployment

### Recommended Vercel Settings

When importing from GitHub:

```txt
Repository: ndmahsan/SystemLens-MaxSpecs
Framework Preset: Other
Root Directory: web
Build Command: leave empty
Output Directory: leave empty
Install Command: leave empty
```

If you deploy the whole repository root instead of selecting `web` as root, use the included `vercel.json` routing config.

### Vercel CLI Option

```bash
npm i -g vercel
vercel --prod
```

When asked for the project directory, choose:

```txt
web
```

---

## Hostinger Static Hosting

Upload the contents of the `web` folder to your public website directory:

```txt
public_html/
└── index.html
```

---

## Hostinger VPS / Nginx Example

```nginx
server {
    listen 80;
    server_name your-domain.com;

    root /var/www/systemlens/web;
    index index.html;

    location / {
        try_files $uri /index.html;
    }
}
```

Important: the VPS cannot scan the visitor's hardware by itself. The Local Agent must run on the inspected computer.

---

## Local Agent Connection Notes for Deployed Sites

The dashboard tries both:

```txt
http://127.0.0.1:8787/api/scan
http://localhost:8787/api/scan
```

The agent includes CORS and Private Network Access headers so a deployed HTTPS dashboard can request the local scanner where the browser allows it.

If the dashboard says **Failed to fetch**:

1. Make sure the Local Agent terminal is still running.
2. Open `http://127.0.0.1:8787/api/health` in the browser.
3. Open the dashboard again and click **Connect Local Agent**.
4. If still blocked, export JSON and import it from the Settings page.

---

## Security Notes

Keep the agent bound to localhost:

```txt
127.0.0.1
```

Do not expose the Local Agent publicly with `0.0.0.0` unless you know exactly what you are doing.

The Local Agent only runs on the user's machine and should be stopped when not needed:

```txt
Ctrl + C
```

---

## Maximum Detection Strategy

Windows detection uses WMI/CIM/PowerShell where available:

```txt
Win32_Processor
Win32_ComputerSystem
Win32_BaseBoard
Win32_BIOS
Win32_PhysicalMemory
Win32_DiskDrive
Get-PhysicalDisk
Win32_VideoController
Win32_Battery
powercfg battery report
Win32_NetworkAdapter
Get-Tpm
Confirm-SecureBootUEFI
SecurityCenter2 antivirus
Win32_PnPEntity chipset/controller evidence
```

macOS detection uses:

```txt
system_profiler
sysctl
pmset
diskutil
networksetup
```

Linux detection uses:

```txt
lscpu
lsblk
lspci
/proc
/sys
system commands where available
```

Some fields require admin/root permissions or manufacturer support. If unavailable, SystemLens must label them clearly and must not fake the value.

---

## Production Deployment Summary

```txt
1. Push full project to GitHub.
2. Deploy only the web folder to Netlify/Vercel/Hostinger.
3. User starts Local Agent on the computer being inspected.
4. User opens hosted dashboard.
5. User clicks Connect Local Agent.
6. Dashboard displays real detected hardware specs in clean tables.
7. If browser blocks localhost, user imports exported JSON.
```

# SystemLens_MaxSpecs_Deployable-2

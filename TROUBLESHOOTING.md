# Troubleshooting — QuantumSafe Scanner setup

Quick fixes for the most common install/run errors on Windows. All commands are
for regular Command Prompt (no admin rights needed).

---

## 1. `'next' is not recognized` / `'tsx' is not recognized`

**Cause:** `npm ci --legacy-peer-deps` did not finish (see issue 2 below), so the tools inside
`node_modules` were never downloaded. The project itself is fine.

**Fix:** finish the install, then run again:

```cmd
npm ci --legacy-peer-deps
npm run dev
```

---

## 2. `npm error EIDLETIMEOUT — Idle timeout reached for registry.npmjs.org`

**Cause:** a slow or unstable internet connection — npm gave up mid-download.

**Fix:** this project ships a hardened `.npmrc` (10-minute timeouts, 7 retries),
so a plain retry usually works. If it fails again, just run `npm ci --legacy-peer-deps` once
more — npm resumes from its cache each attempt. On campus Wi-Fi a mobile
hotspot is often much faster.

---

## 3. `EPERM: operation not permitted, rmdir ...` during install

**Cause:** the project lives inside a OneDrive folder, and OneDrive keeps
syncing/locking `node_modules` (tens of thousands of files) while npm writes to
it. OneDrive + `node_modules` never ends well.

**Fix (recommended):** move the project out of OneDrive once:

```cmd
robocopy "C:\Users\91822\OneDrive\Desktop\5th SEM\AIML\CIA3 Proj\IBM3 Preparing for the quantum future\quantumsafe-scanner-v2\quantumsafe-scanner" "C:\Users\91822\quantumsafe-scanner" /E /XD node_modules .next
cd /d C:\Users\91822\quantumsafe-scanner
npm ci --legacy-peer-deps
```

`/XD node_modules .next` skips the broken partial install. Once the new copy
works, delete the old OneDrive folder to free your sync quota.

**Alternative:** pause OneDrive syncing (taskbar cloud icon, gear icon,
"Pause syncing", 2 hours) before running `npm ci --legacy-peer-deps`.

---

## 4. `Missing script: "dev]"` or `"dev'"`

The stray `]` or `'` became part of the script name. The correct command is:

```cmd
npm run dev
```

---

## 5. Port 3000 already in use

```cmd
npm run dev -- -p 3001
```

Then open `http://localhost:3001`.

---

## 6. Clean reinstall (last resort)

```cmd
rmdir /s /q node_modules
del package-lock.json
npm ci --legacy-peer-deps
```

If `rmdir` reports EPERM, first unlock the files:

```cmd
attrib -r "node_modules\*" /s /d
rmdir /s /q node_modules
```

---

## Verify everything works

```cmd
npm test      -> expect: 59/59 PASS, exit code 0
npm run dev   -> open http://localhost:3000
```

Typical first install takes 1–2 minutes and downloads ~800 packages.

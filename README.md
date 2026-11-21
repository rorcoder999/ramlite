# RamLite

Small tray app that keeps the laptop's RAM use low. Launch it from the **RamLite** desktop shortcut or `RamLite.bat`.
The tray icon shows RAM use in % (green under 70, amber under 85, red above).

| Feature | What it does |
|---|---|
| **Auto-clean** | When RAM use goes above the threshold (default 80 %), trims idle background apps. Waits at least 2 min between runs. |
| **Clean now** | Trims every background app at once. The window you're using is never trimmed. |
| **Purge cache** | Empties the standby file cache (admin only, use "Restart as admin"). Mostly cosmetic and not recommended. |
| **Apps tab** | RAM per app, grouped. Trim it, or end it. |
| **Leftovers tab** | node/python/conhost/etc. processes whose parent already exited (forgotten dev servers). Safe to end. |
| **Settings** | Threshold, idle-only, start with Windows (HKCU Run key, in the tray). |

Trimming asks Windows to move an app's idle pages out of RAM (into the compressed store or page file). The app keeps running.
It can't shrink memory an app is actively using. Closing apps and cutting startup apps is what really lowers RAM use.

The process list comes from a single `NtQuerySystemInformation` call (about 7 ms for 500 processes) instead of psutil
(about 2 s), so the app itself stays light. Config is in `config.json`, and the log is in `ramlite.log`.

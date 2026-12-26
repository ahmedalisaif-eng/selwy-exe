# Phase 4, batch 1 (Phase 4 is NOT complete)

## Foundation
- Single writer thread, one transaction per job (`app/database/writer.py`). Tested with 200 jobs from 8 threads and rollback.
- Single-instance OS file lock, taken before logging and database. A second copy exits with code 2 and shows no message yet.
- Backups are verified before older ones are pruned. A failed verification stops the migration.
- Scans left queued or running are marked `interrupted` at startup.
- Not covered: disk-full, power loss, Windows file-lock behaviour.

## Screens
- Partial: Dashboard (status, four real database counts, disabled scan button, language switch).
- Not implemented (placeholder page only): Quick Scan, Deep Scan, USB Protection, Threat Center, Quarantine, Threat Database, Reports, Windows Inspector, Settings, About.

## Stitch fidelity gaps
Not yet a faithful reproduction: no fonts bundled, no icons, sidebar lacks subtitle, badges and status footer, Dashboard lacks hero styling, module cards, device list, weekly chart and events table. The language button is an addition. The Quick Scan button spans the card. Light theme and DPI scaling not done. Arabic strings are drafts.

## Tests (Linux, offscreen Qt)
11 passed (three consecutive runs); ruff and mypy strict clean.
Covered: startup and shutdown as a real process, navigation, language switch and RTL, dashboard database load, writer, instance lock, recovery.
Not covered: scan cancellation (no scanner yet), GUI error state, keyboard use, DPI.
An in-process startup test stopped later GUI tests from receiving timer events; it was replaced by a subprocess test.

## Windows
Unverified: everything in this batch, including the msvcrt lock, the workflow and the build. A Phase 3 artifact was produced and launched from inside its ZIP (DLL error, expected when not extracted); a successful extracted run is not yet confirmed. USB monitoring is not written.

## Skills
Arabic/English typography: applied (RTL layout, rendered Arabic checked on one screen). No installed architecture, security review, Python testing or release engineering skill was found. webapp-testing targets web apps.

## Batch 2
Bundled Commissioner, IBM Plex Sans Arabic, Red Hat Display and Red Hat Mono (OFL) and Material Symbols SVGs (Apache 2.0).
Sidebar, top bar (the language button is part of the design) and Dashboard rebuilt from the Stitch HTML structure.
Not matched: notification bell and popover, custom window buttons, device rows, event table, chart day labels,
sidebar status badge. Compared against the HTML source, not a rendered Stitch screenshot. Other screens unchanged.

## Batch 3: read-only scanning
Quick scan (Desktop, Downloads, user Startup folder, removable drives; depth 3) and deep scan (chosen folder).
Analyzes .lnk, autorun.inf and scripts; detects the EICAR test file. No signature database, no quarantine,
no file is changed. Linked and cloud-only items are skipped and counted. Shortcuts whose target exists only
in the ID list are not resolved, so some script-host shortcuts can be missed. YARA and startup references are not
implemented. Scan screens are not yet matched to the Stitch layouts. Tests: 14 passed on Linux; Windows unverified.

## Batch 4
USB: removable drives polled every 2 s (not WM_DEVICECHANGE; external disks reported as fixed are missed),
one automatic quick scan per insertion, no automatic deep escalation, no Safe Eject.
Screens: USB, Threat Center (list only), Threat Database (empty, no updates), Reports (HTML/PDF),
Windows Inspector (Run keys and Startup folders), Settings (USB toggle), About.
Missing: quarantine and restore, hidden-file recovery, signed updates, Windows installer.
These screens are not matched to the Stitch layouts. Tests: Linux only.

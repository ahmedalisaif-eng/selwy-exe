# Phase 3 notes

## Build on Windows
Install Python 3.12 (64-bit), then run `powershell -ExecutionPolicy Bypass -File scripts\build.ps1`.
On GitHub, push the folder contents to the repository root; the `windows-build` workflow runs the same script.

## Assumptions
- Data lives in `%LOCALAPPDATA%\SELWY GUARD`; `SELWY_GUARD_DATA` overrides it for tests.
- `PySide6-Essentials` is enough for this app.
- `app/database/migrations` is the schema source from now on; `spec/schema.sql` is the Phase 2 record.
- One startup call to `open_database`; the single writer thread and single-instance lock come with the services.
- Settings live in `settings.json`; the `settings` table is unused and can be dropped in a later migration.

## Licences (to verify against each package before release)
PySide6/shiboken6: LGPLv3 (or commercial). cryptography: Apache-2.0 or BSD. psutil, yara-python: BSD/Apache-2.0.
pywin32: PSF-style. PyInstaller: GPL with an exception for built apps. No threat data is bundled.

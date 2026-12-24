# THREAT_MODEL

## Assets
User files, quarantined originals, signature database, update trust key, settings, logs, reports.

## Trust boundaries
| Boundary | Trust |
|---|---|
| USB and scanned files, names, LNK, autorun.inf, registry and task data | Untrusted input |
| Update packages | Untrusted until signature, hash, schema and sequence checks pass |
| App data in %LOCALAPPDATA% | Same-user trust only. Malware running as the user can alter it |
| Installed program files | Trusted if installed per machine with default ACLs |
| Embedded public key | Trusted as far as the executable is intact |

## Assumptions
Windows, the Python runtime and the user's account are not already compromised at a level above this app. The app runs without elevation. It is an on-demand and on-insertion scanner, not on-access protection: a file can be opened before or during a scan.

## Threats and controls
| Threat | Control | Residual risk |
|---|---|---|
| Malformed LNK or autorun.inf crashes parser | Bounds-checked byte parser, size caps, fuzz tests | Unknown parser bugs |
| App is made to run a target | No Shell resolve, ShellExecute or subprocess on scanned paths; test enforces this | None expected by design |
| Junction or symlink leads out of target | Reparse points are not followed | Items behind them are not scanned |
| File swapped between scan and quarantine | Open handle denying write, re-hash, delete by handle | File locked by another process fails safely |
| Path traversal on restore | Canonicalize, reject device names, ADS, UNC and reparse parents | User can still choose a bad folder |
| Spoofed file names (bidi controls) | Show control characters escaped | Lookalike letters |
| HTML injection in reports | Escape all values, no scripts in exports | None expected |
| Forged or old update | Ed25519, sequence check | Theft of the private key; local attacker resetting the stored sequence |
| Quarantine tampering | AES-256-GCM, key wrapped with DPAPI | Same-user malware can delete blobs or unwrap the key |
| DLL planting | Per-machine install, safe DLL search, one-folder build | Portable copies in writable folders |
| Malicious YARA rule (resource use) | Rules only from signed packages, match timeout | Slow rules |
| Device floods events | Debounce, one job per volume, bounded queue | Delayed scans |
| Malicious USB firmware (keyboard emulation) | Out of scope: file scanning cannot detect it | Full |
| False positive damages workflow | Multi-signal scoring, confirmation, restore, allowlist | User approves a wrong action |

## Release security checks
No network code except an explicit user action; dependency audit; installer and EXE hashes published; code signing strongly recommended (unsigned builds may trigger SmartScreen or antivirus warnings).

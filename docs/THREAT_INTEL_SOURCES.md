# Threat intelligence sources (checked 24 December 2026; not legal advice)

| Source | Licence or terms | Update method | Fit for v1 |
|---|---|---|---|
| abuse.ch MalwareBazaar | Auth-Key required. Free for not-for-profit fair use; commercial use may need a paid Spamhaus subscription. Redistribution needs confirmation in writing | API and hash exports | SHA-256 hashes. Ask before bundling |
| abuse.ch YARAify, Feodo, SSLBL | CC0 per a third-party summary of the terms | API and exports | YARAify rules possible; verify each rule's licence. Feodo and SSLBL are network indicators, not useful here |
| Neo23x0 signature-base | Mostly DRL 1.1 (commercial use and redistribution allowed with attribution, including in match results); some rules differ | Git | Best candidate for YARA. Review rule by rule; some need external variables |
| ClamAV databases | Engine is GPLv2. Database redistribution terms not verified | freshclam | Not recommended until verified |
| VirusTotal public API | Not allowed in commercial products or as an antivirus substitute | API | Excluded |
| Own signatures | Yours | Signed package | Always available |

Recommendation: ship v1 with heuristics, the signed-package mechanism and no third-party hashes. Add selected DRL rules after review. EICAR is only a test file.

Sources: https://bazaar.abuse.ch/api/ · https://abuse.ch/terms-of-use/ (not opened; summarized via https://nhimg.org/abuse-ch-feeds-guide) · https://github.com/SigmaHQ/Detection-Rule-License · https://github.com/Neo23x0/signature-base · https://docs.virustotal.com/docs/getting-started

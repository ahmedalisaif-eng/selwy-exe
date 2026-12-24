# Detection scoring
Weights: `spec/scoring_rules.json`.

1. SHA-256 signature match: `known_threat`, score 100, confidence `confirmed`.
2. EICAR match: `test_file`, shown as a test, excluded from threat statistics.
3. Otherwise take the highest weight in each evidence group and sum them (cap 99).
4. One group only, or below 40: `info`, confidence `low`, hidden from Threat Center by default.
5. 70 or more with a behaviour group (command, content, autorun, persistence): `likely_malicious`, confidence `high`.
6. Anything else from 40: `suspicious`, confidence `medium`.
7. An allowlisted hash is reported as ignored, unless it also matches a signature.

Confidence is a rule-based label, not a probability, and the UI must not show it as a percentage. Every detection lists its signals with the evidence, and rule author and link where applicable. Weights are initial values to be tuned against a benign corpus (installers, admin shortcuts, developer scripts) before release.

No verdict triggers an action. Quarantine always needs confirmation.

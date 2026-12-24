"""Validates the Phase 2 schema and scoring rules."""
import itertools, json, sqlite3
from pathlib import Path

here = Path(__file__).parent
rules = json.loads((here / "scoring_rules.json").read_text())
S, T = rules["signals"], rules["thresholds"]

def assess(codes):
    best = {}
    for c in codes:
        g = S[c]["group"]
        best[g] = max(best.get(g, 0), S[c]["weight"])
    score = min(sum(best.values()), 99)
    if len(best) < 2 or score < T["suspicious"]:
        return "info", score
    if score >= T["likely_malicious"] and set(best) & set(rules["behaviour_groups"]):
        return "likely_malicious", score
    return "suspicious", score

assert all(assess([c])[0] == "info" for c in S), "a single signal escalated"
pairs = [p for p in itertools.combinations(S, 2) if S[p[0]]["group"] == S[p[1]]["group"]]
assert all(assess(p)[0] == "info" for p in pairs), "one evidence group escalated"
classic = ["LNK_SCRIPT_HOST", "LNK_RUNS_FILE_ON_SAME_USB", "LNK_MIMICS_HIDDEN_SIBLING"]
assert assess(classic)[0] == "likely_malicious"
assert assess(["LNK_SCRIPT_HOST", "LNK_ICON_MASQUERADE"])[0] == "suspicious"
assert assess(["HIDDEN_SYSTEM_SCRIPT", "LNK_ICON_MASQUERADE"])[0] == "info"
print(f"scoring OK: {len(S)} signals, {len(pairs)} same-group pairs")

db = sqlite3.connect(":memory:")
db.executescript((here / "schema.sql").read_text())
assert db.execute("PRAGMA foreign_key_check").fetchall() == []
assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
def rejected(sql):
    try: db.execute(sql)
    except sqlite3.IntegrityError: return True
    return False
assert rejected("INSERT INTO detections(scan_id,path,verdict,score,confidence,detected_at) VALUES(99,'x','info',1,'low','t')")
assert rejected("INSERT INTO signatures VALUES('ABC',1,1)")
db.execute("INSERT INTO scans(id,kind,status,targets_json,started_at) VALUES(1,'quick','completed','[]','t')")
assert rejected("INSERT INTO detections(scan_id,path,verdict,score,confidence,detected_at) VALUES(1,'x','info',101,'low','t')")
for (t,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
    for fk in db.execute(f"PRAGMA foreign_key_list({t})").fetchall():
        col = fk[3]
        idx = [db.execute(f"PRAGMA index_info({i[1]})").fetchall()[0][2] for i in db.execute(f"PRAGMA index_list({t})")]
        if col not in idx: print("unindexed foreign key:", t, col)
print("schema OK:", db.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0], "tables")

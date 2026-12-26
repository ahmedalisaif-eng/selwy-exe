import hashlib
import json
import re
from collections.abc import Set
from pathlib import Path

from app.detection import lnk

RULES = json.loads(
    (Path(__file__).parents[2] / "rules" / "scoring_rules.json").read_text(encoding="utf-8")
)
SCRIPTS = {".vbs", ".vbe", ".js", ".jse", ".wsf", ".bat", ".cmd", ".ps1"}
HOSTS = {"cmd.exe", "wscript.exe", "cscript.exe", "powershell.exe", "mshta.exe", "rundll32.exe"}
EICAR_SHA = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
ARGS = re.compile(r"(?i)-enc|-w\w*\s+hidden|downloadstring|invoke-webrequest|https?://")
RUNS = re.compile(r"[^\s\"'&|<>=]+\.(?:vbs|vbe|js|jse|wsf|bat|cmd|exe|ps1)\b", re.I)


def assess(codes: Set[str]) -> tuple[str, int]:
    best: dict[str, int] = {}
    for code in codes:
        rule = RULES["signals"][code]
        best[rule["group"]] = max(best.get(rule["group"], 0), rule["weight"])
    score = min(sum(best.values()), 99)
    limits = RULES["thresholds"]
    if len(best) < 2 or score < limits["suspicious"]:
        return "info", score
    if score >= limits["likely_malicious"] and set(best) & set(RULES["behaviour_groups"]):
        return "likely_malicious", score
    return "suspicious", score


def signals(path: Path, data: bytes, hidden_names: Set[str], hidden_system: bool) -> set[str]:
    found: set[str] = set()
    ext = path.suffix.lower()
    if ext == ".lnk":
        link = lnk.parse(data)
        host = re.split(r"[\\/]", link.target)[-1].lower() in HOSTS
        if host:
            found.add("LNK_SCRIPT_HOST")
            if re.search(r"(?i)shell32|imageres", link.icon):
                found.add("LNK_ICON_MASQUERADE")
        if ARGS.search(link.arguments):
            found.add("LNK_HIDDEN_OR_DOWNLOAD_ARGS")
        for name in RUNS.findall(link.arguments):
            # Only relative names beside the shortcut: never touch absolute or network paths.
            relative = name.replace("\\", "/")
            if ":" not in relative and not relative.startswith("/") and ".." not in relative:
                if (path.parent / relative).is_file():
                    found.add("LNK_RUNS_FILE_ON_SAME_USB")
        if path.stem.lower() in hidden_names:
            found.add("LNK_MIMICS_HIDDEN_SIBLING")
    elif path.name.lower() == "autorun.inf":
        text = data.decode("utf-16" if data[:2] == b"\xff\xfe" else "latin-1", "replace")
        if re.search(r"(?im)^\s*(open|shellexecute|shell\\\w+\\command)\s*=", text):
            found.add("AUTORUN_EXEC_ENTRY")
    elif ext in SCRIPTS:
        text = data.decode("latin-1").lower()
        if "scriptfullname" in text and ("copyfile" in text or ".copy" in text):
            found.add("SCRIPT_SELF_COPY")
        if text.count("chr(") > 20 and ("execute" in text or "eval" in text):
            found.add("SCRIPT_OBFUSCATED")
        if hidden_system:
            found.add("HIDDEN_SYSTEM_SCRIPT")
    return found


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

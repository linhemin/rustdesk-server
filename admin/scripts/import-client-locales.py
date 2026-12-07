"""Import shared UI translations and the language registry from a RustDesk checkout."""
import argparse
import json
from pathlib import Path
import re

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("client", type=Path, help="Path to linhemin/rustdesk checkout")
args = parser.parse_args()
root = Path(__file__).resolve().parents[1] / "src" / "locales"
source = args.client / "src"
registry = (source / "lang.rs").read_text()
block = registry.split("pub const LANGS:", 1)[1].split("];", 1)[0]
languages = re.findall(r'\("([^"\\]+)", "([^"\\]+)"\)', block)
files = {"zh-cn": "cn", "zh-tw": "tw", "pt-br": "pt_BR", "pt-pt": "pt_PT"}
shared = {
    "settings": ["Settings"], "login": ["Login"], "username": ["Username"],
    "password": ["Password"], "adminRequired": ["The user is not an administrator."],
    "logout": ["Logout"], "refresh": ["Refresh"], "search": ["Search"],
    "save": ["Save", "Apply"], "cancel": ["Cancel"], "edit": ["Edit", "Change"],
    "remove": ["Delete"], "saved": ["Successful"], "deleted": ["Successful"],
    "actions": ["Action"], "enabled": ["On", "Enable"], "disabled": ["Off"],
    "kind": ["Type"], "action": ["Action"], "displayName": ["Display Name", "Name"],
    "status": ["Status"], "note": ["Note"], "owner": ["Owner"], "alias": ["Alias"],
    "platform": ["Platform"], "online": ["Online"], "offline": ["Offline"],
    "updated": ["Modified"], "changePassword": ["Change Password"],
    "passwordMismatch": ["The confirmation is not identical."],
    "required": ["Can not be empty"], "minPassword": ["at least 6 characters."],
    "connecting": ["Connecting..."], "retry": ["Retry"], "noData": ["Empty"],
    "theme": ["Theme"], "language": ["Language"], "menu": ["Open"],
    "copy": ["Copy to clipboard"], "copied": ["Copied"], "close": ["Close"], "select": ["Select"],
}
catalogs = {}
for code, name in languages:
    if code in {"en", "zh-cn"}:
        continue
    text = (source / "lang" / (files.get(code, code) + ".rs")).read_text()
    entries = {}
    for key, value in re.findall(r'\("((?:\\.|[^"\\])*)",\s*"((?:\\.|[^"\\])*)"\)', text):
        if key not in {key for candidates in shared.values() for key in candidates}:
            continue
        value = re.sub(r'\\u\{([0-9a-fA-F]+)\}', lambda m: chr(int(m[1], 16)), value)
        entries[key] = json.loads('"' + value.replace("\\'", "'") + '"')
    catalogs[code] = {}
    for label, candidates in shared.items():
        for key in candidates:
            if entries.get(key, "").strip():
                catalogs[code][label] = entries[key]
                break
(root / "client.json").write_text(json.dumps(catalogs, ensure_ascii=False, indent=2) + "\n")
(root / "languages.json").write_text(json.dumps([{"value": code, "label": name} for code, name in languages], ensure_ascii=False, indent=2) + "\n")
print(f"Imported {len(languages)} languages; {sum(map(len, catalogs.values()))} shared labels")

#!/usr/bin/env python3
import ast
import hashlib
import os
from pathlib import Path
import subprocess
import sys

ADDONS_DIR = Path(os.environ.get("CUSTOM_ADDONS_DIR", "/opt/odoo/custom_addons"))
HASH_DIR = Path(os.environ.get("AUTO_SYNC_HASH_DIR", "/var/lib/odoo/.auto_sync_hashes"))
ODOO_RC = os.environ.get("ODOO_RC", "/etc/odoo/odoo.conf")
HOST = os.environ.get("HOST", "db")
PORT = os.environ.get("PORT", "5432")
USER = os.environ.get("USER", "odoo")
PASSWORD = os.environ.get("PASSWORD", "odoo")
DB_NAME = os.environ.get("ODOO_DB", "odoo")
EXCLUDED = {
    m.strip()
    for m in os.environ.get("AUTO_SYNC_EXCLUDE", "").split(",")
    if m.strip()
}


def run_psql(sql: str) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PGPASSWORD"] = PASSWORD
    return subprocess.run(
        [
            "psql",
            "-h", HOST,
            "-p", PORT,
            "-U", USER,
            "-d", DB_NAME,
            "-t", "-A", "-F", "|",
            "-c", sql,
        ],
        env=env,
        capture_output=True,
        text=True,
    )


def db_is_initialized() -> bool:
    res = run_psql("SELECT to_regclass('public.ir_module_module');")
    return res.returncode == 0 and res.stdout.strip() == "ir_module_module"


def load_module_states() -> dict[str, str]:
    res = run_psql("SELECT name, state FROM ir_module_module;")
    if res.returncode != 0:
        print(f"[auto-sync] Failed to query ir_module_module: {res.stderr.strip()}", file=sys.stderr)
        sys.exit(res.returncode)
    states: dict[str, str] = {}
    for line in res.stdout.splitlines():
        if "|" in line:
            name, state = line.split("|", 1)
            states[name.strip()] = state.strip()
    return states


def is_installable(manifest_path: Path) -> bool:
    try:
        data = ast.literal_eval(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"[auto-sync] Failed to parse {manifest_path}: {exc}", file=sys.stderr)
        sys.exit(1)
    return isinstance(data, dict) and data.get("installable", True) is not False


def hash_addon_dir(addon_dir: Path) -> str:
    digest = hashlib.sha256()
    files = sorted(
        p for p in addon_dir.rglob("*")
        if p.is_file()
        and "__pycache__" not in p.parts
        and p.suffix not in {".pyc", ".pyo"}
    )
    for file_path in files:
        rel = file_path.relative_to(addon_dir).as_posix().encode("utf-8")
        digest.update(rel + b"\0")
        digest.update(file_path.read_bytes() + b"\0")
    return digest.hexdigest()


def hash_file_for(module_name: str) -> Path:
    return HASH_DIR / f"{DB_NAME}__{module_name}.sha256"


def main() -> None:
    if not ADDONS_DIR.is_dir():
        print(f"[auto-sync] Directory {ADDONS_DIR} not found; skipping.")
        return

    if not db_is_initialized():
        print(f"[auto-sync] Database '{DB_NAME}' is not initialized yet; skipping auto-sync.")
        return

    states = load_module_states()
    to_install: list[str] = []
    to_upgrade: list[str] = []
    computed_hashes: dict[str, str] = {}

    for entry in sorted(ADDONS_DIR.iterdir()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        manifest = entry / "__manifest__.py"
        if not manifest.is_file():
            continue
        if entry.name in EXCLUDED:
            print(f"[auto-sync] Skipping excluded module: {entry.name}")
            continue
        if not is_installable(manifest):
            print(f"[auto-sync] Skipping non-installable module: {entry.name}")
            continue

        current_hash = hash_addon_dir(entry)
        computed_hashes[entry.name] = current_hash
        state = states.get(entry.name)

        if state is None or state == "uninstalled":
            to_install.append(entry.name)
        elif state in {"installed", "to upgrade"}:
            hfile = hash_file_for(entry.name)
            saved_hash = hfile.read_text(encoding="utf-8").strip() if hfile.is_file() else ""
            if saved_hash != current_hash:
                to_upgrade.append(entry.name)

    if not to_install and not to_upgrade:
        print("[auto-sync] All custom_addons are up to date.")
        return

    cmd = [
        "odoo",
        "-c", ODOO_RC,
        "--db_host", HOST,
        "--db_port", PORT,
        "--db_user", USER,
        "--db_password", PASSWORD,
        "-d", DB_NAME,
        "--stop-after-init",
        "--without-demo=True",
    ]
    if to_install:
        print(f"[auto-sync] Installing modules: {', '.join(to_install)}")
        cmd.extend(["-i", ",".join(to_install)])
    if to_upgrade:
        print(f"[auto-sync] Upgrading modules: {', '.join(to_upgrade)}")
        cmd.extend(["-u", ",".join(to_upgrade)])

    subprocess.run(cmd, check=True)

    HASH_DIR.mkdir(parents=True, exist_ok=True)
    for mod in to_install + to_upgrade:
        hash_file_for(mod).write_text(computed_hashes[mod] + "\n", encoding="utf-8")
    print("[auto-sync] Sync completed successfully.")


if __name__ == "__main__":
    main()

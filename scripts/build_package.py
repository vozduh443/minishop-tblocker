#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)

ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT / "backend"
FRONTEND_DIR = ROOT / "frontend"
DIST_DIR = ROOT / "dist"
KEY_FILE = ROOT / ".ed25519_private.pem"

PLUGIN_ID = "tblocker"
EXCLUDED_NAMES = {"__pycache__", ".DS_Store"}
EXCLUDED_SUFFIXES = {".pyc", ".pyo"}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_or_create_key() -> Ed25519PrivateKey:
    if KEY_FILE.exists():
        key = load_pem_private_key(KEY_FILE.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise TypeError(f"{KEY_FILE} is not an Ed25519 private key")
        return key
    key = Ed25519PrivateKey.generate()
    KEY_FILE.write_bytes(
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    print(f"[!] Generated new Ed25519 key: {KEY_FILE} (KEEP SECRET, DO NOT COMMIT)")
    return key


def collect_files(base_dir: Path) -> list[tuple[str, bytes]]:
    collected: list[tuple[str, bytes]] = []
    if not base_dir.exists():
        return collected
    for path in sorted(base_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part in EXCLUDED_NAMES for part in path.parts):
            continue
        if path.suffix in EXCLUDED_SUFFIXES:
            continue
        rel = path.relative_to(ROOT).as_posix()
        collected.append((rel, path.read_bytes()))
    return collected


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build & sign minishop-tblocker package")
    parser.add_argument("--version", default="1.0.0", help="Semver version (default: 1.0.0)")
    parser.add_argument("--publisher", default="custom", help="Publisher identifier")
    parser.add_argument("--min-core", default="3.4.4", help="Minimum Minishop Core version")
    parser.add_argument("--python", default="3.12", help="Target container Python X.Y (e.g. 3.12)")
    parser.add_argument("--system", default="Linux", help="Target OS (default: Linux)")
    parser.add_argument("--machine", default="x86_64", help="Target CPU arch (x86_64 or aarch64)")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    DIST_DIR.mkdir(exist_ok=True)

    priv_key = load_or_create_key()
    pub_key = priv_key.public_key()
    pub_bytes = pub_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    pub_b64 = base64.b64encode(pub_bytes).decode("ascii")
    pub_fp = sha256_bytes(pub_bytes)

    payload_files = collect_files(BACKEND_DIR) + collect_files(FRONTEND_DIR)
    if not payload_files:
        sys.exit("Error: no payload files found in backend/ or frontend/")

    files_map = {rel: sha256_bytes(data) for rel, data in payload_files}

    manifest = {
        "schema_version": 1,
        "id": PLUGIN_ID,
        "name": "Torrent Blocker",
        "description": "Webhook-based torrent blocker with escalating sanctions (24h -> 3d -> permanent), auto-unban and admin controls.",
        "version": args.version,
        "publisher": args.publisher,
        "publisher_public_key": pub_b64,
        "publisher_fingerprint": pub_fp,
        "plugin_api": 1,
        "frontend_host_api": 1,
        "core_revision": "0000000000000000000000000000000000000000",
        "core_compatibility": {
            "mode": "minimum_version",
            "version": args.min_core,
        },
        "runtime": {
            "python": args.python,
            "system": args.system,
            "machine": args.machine,
        },
        "backend": {
            "entry_point": "minishop_tblocker.plugin:plugin",
        },
        "frontend": {
            "entry": "frontend/index.js",
            "settings_tabs": [
                {
                    "id": "settings",
                    "view": "settings",
                    "label": "Настройки",
                    "i18nKey": "admin_tblocker_tab_settings",
                    "order": 10,
                },
                {
                    "id": "sanctions",
                    "view": "sanctions",
                    "label": "Блокировки",
                    "i18nKey": "admin_tblocker_tab_sanctions",
                    "order": 20,
                },
                {
                    "id": "events",
                    "view": "events",
                    "label": "Журнал",
                    "i18nKey": "admin_tblocker_tab_events",
                    "order": 30,
                },
            ],
        },
        "files": files_map,
    }

    canonical_manifest = json.dumps(
        manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    signature = priv_key.sign(canonical_manifest)

    # Самопроверка подписи
    pub_key.verify(signature, canonical_manifest)

    zip_rel = f"dist/minishop-{PLUGIN_ID}.zip"
    zip_path = ROOT / zip_rel
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("plugin.json", canonical_manifest)
        zf.writestr("signatures/ed25519.sig", signature)
        for rel, data in payload_files:
            zf.writestr(rel, data)

    zip_sha256 = sha256_bytes(zip_path.read_bytes())

    index = {
        "schema_version": 1,
        "artifact": zip_rel,
        "sha256": zip_sha256,
        "version": args.version,
    }
    (ROOT / "minishop-plugin.json").write_text(
        json.dumps(index, indent=2) + "\n", encoding="utf-8"
    )

    print(f"Artifact:    {zip_rel} ({len(payload_files)} files)")
    print(f"SHA-256:     {zip_sha256}")
    print(f"Fingerprint: {pub_fp}")
    print(f"Runtime:     Python {args.python} / {args.system} / {args.machine}")


if __name__ == "__main__":
    main()

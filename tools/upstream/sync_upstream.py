#!/usr/bin/env python3
"""Служебный менеджер внешних open-source источников VaultCore.

Возможности:
  --list                 показать источники, закреплённые ревизии и контрольные суммы;
  --check                скачать эталонные файлы по закреплённым ревизиям, сверить SHA-256
                         и проверить, что локальные патчи чисто применяются к эталону;
  --update ID [--revision REV] [--dry-run]
                         закрепить новую ревизию источника: пересчитать SHA-256 эталонных
                         файлов, проверить применимость патчей и обновить manifest.json;
  --sync-files [ID]      скопировать эталонные файлы с target-путями в репозиторий
                         (например, словари OCR из проверенного источника);
  --make-patch ID PATH LOCAL_FILE NAME
                         сформировать локальный патч из эталонного файла в LOCAL_FILE
                         и зарегистрировать его в манифесте;
  --apply-patches ID     применить патчи источника во временном каталоге и показать SHA-256;
  --self-test            автономная проверка применения патчей (без сети).

Кэш скачанных файлов: tools/upstream/.cache (в .gitignore).
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))
MANIFEST_PATH = os.path.join(ROOT, "manifest.json")
CACHE_DIR = os.path.join(ROOT, ".cache")
PATCHES_DIR = os.path.join(ROOT, "patches")
REPO_ROOT = os.path.abspath(os.path.join(ROOT, "..", ".."))


def load_manifest() -> dict:
    with open(MANIFEST_PATH, encoding="utf-8") as f:
        return json.load(f)


def save_manifest(manifest: dict) -> None:
    with open(MANIFEST_PATH, "w", encoding="utf-8", newline="\n") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
        f.write("\n")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch_raw(repo: str, revision: str, path: str, use_cache: bool = True) -> bytes:
    cache_path = os.path.join(CACHE_DIR, repo.replace("/", "__"), revision, path)
    if use_cache and os.path.isfile(cache_path):
        with open(cache_path, "rb") as f:
            return f.read()
    url = f"https://raw.githubusercontent.com/{repo}/{revision}/{urllib.parse.quote(path)}"
    req = urllib.request.Request(url, headers={"User-Agent": "VaultCore-upstream-sync"})
    with urllib.request.urlopen(req, timeout=90) as r:
        data = r.read()
    os.makedirs(os.path.dirname(cache_path), exist_ok=True)
    with open(cache_path, "wb") as f:
        f.write(data)
    return data


def find_source(manifest: dict, source_id: str) -> dict:
    for source in manifest["sources"]:
        if source["id"] == source_id:
            return source
    raise SystemExit(f"неизвестный источник: {source_id}")


def resolve_head(repo: str) -> str:
    p = subprocess.run(
        ["git", "ls-remote", f"https://github.com/{repo}.git", "HEAD"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if p.returncode != 0 or not p.stdout.strip():
        raise SystemExit(f"не удалось получить HEAD {repo}: {p.stderr.strip()}")
    return p.stdout.split()[0]


def apply_patch_to_bytes(upstream: bytes, upstream_path: str, patch_text: str) -> bytes:
    """Применить unified diff к одному файлу через `git apply` во временном репозитории."""
    with tempfile.TemporaryDirectory(prefix="vaultcore-patch-") as tmp:
        target = os.path.join(tmp, upstream_path)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as f:
            f.write(upstream)
        patch_file = os.path.join(tmp, "local.patch")
        with open(patch_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(patch_text)
        subprocess.run(["git", "init", "-q"], cwd=tmp, check=True, capture_output=True)
        p = subprocess.run(
            [
                "git",
                "-c",
                "core.autocrlf=false",
                "-c",
                "core.eol=lf",
                "apply",
                "--whitespace=nowarn",
                patch_file,
            ],
            cwd=tmp,
            capture_output=True,
            text=True,
        )
        if p.returncode != 0:
            raise SystemExit(f"патч не применяется к {upstream_path}: {p.stderr.strip()}")
        with open(target, "rb") as f:
            return f.read()


def apply_source_patches(source: dict) -> list[tuple[str, bytes]]:
    """Применить все патчи источника к эталонным файлам; вернуть (patch_file, результат)."""
    results = []
    for patch in source.get("patches", []):
        patch_rel = patch["patch"]
        patch_abs = os.path.join(ROOT, patch_rel)
        if not os.path.isfile(patch_abs):
            raise SystemExit(f"нет файла патча: {patch_rel}")
        with open(patch_abs, encoding="utf-8") as f:
            patch_text = f.read()
        upstream = fetch_raw(source["repo"], source["revision"], patch["base_path"])
        result = apply_patch_to_bytes(upstream, patch["base_path"], patch_text)
        actual = sha256(result)
        expected = patch.get("result_sha256")
        if expected and actual != expected:
            raise SystemExit(
                f"результат патча {patch_rel} изменился: {actual} != {expected}"
            )
        results.append((patch_rel, result))
    return results


def cmd_list(manifest: dict) -> int:
    for source in manifest["sources"]:
        refs = len(source.get("reference_files", []))
        patches = len(source.get("patches", []))
        print(f"{source['id']:<22} {source['revision'][:12]}  refs={refs} patches={patches}  {source['repo']}")
    return 0


def cmd_check(manifest: dict) -> int:
    errors = 0
    checked = 0
    for source in manifest["sources"]:
        src_errors = 0
        for ref in source.get("reference_files", []):
            try:
                data = fetch_raw(source["repo"], source["revision"], ref["path"], use_cache=False)
            except Exception as exc:  # noqa: BLE001 - отчёт о недоступности источника
                print(f"FAIL {source['id']}:{ref['path']}: {exc}")
                errors += 1
                src_errors += 1
                continue
            checked += 1
            actual = sha256(data)
            if actual != ref["sha256"]:
                print(f"FAIL {source['id']}:{ref['path']}: sha256 {actual} != {ref['sha256']}")
                errors += 1
                src_errors += 1
            if "target" in ref:
                target_abs = os.path.join(REPO_ROOT, ref["target"])
                if not os.path.isfile(target_abs):
                    print(f"FAIL {source['id']}:target missing: {ref['target']}")
                    errors += 1
                    src_errors += 1
                else:
                    with open(target_abs, "rb") as f:
                        local_hash = sha256(f.read())
                    if local_hash != ref["sha256"]:
                        print(f"FAIL {source['id']}:target drift: {ref['target']} {local_hash} != {ref['sha256']}")
                        errors += 1
                        src_errors += 1
        for patch in source.get("patches", []):
            try:
                results = apply_source_patches({**source, "patches": [patch]})
            except SystemExit as exc:
                print(f"FAIL {source['id']}:patch {patch['patch']}: {exc}")
                errors += 1
                src_errors += 1
                continue
            checked += 1
            _, result = results[0]
            if patch.get("result_sha256") and sha256(result) != patch["result_sha256"]:
                print(f"FAIL {source['id']}:patch result mismatch {patch['patch']}")
                errors += 1
                src_errors += 1
        if src_errors == 0:
            print(f"OK   {source['id']} @ {source['revision'][:12]}")
    print(f"итог: проверено {checked} артефактов, ошибок {errors}")
    return 1 if errors else 0


def cmd_update(manifest: dict, source_id: str, revision: str | None, dry_run: bool) -> int:
    source = find_source(manifest, source_id)
    new_rev = revision or resolve_head(source["repo"])
    if len(new_rev) != 40:
        raise SystemExit(f"ревизия должна быть полным 40-символьным SHA: {new_rev}")
    print(f"обновление {source_id}: {source['revision'][:12]} -> {new_rev[:12]}")
    changed = []
    new_refs = []
    for ref in source.get("reference_files", []):
        data = fetch_raw(source["repo"], new_rev, ref["path"], use_cache=False)
        new_hash = sha256(data)
        new_ref = dict(ref)
        new_ref["sha256"] = new_hash
        new_ref["bytes"] = len(data)
        if new_hash != ref["sha256"]:
            changed.append(ref["path"])
        new_refs.append(new_ref)
    # Проверяем, что патчи всё ещё применимы к новой ревизии.
    updated_source = dict(source)
    updated_source["revision"] = new_rev
    updated_source["reference_files"] = new_refs
    updated_source["patches"] = [dict(p) for p in source.get("patches", [])]
    for patch in updated_source["patches"]:
        with open(os.path.join(ROOT, patch["patch"]), encoding="utf-8") as f:
            patch_text = f.read()
        upstream = fetch_raw(source["repo"], new_rev, patch["base_path"], use_cache=False)
        result = apply_patch_to_bytes(upstream, patch["base_path"], patch_text)
        actual = sha256(result)
        if patch.get("result_sha256") and actual != patch["result_sha256"]:
            print(f"  патч {patch['patch']} даёт новый результат {actual[:12]} — обновите result_sha256/adapted")
            patch["result_sha256"] = actual
    source["revision"] = new_rev
    source["reference_files"] = new_refs
    source["patches"] = updated_source["patches"]
    print(f"  изменено эталонных файлов: {len(changed)}")
    for path in changed:
        print(f"    ~ {path}")
    if dry_run:
        print("  dry-run: manifest.json не изменён")
    else:
        save_manifest(manifest)
        print("  manifest.json обновлён")
    return 0


def cmd_sync_files(manifest: dict, source_id: str | None) -> int:
    count = 0
    for source in manifest["sources"]:
        if source_id and source["id"] != source_id:
            continue
        for ref in source.get("reference_files", []):
            if "target" not in ref:
                continue
            data = fetch_raw(source["repo"], source["revision"], ref["path"], use_cache=False)
            if sha256(data) != ref["sha256"]:
                raise SystemExit(f"источник изменился: {source['id']}:{ref['path']}")
            target_abs = os.path.join(REPO_ROOT, ref["target"])
            os.makedirs(os.path.dirname(target_abs), exist_ok=True)
            old = None
            if os.path.isfile(target_abs):
                with open(target_abs, "rb") as f:
                    old = f.read()
            if old != data:
                with open(target_abs, "wb") as f:
                    f.write(data)
                print(f"обновлён {ref['target']}")
                count += 1
    print(f"синхронизировано файлов: {count}")
    return 0


def cmd_make_patch(
    manifest: dict, source_id: str, base_path: str, local_file: str, patch_name: str
) -> int:
    source = find_source(manifest, source_id)
    local_abs = local_file if os.path.isabs(local_file) else os.path.join(REPO_ROOT, local_file)
    with open(local_abs, "rb") as f:
        local_bytes = f.read()
    upstream = fetch_raw(source["repo"], source["revision"], base_path, use_cache=False)
    a = upstream.decode("utf-8", "replace").splitlines(keepends=True)
    b = local_bytes.decode("utf-8", "replace").splitlines(keepends=True)
    diff = list(
        difflib.unified_diff(
            a,
            b,
            fromfile=f"a/{base_path}",
            tofile=f"b/{base_path}",
            lineterm="\n",
        )
    )
    if not diff:
        print("файлы идентичны — патч не требуется")
        return 0
    patch_rel = f"patches/{source_id}/{patch_name}"
    patch_abs = os.path.join(ROOT, patch_rel)
    os.makedirs(os.path.dirname(patch_abs), exist_ok=True)
    with open(patch_abs, "w", encoding="utf-8", newline="\n") as f:
        f.write("".join(diff))
    # Проверяем применимость и хэш результата.
    result = apply_patch_to_bytes(upstream, base_path, "".join(diff))
    assert result == local_bytes, "патч не воспроизводит локальный файл"
    adapted_rel = f"adapted/{source_id}/{os.path.basename(base_path)}"
    adapted_abs = os.path.join(ROOT, adapted_rel)
    os.makedirs(os.path.dirname(adapted_abs), exist_ok=True)
    with open(adapted_abs, "wb") as f:
        f.write(local_bytes)
    patches = [p for p in source.get("patches", []) if p["patch"] != patch_rel]
    patches.append(
        {
            "patch": patch_rel,
            "base_path": base_path,
            "adapted": adapted_rel,
            "result_sha256": sha256(local_bytes),
        }
    )
    source["patches"] = patches
    save_manifest(manifest)
    print(f"создан {patch_rel} (result {sha256(local_bytes)[:12]}, adapted {adapted_rel})")
    return 0


def cmd_apply_patches(manifest: dict, source_id: str) -> int:
    source = find_source(manifest, source_id)
    results = apply_source_patches(source)
    for patch_rel, result in results:
        print(f"{patch_rel}: {len(result)} Б, sha256 {sha256(result)}")
    return 0


def cmd_self_test() -> int:
    upstream = b"line 1\nline 2\nline 3\n"
    local = b"line 1\nline 2 patched\nline 3\n"
    diff = "".join(
        difflib.unified_diff(
            upstream.decode().splitlines(keepends=True),
            local.decode().splitlines(keepends=True),
            fromfile="a/file.txt",
            tofile="b/file.txt",
        )
    )
    result = apply_patch_to_bytes(upstream, "file.txt", diff)
    if result != local:
        raise SystemExit("self-test: патч не воспроизвёл результат")
    # Проверка обнаружения дрейфа.
    if sha256(result) == sha256(upstream):
        raise SystemExit("self-test: хэш не изменился")
    print("self-test OK: git apply + sha256 работают")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="VaultCore upstream sync")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--update", metavar="ID")
    parser.add_argument("--revision")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--sync-files", nargs="?", const="", metavar="ID")
    parser.add_argument("--make-patch", nargs=4, metavar=("ID", "BASE_PATH", "LOCAL_FILE", "NAME"))
    parser.add_argument("--apply-patches", metavar="ID")
    args = parser.parse_args()

    if args.self_test:
        return cmd_self_test()
    manifest = load_manifest()
    if args.list:
        return cmd_list(manifest)
    if args.check:
        return cmd_check(manifest)
    if args.update:
        return cmd_update(manifest, args.update, args.revision, args.dry_run)
    if args.sync_files is not None:
        return cmd_sync_files(manifest, args.sync_files or None)
    if args.make_patch:
        return cmd_make_patch(manifest, *args.make_patch)
    if args.apply_patches:
        return cmd_apply_patches(manifest, args.apply_patches)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())

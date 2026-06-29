#!/usr/bin/env python3
"""APK size ledger, Matrix ApkChecker runner, diff and policy gate."""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


GROUPS = ("dex", "lib", "res", "assets", "flutter_assets", "resources.arsc", "other")
DEFAULT_TOP = 30
BINARY_RESOURCE_SUFFIXES = {".png", ".webp", ".jpg", ".jpeg", ".gif", ".mp3", ".wav", ".ogg", ".ttf", ".otf"}


def group_for(name: str) -> str:
    if name.startswith("assets/flutter_assets/"):
        return "flutter_assets"
    if name.startswith("lib/"):
        return "lib"
    if name.startswith("res/"):
        return "res"
    if name.startswith("assets/"):
        return "assets"
    if name == "resources.arsc":
        return "resources.arsc"
    if name.startswith("classes") and name.endswith(".dex"):
        return "dex"
    return "other"


def human_size(value: int) -> str:
    sign = "-" if value < 0 else ""
    size = abs(float(value))
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return f"{sign}{size:.2f} {unit}"
        size /= 1024
    return f"{sign}{size:.2f} GiB"


def load_json(path: Path | None, default: Any) -> Any:
    if path is None or not path.exists():
        return default
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_resource_index(android_root: Path) -> dict[str, list[str]]:
    result: dict[str, list[str]] = defaultdict(list)
    if not android_root.exists():
        return result
    for res_dir in android_root.glob("**/src/main/res"):
        if "build" in res_dir.parts or ".gradle" in res_dir.parts:
            continue
        module = str(res_dir.relative_to(android_root)).split("/src/main/res", 1)[0]
        for source in res_dir.glob("**/*"):
            if source.is_file():
                result[source.name].append(module)
    return result


def build_resource_content_index(android_root: Path) -> dict[str, list[dict[str, str]]]:
    result: dict[str, list[dict[str, str]]] = defaultdict(list)
    for res_dir in android_root.glob("**/src/main/res"):
        if "build" in res_dir.parts or ".gradle" in res_dir.parts:
            continue
        module = str(res_dir.relative_to(android_root)).split("/src/main/res", 1)[0]
        for source in res_dir.glob("**/*"):
            if not source.is_file() or source.suffix.lower() not in BINARY_RESOURCE_SUFFIXES:
                continue
            result[sha256(source)].append(
                {"module": module, "source": str(source.relative_to(android_root))}
            )
    return result


def infer_owner(
    name: str,
    owners: dict[str, Any],
    resource_index: dict[str, list[str]],
) -> dict[str, Any]:
    for rule in owners.get("rules", []):
        if fnmatch.fnmatch(name, rule["pattern"]):
            return {
                "owner": rule["owner"],
                "confidence": rule.get("confidence", "high"),
                "evidence": f"rule:{rule['pattern']}",
            }

    flutter_prefix = "assets/flutter_assets/packages/"
    if name.startswith(flutter_prefix):
        package = name[len(flutter_prefix) :].split("/", 1)[0]
        return {"owner": f"flutter:{package}", "confidence": "high", "evidence": "flutter package path"}

    if name.startswith("res/"):
        candidates = sorted(set(resource_index.get(Path(name).name, [])))
        if len(candidates) == 1:
            return {"owner": candidates[0], "confidence": "medium", "evidence": "unique source filename"}
        if candidates:
            return {"owner": "ambiguous", "confidence": "low", "evidence": ", ".join(candidates)}

    return {"owner": "unknown", "confidence": "low", "evidence": "no matching rule"}


def matrix_config(
    apk: Path,
    output_base: Path,
    unzip_dir: Path,
    mapping: Path | None,
    res_mapping: Path | None,
    r_txt: Path | None,
    nm: Path | None,
) -> dict[str, Any]:
    config: dict[str, Any] = {
        "--apk": str(apk.resolve()),
        "--unzip": str(unzip_dir.resolve()),
        "--output": str(output_base.resolve()),
        "--format": "html,json",
        "options": [
            {"name": "-manifest"},
            {"name": "-fileSize", "--min": "10", "--order": "desc"},
            {"name": "-countMethod", "--group": "package"},
            {"name": "-duplicatedFile"},
            {"name": "-unusedAssets", "--ignoreAssets": ["*.so"]},
            {"name": "-uncompressedFile"},
            {"name": "-checkMultiLibrary"},
        ],
    }
    if mapping:
        config["--mappingTxt"] = str(mapping.resolve())
    if res_mapping:
        config["--resMappingTxt"] = str(res_mapping.resolve())
    if r_txt:
        config["options"].append(
            {
                "name": "-unusedResources",
                "--rTxt": str(r_txt.resolve()),
                "--ignoreResources": ["R.raw.*", "R.style.*", "R.attr.*", "R.id.*"],
            }
        )
    if nm:
        config["options"].extend(
            [
                {"name": "-unstrippedSo", "--toolnm": str(nm.resolve())},
                {"name": "-checkMultiSTL", "--toolnm": str(nm.resolve())},
            ]
        )
    return config


def run_matrix(
    jar: Path,
    apk: Path,
    output_dir: Path,
    mapping: Path | None,
    res_mapping: Path | None,
    r_txt: Path | None,
    nm: Path | None,
) -> dict[str, Any]:
    matrix_dir = output_dir / "matrix"
    matrix_dir.mkdir(parents=True, exist_ok=True)
    unzip_dir = matrix_dir / "unzip"
    if unzip_dir.exists():
        shutil.rmtree(unzip_dir)
    output_base = matrix_dir / "report"
    config_path = matrix_dir / "config.json"
    config_path.write_text(
        json.dumps(matrix_config(apk, output_base, unzip_dir, mapping, res_mapping, r_txt, nm), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    completed = subprocess.run(
        ["java", "-jar", str(jar.resolve()), "--config", str(config_path.resolve())],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    (matrix_dir / "matrix.log").write_text(completed.stdout, encoding="utf-8")
    if completed.returncode != 0:
        raise RuntimeError(f"Matrix ApkChecker failed ({completed.returncode}), see {matrix_dir / 'matrix.log'}")
    report_json = output_base.with_suffix(".json")
    matrix_results = load_json(report_json, [])
    unzip_result = next((item for item in matrix_results if item.get("taskType") == 1), {})
    with zipfile.ZipFile(apk) as archive:
        expected_entries = sum(1 for item in archive.infolist() if not item.is_dir())
    analyzed_entries = len(unzip_result.get("entries", []))
    missing_entries = max(0, expected_entries - analyzed_entries)
    health = {
        "status": "passed" if missing_entries == 0 else "partial",
        "expected_file_entries": expected_entries,
        "analyzed_file_entries": analyzed_entries,
        "missing_file_entries": missing_entries,
        "reliable_tasks": ["manifest", "countMethod", "checkMultiLibrary", "unstrippedSo", "checkMultiSTL"],
        "partial_tasks": [] if missing_entries == 0 else ["fileSize", "duplicatedFile", "unusedResources", "unusedAssets", "uncompressedFile"],
        "note": "Case-insensitive filesystems can collide on obfuscated resource names." if missing_entries else None,
    }
    return {
        "status": "completed" if missing_entries == 0 else "partial",
        "config": str(config_path),
        "json": str(report_json),
        "html": str(output_base.with_suffix(".html")),
        "log": str(matrix_dir / "matrix.log"),
        "health": health,
    }


def infer_variant(apk: Path) -> str | None:
    parts = apk.resolve().parts
    for marker in ("abiApk", "apk"):
        if marker not in parts:
            continue
        index = len(parts) - 1 - list(reversed(parts)).index(marker)
        tail = parts[index + 1 : -1]
        if len(tail) >= 2:
            flavor, build_type = tail[-2], tail[-1]
            return flavor + build_type[:1].upper() + build_type[1:]
    return None


def newest_file(paths: list[Path]) -> Path | None:
    files = [path for path in paths if path.is_file()]
    return max(files, key=lambda path: path.stat().st_mtime) if files else None


def semantic_version(path: Path) -> tuple[int, ...] | None:
    for value in (path.name, path.parent.name):
        match = re.search(r"(?:^|v)(\d+\.\d+\.\d+)(?:\D|$)", value)
        if match:
            return tuple(int(part) for part in match.group(1).split("."))
    return None


def apk_abi(apk: Path) -> str:
    with zipfile.ZipFile(apk) as archive:
        names = archive.namelist()
    has_64 = any(name.startswith("lib/arm64-v8a/") for name in names)
    has_32 = any(name.startswith("lib/armeabi-v7a/") for name in names)
    if has_64 and not has_32:
        return "64"
    if has_32 and not has_64:
        return "32"
    if has_32 and has_64:
        return "universal"
    return "unknown"


def find_previous_apk(current: Path, history_root: Path) -> dict[str, Any] | None:
    if not history_root.is_dir():
        return None
    current_version = semantic_version(current)
    current_abi = apk_abi(current)
    candidates = []
    for candidate in history_root.glob("**/*.apk"):
        if candidate.resolve() == current.resolve():
            continue
        version = semantic_version(candidate)
        if version is None or apk_abi(candidate) != current_abi:
            continue
        if current_version is not None and version >= current_version:
            continue
        candidates.append((version, candidate.stat().st_mtime, candidate))
    if not candidates:
        return None
    version, _, candidate = max(candidates, key=lambda item: (item[0], item[1]))
    return {
        "path": candidate,
        "version": ".".join(str(part) for part in version),
        "abi": current_abi,
    }


def discover_build_inputs(apk: Path, android_root: Path, app_module: str) -> dict[str, Path | None]:
    app_root = android_root / app_module
    variant = infer_variant(apk)
    mapping = app_root / "build/outputs/mapping" / variant / "mapping.txt" if variant else None
    r_txt = None
    res_mapping = None
    if variant:
        r_txt = newest_file(list((app_root / "build/intermediates/runtime_symbol_list" / variant).glob("**/R.txt")))
        res_mapping = newest_file(
            list((app_root / "build/outputs").glob(f"**/{variant}/**/*resource*mapping*.txt"))
            + list((app_root / "build/outputs").glob(f"**/{variant}/**/*res*mapping*.txt"))
        )
    sdk_root = Path(os.environ.get("ANDROID_HOME", Path.home() / "Library/Android/sdk"))
    nm = newest_file(list((sdk_root / "ndk").glob("*/toolchains/llvm/prebuilt/*/bin/llvm-nm")))
    return {
        "variant": variant,
        "mapping": mapping if mapping and mapping.is_file() else None,
        "r_txt": r_txt,
        "res_mapping": res_mapping,
        "nm": nm,
    }


def flutter_package_sources(flutter_root: Path) -> dict[str, str]:
    result = {}
    for pubspec in flutter_root.glob("**/pubspec.yaml"):
        if any(part in {"build", ".dart_tool"} for part in pubspec.parts):
            continue
        name = None
        for line in pubspec.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("name:"):
                name = line.split(":", 1)[1].strip()
                break
        lib_dir = pubspec.parent / "lib"
        if not name or not lib_dir.is_dir():
            continue
        contents = []
        for source in lib_dir.glob("**/*.dart"):
            contents.append(source.read_text(encoding="utf-8", errors="ignore"))
        result[name] = "\n".join(contents)
    return result


def analyze_flutter_assets(apk: Path, flutter_root: Path | None, allowlist_path: Path | None, top: int) -> dict[str, Any]:
    manifest_path = "assets/flutter_assets/AssetManifest.json"
    with zipfile.ZipFile(apk) as archive:
        if manifest_path not in archive.namelist():
            return {"status": "not_present", "reason": "AssetManifest.json not found"}
        manifest = json.loads(archive.read(manifest_path))
        infos = {item.filename: item for item in archive.infolist()}

    if flutter_root is None or not flutter_root.is_dir():
        return {"status": "skipped", "reason": "Flutter source root is not configured"}
    package_sources = flutter_package_sources(flutter_root)
    all_sources = "\n".join(package_sources.values())
    allowlist = load_json(allowlist_path, {"patterns": []}).get("patterns", [])
    suspected = []
    referenced = 0
    allowlisted = 0
    for asset, variants in manifest.items():
        if any(fnmatch.fnmatch(asset, pattern) for pattern in allowlist):
            allowlisted += 1
            continue
        source_text = all_sources
        lookup = asset
        owner = "flutter:application"
        if asset.startswith("packages/"):
            parts = asset.split("/", 2)
            if len(parts) == 3:
                package, lookup = parts[1], parts[2]
                source_text = package_sources.get(package, "")
                owner = f"flutter:{package}"
        stem = Path(lookup).stem
        static_reference = lookup in all_sources or asset in all_sources
        dynamic_reference = len(stem) >= 8 and stem in source_text
        if static_reference or dynamic_reference:
            referenced += 1
            continue
        physical_paths = sorted(set(variants or [asset]))
        compressed = 0
        uncompressed = 0
        for physical in physical_paths:
            info = infos.get(f"assets/flutter_assets/{physical}")
            if info:
                compressed += info.compress_size
                uncompressed += info.file_size
        suspected.append(
            {
                "asset": asset,
                "owner": owner,
                "compressed_bytes": compressed,
                "uncompressed_bytes": uncompressed,
                "variants": physical_paths,
                "reason": "asset path not found as a static string in owning package Dart sources",
            }
        )
    suspected.sort(key=lambda entry: entry["compressed_bytes"], reverse=True)
    return {
        "status": "completed",
        "method": "AssetManifest.json plus owning-package Dart static-string scan",
        "limitations": "Dynamic paths, generated references and native references require allowlist review.",
        "manifest_assets": len(manifest),
        "static_referenced_assets": referenced,
        "allowlisted_assets": allowlisted,
        "suspected_unused_assets": len(suspected),
        "suspected_compressed_bytes": sum(entry["compressed_bytes"] for entry in suspected),
        "top_suspected_unused": suspected[:top],
        "suspected_unused": suspected,
    }


def analyze_apk(apk: Path, android_root: Path, owners_path: Path | None, top: int) -> dict[str, Any]:
    owners = load_json(owners_path, {"rules": []})
    resource_index = build_resource_index(android_root)
    resource_content_index = build_resource_content_index(android_root)
    groups = {name: {"compressed_bytes": 0, "uncompressed_bytes": 0, "files": 0} for name in GROUPS}
    files = []
    with zipfile.ZipFile(apk) as archive:
        for item in archive.infolist():
            if item.is_dir():
                continue
            group = group_for(item.filename)
            groups[group]["compressed_bytes"] += item.compress_size
            groups[group]["uncompressed_bytes"] += item.file_size
            groups[group]["files"] += 1
            owner = infer_owner(item.filename, owners, resource_index)
            if (
                item.filename.startswith("res/")
                and owner["owner"] == "unknown"
                and Path(item.filename).suffix.lower() in BINARY_RESOURCE_SUFFIXES
            ):
                digest = hashlib.sha256(archive.read(item)).hexdigest()
                candidates = resource_content_index.get(digest, [])
                modules = sorted({candidate["module"] for candidate in candidates})
                if len(modules) == 1:
                    owner = {
                        "owner": modules[0],
                        "confidence": "high",
                        "evidence": "exact source content: " + ", ".join(candidate["source"] for candidate in candidates[:3]),
                    }
                elif modules:
                    owner = {
                        "owner": "ambiguous",
                        "confidence": "medium",
                        "evidence": "exact content in modules: " + ", ".join(modules),
                    }
            files.append(
                {
                    "path": item.filename,
                    "group": group,
                    "compressed_bytes": item.compress_size,
                    "uncompressed_bytes": item.file_size,
                    **owner,
                }
            )
    files.sort(key=lambda entry: entry["compressed_bytes"], reverse=True)
    owner_totals: dict[str, dict[str, int]] = defaultdict(lambda: {"compressed_bytes": 0, "files": 0})
    for entry in files:
        owner_totals[entry["owner"]]["compressed_bytes"] += entry["compressed_bytes"]
        owner_totals[entry["owner"]]["files"] += 1
    owners_summary = [
        {"owner": owner, **values}
        for owner, values in sorted(owner_totals.items(), key=lambda item: item[1]["compressed_bytes"], reverse=True)
    ]
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "apk": {
            "path": str(apk.resolve()),
            "name": apk.name,
            "size_bytes": apk.stat().st_size,
            "sha256": sha256(apk),
        },
        "groups": groups,
        "owners": owners_summary,
        "top_files": files[:top],
        "files": files,
    }


def analyze_sdk_inventory(files: list[dict[str, Any]], inventory_path: Path | None) -> dict[str, Any]:
    inventory = load_json(inventory_path, {"sdks": []})
    results = []
    for sdk in inventory.get("sdks", []):
        matches = [
            entry
            for entry in files
            if any(fnmatch.fnmatch(entry["path"], pattern) for pattern in sdk.get("patterns", []))
        ]
        results.append(
            {
                **sdk,
                "compressed_bytes": sum(entry["compressed_bytes"] for entry in matches),
                "uncompressed_bytes": sum(entry["uncompressed_bytes"] for entry in matches),
                "files": [entry["path"] for entry in matches],
            }
        )
    results.sort(key=lambda entry: entry["compressed_bytes"], reverse=True)
    return {
        "tracked_sdks": len(results),
        "tracked_compressed_bytes": sum(entry["compressed_bytes"] for entry in results),
        "sdks": results,
    }


def analyze_duplicates(apk: Path, top: int) -> dict[str, Any]:
    by_content: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
    with zipfile.ZipFile(apk) as archive:
        for item in archive.infolist():
            if item.is_dir() or item.file_size == 0:
                continue
            digest = hashlib.sha256()
            with archive.open(item) as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            by_content[(item.file_size, digest.hexdigest())].append(
                {
                    "path": item.filename,
                    "group": group_for(item.filename),
                    "compressed_bytes": item.compress_size,
                }
            )
    groups = []
    for (uncompressed_bytes, digest), entries in by_content.items():
        if len(entries) < 2:
            continue
        reclaimable = sum(entry["compressed_bytes"] for entry in entries) - min(
            entry["compressed_bytes"] for entry in entries
        )
        groups.append(
            {
                "sha256": digest,
                "copies": len(entries),
                "uncompressed_bytes_each": uncompressed_bytes,
                "reclaimable_compressed_bytes": reclaimable,
                "files": entries,
            }
        )
    groups.sort(key=lambda entry: entry["reclaimable_compressed_bytes"], reverse=True)
    return {
        "method": "streaming SHA-256 over APK ZIP entries",
        "duplicate_groups": len(groups),
        "reclaimable_compressed_bytes": sum(entry["reclaimable_compressed_bytes"] for entry in groups),
        "top_duplicate_groups": groups[:top],
        "groups": groups,
    }


def calculate_diff(old: dict[str, Any], new: dict[str, Any], top: int) -> dict[str, Any]:
    old_files = {entry["path"]: entry for entry in old.get("files", old.get("top_files", []))}
    new_files = {entry["path"]: entry for entry in new.get("files", new.get("top_files", []))}
    paths = set(old_files) | set(new_files)
    changes = []
    for path in paths:
        before = old_files.get(path, {}).get("compressed_bytes", 0)
        after = new_files.get(path, {}).get("compressed_bytes", 0)
        delta = after - before
        if delta:
            source = new_files.get(path) or old_files[path]
            changes.append({"path": path, "group": source["group"], "owner": source.get("owner", "unknown"), "before": before, "after": after, "delta": delta})
    changes.sort(key=lambda entry: entry["delta"], reverse=True)
    group_changes = {}
    for group in GROUPS:
        before = old["groups"].get(group, {}).get("compressed_bytes", 0)
        after = new["groups"].get(group, {}).get("compressed_bytes", 0)
        group_changes[group] = {"before": before, "after": after, "delta": after - before}
    return {
        "old_apk": old["apk"],
        "new_apk": new["apk"],
        "total_delta_bytes": new["apk"]["size_bytes"] - old["apk"]["size_bytes"],
        "groups": group_changes,
        "top_increases": changes[:top],
        "top_decreases": sorted(changes, key=lambda entry: entry["delta"])[:top],
    }


def evaluate_policy(summary: dict[str, Any], diff: dict[str, Any] | None, policy: dict[str, Any]) -> list[dict[str, Any]]:
    violations = []
    max_apk = policy.get("max_apk_bytes")
    if max_apk and summary["apk"]["size_bytes"] > max_apk:
        violations.append({"rule": "max_apk_bytes", "actual": summary["apk"]["size_bytes"], "limit": max_apk})
    if diff:
        max_delta = policy.get("max_total_increase_bytes")
        if max_delta is not None and diff["total_delta_bytes"] > max_delta:
            violations.append({"rule": "max_total_increase_bytes", "actual": diff["total_delta_bytes"], "limit": max_delta})
        for group, limit in policy.get("max_group_increase_bytes", {}).items():
            actual = diff["groups"].get(group, {}).get("delta", 0)
            if actual > limit:
                violations.append({"rule": f"max_group_increase_bytes.{group}", "actual": actual, "limit": limit})
    return violations


def report_text(value: str) -> str:
    translations = {
        "dex": "Dex 代码",
        "lib": "Native SO",
        "res": "Android 资源",
        "assets": "Android Assets",
        "flutter_assets": "Flutter Assets",
        "resources.arsc": "资源索引",
        "other": "其他",
        "unknown": "未知",
        "ambiguous": "多模块候选",
        "required": "必须",
        "required_currently": "当前必须",
        "optional_feature": "可选功能",
        "no": "否",
        "evaluate": "待评估",
        "candidate": "候选",
        "strong_candidate": "强候选",
        "partial": "部分可信",
        "passed": "完整",
        "fileSize": "大文件",
        "duplicatedFile": "重复文件",
        "unusedResources": "未使用 Android 资源",
        "unusedAssets": "未使用 Assets",
        "uncompressedFile": "未压缩文件",
        "manifest": "Manifest 信息",
        "countMethod": "Dex 方法统计",
        "checkMultiLibrary": "ABI 检查",
        "unstrippedSo": "SO 符号检查",
        "checkMultiSTL": "STL 静态链接检查",
        "max_apk_bytes": "APK 总体积上限",
        "max_total_increase_bytes": "APK 总增量上限",
        "Flutter application": "Flutter 业务代码",
        "Flutter engine": "Flutter 引擎",
        "Flutter fonts": "Flutter 字体",
        "App bundled font": "应用内置字体",
    }
    if value.startswith("max_group_increase_bytes."):
        return f"{report_text(value.rsplit('.', 1)[1])}增量上限"
    return translations.get(value, value)


def markdown_report(summary: dict[str, Any], diff: dict[str, Any] | None, warnings: list[dict[str, Any]]) -> str:
    lines = [f"# APK 体积分析报告：{summary['apk']['name']}", "", f"- APK 体积：**{human_size(summary['apk']['size_bytes'])}**", f"- SHA-256：`{summary['apk']['sha256']}`", "", "## 体积分组", "", "| 分组 | 压缩后 | 解压后 | 文件数 |", "|---|---:|---:|---:|"]
    for group in GROUPS:
        value = summary["groups"][group]
        lines.append(f"| {report_text(group)} | {human_size(value['compressed_bytes'])} | {human_size(value['uncompressed_bytes'])} | {value['files']} |")
    matrix = summary.get("matrix", {})
    health = matrix.get("health", {})
    if health:
        lines.extend(
            [
                "",
                "## Matrix 扫描可信度",
                "",
                f"状态：**{report_text(health['status'])}**；已分析 {health['analyzed_file_entries']} / {health['expected_file_entries']} 个 APK 文件。",
            ]
        )
        if health.get("partial_tasks"):
            lines.append(f"- 部分可信任务：{'、'.join(report_text(item) for item in health['partial_tasks'])}")
        if health.get("reliable_tasks"):
            lines.append(f"- 可信任务：{'、'.join(report_text(item) for item in health['reliable_tasks'])}")
        if health.get("note"):
            lines.append("- 说明：macOS 默认文件系统不区分大小写，可能无法同时解压仅大小写不同的混淆资源名。")
    lines.extend(["", "## 最大文件", "", "| 文件 | 分组 | 归属 | 压缩后 |", "|---|---|---|---:|"])
    for entry in summary["top_files"]:
        lines.append(f"| `{entry['path']}` | {report_text(entry['group'])} | {report_text(entry['owner'])} | {human_size(entry['compressed_bytes'])} |")
    duplicates = summary.get("duplicates", {})
    if duplicates:
        lines.extend(
            [
                "",
                "## 内容完全相同的重复文件",
                "",
                f"重复文件共 **{duplicates['duplicate_groups']}** 组；理论最多可回收压缩体积：**{human_size(duplicates['reclaimable_compressed_bytes'])}**。",
                "",
                "| 副本数 | 理论可回收 | 文件 |",
                "|---:|---:|---|",
            ]
        )
        for entry in duplicates["top_duplicate_groups"]:
            names = "<br>".join(f"`{item['path']}`" for item in entry["files"][:8])
            if len(entry["files"]) > 8:
                names += f"<br>... +{len(entry['files']) - 8}"
            lines.append(f"| {entry['copies']} | {human_size(entry['reclaimable_compressed_bytes'])} | {names} |")
    flutter_assets = summary.get("flutter_assets", {})
    if flutter_assets.get("status") == "completed":
        lines.extend(
            [
                "",
                "## Flutter 疑似未使用资源",
                "",
                f"共发现 **{flutter_assets['suspected_unused_assets']}** 个候选资源，压缩体积 **{human_size(flutter_assets['suspected_compressed_bytes'])}**。",
                "",
                "> 这些文件必须人工复核。动态路径和原生侧引用可能不会以 Dart 静态字符串出现。",
                "",
                "| 资源 | 归属 | 压缩后 |",
                "|---|---|---:|",
            ]
        )
        for entry in flutter_assets["top_suspected_unused"]:
            lines.append(f"| `{entry['asset']}` | {entry['owner']} | {human_size(entry['compressed_bytes'])} |")
    sdk_inventory = summary.get("sdk_inventory", {})
    if sdk_inventory:
        lines.extend(
            [
                "",
                "## SDK / Native 清单",
                "",
                "| SDK | 压缩后 | 首包状态 | 按需下发 | 角色 | 按角色拆分 | 按渠道拆分 |",
                "|---|---:|---|---|---|---|---|",
            ]
        )
        for entry in sdk_inventory.get("sdks", []):
            lines.append(
                f"| {entry.get('display_name') or report_text(entry['name'])} | {human_size(entry['compressed_bytes'])} | {report_text(entry['first_install'])} | "
                f"{report_text(entry['on_demand'])} | {','.join(entry['roles'])} | {report_text(entry['role_split'])} | {report_text(entry['channel_split'])} |"
            )
    if diff:
        lines.extend(["", "## APK 版本差异", "", f"总体积变化：**{human_size(diff['total_delta_bytes'])}**", "", "| 分组 | 对比包 | 当前包 | 变化 |", "|---|---:|---:|---:|"])
        for group in GROUPS:
            value = diff["groups"][group]
            lines.append(f"| {report_text(group)} | {human_size(value['before'])} | {human_size(value['after'])} | {human_size(value['delta'])} |")
        lines.extend(["", "### 增量最大的文件", "", "| 文件 | 归属 | 增量 |", "|---|---|---:|"])
        for entry in diff["top_increases"]:
            if entry["delta"] > 0:
                lines.append(f"| `{entry['path']}` | {report_text(entry['owner'])} | {human_size(entry['delta'])} |")
    lines.extend(["", "## 体积提醒", ""])
    if warnings:
        lines.append("状态：**警告**（不会阻断发布）")
        for item in warnings:
            lines.append(f"- {report_text(item['rule'])}：实际 {human_size(item['actual'])}，提醒阈值 {human_size(item['limit'])}")
    else:
        lines.append("状态：**正常**")
    lines.append("")
    return "\n".join(lines)


def validated_file(value: str | None, label: str) -> Path | None:
    if not value:
        return None
    path = Path(value).expanduser()
    if not path.is_file():
        raise SystemExit(f"{label} not found: {path}")
    return path


def configured_file(explicit: str | None, config_dir: Path | None, filename: str, label: str) -> Path | None:
    if explicit:
        return validated_file(explicit, label)
    candidate = config_dir / filename if config_dir else None
    return candidate if candidate and candidate.is_file() else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", help="APK to analyze")
    baseline_group = parser.add_mutually_exclusive_group()
    baseline_group.add_argument("--baseline", help="Previous summary.json for version diff")
    baseline_group.add_argument("--compare-apk", help="Previous APK path for a direct two-APK comparison")
    baseline_group.add_argument("--auto-previous", action="store_true", help="Find the latest lower-version APK with the same ABI")
    parser.add_argument("--history-root", default=os.environ.get("APK_HISTORY_ROOT"), help="Archived release APK root")
    parser.add_argument("--output", default="build/reports/apk-size", help="Output directory")
    parser.add_argument("--ledger-dir", help="Optional directory used to persist version summaries")
    parser.add_argument("--ledger-key", help="Ledger filename key; defaults to APK filename without extension")
    parser.add_argument("--android-root", default=".", help="Android project root used for resource ownership lookup")
    parser.add_argument("--app-module", default="app", help="Application module path relative to --android-root")
    parser.add_argument("--flutter-root", help="Optional Flutter source root used for asset reference scanning")
    parser.add_argument("--config-dir", help="Optional project config directory containing owners.json, policy.json and SDK rules")
    parser.add_argument("--mapping", help="R8 mapping.txt for Matrix")
    parser.add_argument("--res-mapping", help="AndResGuard resource mapping for Matrix")
    parser.add_argument("--r-txt", help="Merged R.txt for Matrix unusedResources")
    parser.add_argument("--nm", help="Android NDK llvm-nm for Matrix native checks")
    parser.add_argument("--no-auto-inputs", action="store_true", help="Do not auto-discover Matrix build inputs")
    parser.add_argument(
        "--matrix-jar",
        default=os.environ.get("MATRIX_APK_CHECKER_JAR"),
        help="Matrix ApkChecker.jar; can also use MATRIX_APK_CHECKER_JAR",
    )
    parser.add_argument("--skip-matrix", action="store_true", help="Run wrapper analysis only")
    parser.add_argument("--owners", help="Owner rule JSON; defaults to <config-dir>/owners.json")
    parser.add_argument("--flutter-allowlist", help="Flutter asset allowlist; defaults to <config-dir>/flutter_asset_allowlist.json")
    parser.add_argument("--sdk-inventory", help="SDK inventory JSON; defaults to <config-dir>/sdk_inventory.json")
    parser.add_argument("--skip-flutter-assets", action="store_true", help="Skip Flutter AssetManifest/Dart reference scan")
    parser.add_argument("--policy", help="Warning policy JSON; defaults to <config-dir>/policy.json")
    parser.add_argument("--top", type=int, default=DEFAULT_TOP)
    args = parser.parse_args()

    apk = validated_file(args.apk, "APK")
    baseline_path = validated_file(args.baseline, "Baseline")
    compare_apk = validated_file(args.compare_apk, "Comparison APK")
    android_root = Path(args.android_root).resolve()
    flutter_root = Path(args.flutter_root).expanduser().resolve() if args.flutter_root else None
    config_dir = Path(args.config_dir).expanduser().resolve() if args.config_dir else None
    if config_dir and not config_dir.is_dir():
        raise SystemExit(f"Config directory not found: {config_dir}")
    owners_path = configured_file(args.owners, config_dir, "owners.json", "Owners")
    flutter_allowlist = configured_file(
        args.flutter_allowlist, config_dir, "flutter_asset_allowlist.json", "Flutter allowlist"
    )
    sdk_inventory_path = configured_file(args.sdk_inventory, config_dir, "sdk_inventory.json", "SDK inventory")
    policy_path = configured_file(args.policy, config_dir, "policy.json", "Policy")
    discovered = discover_build_inputs(apk, android_root, args.app_module) if not args.no_auto_inputs else {}
    mapping = validated_file(args.mapping, "Mapping") if args.mapping else discovered.get("mapping")
    res_mapping = validated_file(args.res_mapping, "Resource mapping") if args.res_mapping else discovered.get("res_mapping")
    r_txt = validated_file(args.r_txt, "R.txt") if args.r_txt else discovered.get("r_txt")
    nm = validated_file(args.nm, "llvm-nm") if args.nm else discovered.get("nm")
    matrix_jar = validated_file(args.matrix_jar, "Matrix ApkChecker.jar")
    if not matrix_jar and config_dir:
        bundled_jars = sorted((config_dir / "vendor").glob("ApkChecker*.jar"))
        if len(bundled_jars) > 1:
            raise SystemExit("Multiple Matrix ApkChecker JARs found; select one with --matrix-jar")
        matrix_jar = bundled_jars[0] if bundled_jars else None
    output = Path(args.output).expanduser()
    output.mkdir(parents=True, exist_ok=True)

    summary = analyze_apk(apk, android_root, owners_path, args.top)
    summary["sdk_inventory"] = analyze_sdk_inventory(summary["files"], sdk_inventory_path)
    duplicates = analyze_duplicates(apk, args.top)
    summary["duplicates"] = {key: value for key, value in duplicates.items() if key != "groups"}
    (output / "duplicates.json").write_text(json.dumps(duplicates, ensure_ascii=False, indent=2), encoding="utf-8")
    if not args.skip_flutter_assets:
        flutter_assets = analyze_flutter_assets(apk, flutter_root, flutter_allowlist, args.top)
        summary["flutter_assets"] = {key: value for key, value in flutter_assets.items() if key != "suspected_unused"}
        if flutter_assets.get("status") == "completed":
            (output / "flutter-assets.json").write_text(
                json.dumps(flutter_assets, ensure_ascii=False, indent=2), encoding="utf-8"
            )
    summary["build_inputs"] = {
        "variant": discovered.get("variant"),
        "mapping": str(mapping.resolve()) if mapping else None,
        "res_mapping": str(res_mapping.resolve()) if res_mapping else None,
        "r_txt": str(r_txt.resolve()) if r_txt else None,
        "nm": str(nm.resolve()) if nm else None,
    }
    if not args.skip_matrix:
        if matrix_jar:
            summary["matrix"] = run_matrix(matrix_jar, apk, output, mapping, res_mapping, r_txt, nm)
        else:
            summary["matrix"] = {"status": "skipped", "reason": "MATRIX_APK_CHECKER_JAR is not configured"}

    baseline_summary = load_json(baseline_path, {}) if baseline_path else None
    if baseline_path:
        summary["baseline"] = {"type": "summary", "path": str(baseline_path.resolve())}
    elif compare_apk:
        current_abi = apk_abi(apk)
        previous_abi = apk_abi(compare_apk)
        if current_abi != previous_abi:
            raise SystemExit(f"APK ABI mismatch: current={current_abi}, comparison={previous_abi}")
        baseline_summary = analyze_apk(compare_apk, android_root, owners_path, args.top)
        summary["baseline"] = {
            "type": "apk",
            "path": str(compare_apk.resolve()),
            "version": ".".join(str(part) for part in semantic_version(compare_apk) or ()) or None,
            "abi": previous_abi,
        }
    elif args.auto_previous:
        if not args.history_root:
            raise SystemExit("--auto-previous requires --history-root or APK_HISTORY_ROOT")
        previous = find_previous_apk(apk, Path(args.history_root).expanduser())
        if previous:
            baseline_summary = analyze_apk(previous["path"], android_root, owners_path, args.top)
            summary["baseline"] = {
                "type": "apk",
                "path": str(previous["path"].resolve()),
                "version": previous["version"],
                "abi": previous["abi"],
            }
        else:
            summary["baseline"] = {
                "type": "none",
                "history_root": str(Path(args.history_root).expanduser().resolve()),
                "reason": "no lower-version APK with the same ABI",
            }
    diff = calculate_diff(baseline_summary, summary, args.top) if baseline_summary else None
    policy = load_json(policy_path, {})
    warnings = evaluate_policy(summary, diff, policy)
    summary["policy"] = {"status": "warning" if warnings else "ok", "warnings": warnings, "blocking": False}

    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    if diff:
        (output / "diff.json").write_text(json.dumps(diff, ensure_ascii=False, indent=2), encoding="utf-8")
    (output / "report.md").write_text(markdown_report(summary, diff, warnings), encoding="utf-8")
    if args.ledger_dir:
        ledger_dir = Path(args.ledger_dir).expanduser()
        ledger_dir.mkdir(parents=True, exist_ok=True)
        ledger_key = args.ledger_key or apk.stem
        if "/" in ledger_key or "\\" in ledger_key or ledger_key in {".", ".."}:
            raise SystemExit("Ledger key must be a filename, not a path")
        shutil.copy2(output / "summary.json", ledger_dir / f"{ledger_key}.json")
    print(f"APK: {human_size(summary['apk']['size_bytes'])}")
    print(f"Report: {(output / 'report.md').resolve()}")
    if warnings:
        print(f"Size warnings: {len(warnings)} (release is not blocked)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

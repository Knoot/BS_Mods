"""Build an Encore repository from published GitHub ZIPs (Python 3.11+, stdlib only)."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import struct
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen
import zipfile

ROOT = Path(__file__).resolve().parents[1]
MAX_DOWNLOAD = 128 * 1024 * 1024


def fetch(url: str) -> bytes:
    headers = {"User-Agent": "Knoot-BS-Mods-index", "Accept": "application/vnd.github+json"}
    # Never send a GitHub credential to release/CDN/BeatMods hosts.
    if urlparse(url).hostname == "api.github.com" and os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    for attempt in range(3):
        try:
            with urlopen(Request(url, headers=headers), timeout=60) as response:
                data = response.read(MAX_DOWNLOAD + 1)
            if len(data) > MAX_DOWNLOAD:
                raise ValueError(f"Download exceeds 128 MiB: {url}")
            return data
        except (HTTPError, URLError, TimeoutError) as error:
            if isinstance(error, HTTPError) and error.code < 500 and error.code != 429:
                raise
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)
    raise AssertionError("unreachable")


def fetch_json(url: str):
    return json.loads(fetch(url))


def releases(repo: str, include_prereleases: bool = False):
    page = 1
    while True:
        batch = fetch_json(f"https://api.github.com/repos/{repo}/releases?per_page=100&page={page}")
        if not isinstance(batch, list):
            raise ValueError(f"Invalid releases response for {repo}")
        yield from (r for r in batch if not r["draft"] and (include_prereleases or not r["prerelease"]))
        if len(batch) < 100:
            return
        page += 1


def sha256(data: bytes) -> dict:
    return {"algorithm": "sha256", "value": hashlib.sha256(data).hexdigest()}


def embedded_manifest(data: bytes) -> dict | None:
    """Read CLR managed resources without loading or executing the assembly."""
    if data[:2] != b"MZ":
        return None
    try:
        u16 = lambda offset: struct.unpack_from("<H", data, offset)[0]
        u32 = lambda offset: struct.unpack_from("<I", data, offset)[0]
        pe = u32(0x3C)
        if data[pe:pe + 4] != b"PE\0\0":
            return None
        optional = pe + 24
        magic = u16(optional)
        if magic not in (0x10B, 0x20B):
            return None
        directories = optional + (112 if magic == 0x20B else 96)
        sections = optional + u16(pe + 20)

        def file_offset(rva):
            for index in range(u16(pe + 6)):
                section = sections + 40 * index
                size, address, raw_size, raw = struct.unpack_from("<IIII", data, section + 8)
                if address <= rva < address + max(size, raw_size):
                    return raw + rva - address
            raise ValueError("Unmapped CLR address")

        clr_rva = u32(directories + 14 * 8)
        if not clr_rva:
            return None
        clr = file_offset(clr_rva)
        resource_rva, size = struct.unpack_from("<II", data, clr + 24)
        if not resource_rva:
            return None
        start = file_offset(resource_rva)
        end = min(start + size, len(data))
        position = start
        while position + 4 <= end:
            length = u32(position)
            if length > end - position - 4:
                return None
            if length <= 256 * 1024:
                try:
                    manifest = json.loads(data[position + 4:position + 4 + length].decode("utf-8-sig"))
                    if isinstance(manifest, dict) and all(manifest.get(k) for k in ("id", "name", "version", "gameVersion")):
                        return manifest
                except (UnicodeError, ValueError):
                    pass
            position = start + ((position - start + 4 + length + 7) // 8) * 8
    except (struct.error, ValueError, IndexError):
        return None
    return None


def inspect_zip(data: bytes, expected_id: str | None = None, ignore_prefixes: tuple = ()) -> tuple[dict, list]:
    files, manifests, seen = [], [], set()
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        if sum(entry.file_size for entry in entries) > MAX_DOWNLOAD:
            raise ValueError("Unpacked archive exceeds 128 MiB")
        for entry in entries:
            path = entry.filename.replace("\\", "/")
            # Windows ZIPs can end directory names with '\\'; Linux is_dir misses them.
            if path.endswith("/"):
                continue
            parts = path.split("/")
            if any(part in ("", ".", "..") or ":" in part for part in parts) or PurePosixPath(path).is_absolute():
                raise ValueError(f"Unsafe archive path: {path}")
            if path.casefold() in seen:
                raise ValueError(f"Duplicate archive path: {path}")
            seen.add(path.casefold())
            if path == "manifest.json":
                continue
            if any(path.startswith(prefix) for prefix in ignore_prefixes):
                continue
            if parts[0] not in ("Plugins", "Libs"):
                # Documentation is not installed by Encore. Other payloads must be reviewed.
                if path.lower().endswith((".md", ".txt", ".pdb", ".xml")):
                    continue
                raise ValueError(f"Encore cannot install this archive entry: {path}")
            payload = archive.read(entry)
            files.append({"path": path, "hash": sha256(payload)})
            if parts[0] == "Plugins" and path.lower().endswith(".dll"):
                manifest = embedded_manifest(payload)
                if manifest and (not expected_id or manifest["id"] == expected_id):
                    manifests.append(manifest)
        # Some release archives ship an explicit manifest alongside the DLL.
        if not manifests:
            for entry in entries:
                if PurePosixPath(entry.filename).name.lower() == "manifest.json":
                    manifest = json.loads(archive.read(entry))
                    if not expected_id or manifest.get("id") == expected_id:
                        manifests.append(manifest)
    if len(manifests) != 1 or not files:
        raise ValueError(f"Expected one mod manifest and installed files; found {len(manifests)} manifests")
    return manifests[0], sorted(files, key=lambda file: file["path"])


def download_asset(asset: dict, cache: Path) -> bytes:
    # updated_at and size invalidate cached assets replaced under the same release/tag.
    key = hashlib.sha256(json.dumps([asset["id"], asset["updated_at"], asset["size"]]).encode()).hexdigest()
    path = cache / (key + ".zip")
    if path.exists():
        data = path.read_bytes()
    else:
        data = fetch(asset["browser_download_url"])
        if len(data) != asset["size"]:
            raise ValueError(f"Asset size mismatch: {asset['name']}")
        cache.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    if len(data) != asset["size"]:
        raise ValueError(f"Corrupt cached asset: {path}")
    digest = asset.get("digest")
    if digest and digest.startswith("sha256:") and sha256(data)["value"] != digest.split(":", 1)[1]:
        raise ValueError(f"Asset digest mismatch: {asset['name']}")
    return data


def compact(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def release_version(tag: str, manifest: dict) -> str:
    # Release tags may use independent numbering. Encore compares mod versions,
    # so the version declared by the packaged mod is authoritative.
    return manifest["version"]


def asset_game_version(name: str, manifest: dict) -> str:
    match = re.search(r"(?:^|[-_])bs(\d+\.\d+\.\d+)(?=[-_.]|$)", name, re.I)
    if not match:
        match = re.search(r"[-_](\d+\.\d+\.\d+)\.zip$", name, re.I)
    return match[1] if match else manifest["gameVersion"]


def resolve_dependencies(manifest: dict, packages: dict, config: dict, catalogs: dict) -> list[str]:
    result = []
    for dependency in manifest.get("dependsOn", {}):
        if dependency in packages:
            result.append(dependency)
            continue
        override = config.get("dependencyOverrides", {}).get(dependency)
        if override:
            result.append(override)
            continue
        game = manifest["gameVersion"]
        if game not in catalogs:
            query = urlencode({"status": "verified", "gameName": "beatsaber", "gameVersion": game, "platform": "steam"})
            catalogs[game] = fetch_json("https://beatmods.com/api/v3/mods?" + query)
        alias = config.get("dependencyAliases", {}).get(dependency, dependency)
        def matching_projects(entries):
            # Prefer the manifest ID over a legacy alias; do not merge distinct projects.
            for name, normalize in ((dependency, str.casefold), (alias, str.casefold),
                                    (dependency, compact), (alias, compact)):
                matches = {entry["project"]["id"] for entry in entries
                           if normalize(entry["project"]["name"]) == normalize(name)}
                if matches:
                    return matches
            return set()

        matches = matching_projects(catalogs[game])
        if not matches:
            # Project identity is independent of its currently listed game compatibility.
            if "__all__" not in catalogs:
                query = urlencode({"status": "verified", "gameName": "beatsaber", "platform": "steam"})
                catalogs["__all__"] = fetch_json("https://beatmods.com/api/v3/mods?" + query)
            matches = matching_projects(catalogs["__all__"])
            if len(matches) == 1:
                print(f"WARNING: {manifest['id']}: dependency {dependency!r} resolved to beatmods:{next(iter(matches))} "
                      f"from the general catalog, but is not listed for BS {game} in the filtered response. "
                      "This does not confirm whether a compatible release exists.", flush=True)
        if not matches:
            # Encore treats unprefixed IDs as dependencies within this repository.
            # Keep the requirement so its install planner can flag missing-dependency.
            result.append(dependency)
            print(f"WARNING: {manifest['id']}: dependency {dependency!r} was not found in BeatMods "
                  f"or this repository for BS {game}; keeping its ID for Encore's missing-dependency warning. "
                  "Install the dependency manually or add its package to this repository.", flush=True)
            continue
        if len(matches) > 1:
            raise ValueError(f"Cannot resolve dependency {dependency!r} for BS {game}: ambiguous project IDs {sorted(matches)}; "
                             "add dependencyAliases or dependencyOverrides in mods.json")
        result.append(f"beatmods:{matches.pop()}")
    return sorted(set(result))


def generate(config: dict, cache: Path) -> dict:
    packages, pending = {}, []
    for mod in config["mods"]:
        repo = mod["repo"]
        found = 0
        for release in releases(repo, mod.get("includePrereleases", False)):
            if release["tag_name"] in mod.get("excludeTags", []):
                continue
            for asset in sorted(release["assets"], key=lambda asset: asset["name"]):
                if not asset["name"].lower().endswith(".zip") or not re.search(mod.get("assetPattern", r".*"), asset["name"]):
                    continue
                print(f"Inspecting {repo} {release['tag_name']} / {asset['name']}", flush=True)
                data = download_asset(asset, cache)
                try:
                    manifest, files = inspect_zip(data, mod.get("id"), tuple(mod.get("ignorePrefixes", [])))
                except ValueError as error:
                    raise ValueError(f"{repo} {release['tag_name']} {asset['name']}: {error}") from error
                package_id = manifest["id"]
                if package_id in packages and packages[package_id]["sourceUrl"] != f"https://github.com/{repo}":
                    raise ValueError(f"Duplicate package ID {package_id}")
                description = manifest.get("description", "")
                if isinstance(description, list):
                    description = "\n".join(description)
                if mod.get("installationNote"):
                    description += "\n\n" + mod["installationNote"]
                package = packages.setdefault(package_id, {
                    "id": package_id, "name": manifest["name"],
                    "summary": description.split("\n")[0][:512], "description": description[:20000],
                    "author": manifest.get("author", "Knoot"), "category": mod.get("category", "other"),
                    "sourceUrl": f"https://github.com/{repo}", "issuesUrl": f"https://github.com/{repo}/issues",
                    "versions": [],
                })
                for field in ("name", "summary", "description", "author", "category", "iconUrl", "identity"):
                    if field in mod:
                        package[field] = mod[field]
                game_versions = mod.get("gameVersions", {}).get(asset["name"], [asset_game_version(asset["name"], manifest)])
                if not game_versions or not all(re.fullmatch(r"\d+\.\d+\.\d+", game) for game in game_versions):
                    raise ValueError(f"Invalid game versions: {repo} {asset['name']}")
                version = {"version": release_version(release["tag_name"], manifest), "gameVersions": game_versions,
                           "downloadUrl": asset["browser_download_url"], "fileSizeBytes": len(data),
                           "hash": sha256(data), "files": files}
                if any(v["version"] == version["version"] and set(v["gameVersions"]) & set(game_versions) for v in package["versions"]):
                    # GitHub returns releases newest first: keep the newest publication of a version.
                    continue
                if len(package["versions"]) >= 50:
                    continue
                package["versions"].append(version)
                pending.append((version, {**manifest, "gameVersion": game_versions[0]}))
                found += 1
        if not found:
            raise ValueError(f"No installable stable ZIP releases in {repo}")
    catalogs = {}
    for version, manifest in pending:
        version["dependencies"] = resolve_dependencies(manifest, packages, config, catalogs)
    listing = {**config["repository"], "packages": list(packages.values())}
    if len(json.dumps(listing).encode()) > 4 * 1024 * 1024:
        raise ValueError("Index exceeds Encore's 4 MiB limit")
    return listing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "mods.json")
    parser.add_argument("--output", type=Path, default=ROOT / "index.json")
    parser.add_argument("--cache", type=Path, default=ROOT / ".cache" / "assets")
    args = parser.parse_args()
    listing = generate(json.loads(args.config.read_text(encoding="utf-8")), args.cache)
    # Publish only after every repository and dependency has been processed successfully.
    temporary = args.output.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(listing, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(args.output)
    print(f"Wrote {args.output}: {len(listing['packages'])} packages")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, zipfile.BadZipFile) as error:
        sys.exit(f"ERROR: {error}")

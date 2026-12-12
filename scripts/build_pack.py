#!/usr/bin/env python3
"""
FNS-Pack - Construtor Reproduzível de Pacote CFW/Homebrew para Nintendo Switch.

Baixa as releases oficiais mais recentes via GitHub API (Atmosphère, Hekate/Nyx,
Ultrahand, utilitários open-source e suíte FNS Oficial), valida digests SHA-256,
aplica overlay Midnight Violet, gera o pacote .zip + .sha256 + manifest.json e
executa a auditoria completa PK31/fusee/FAT32/BMP32 automaticamente.

Usa exclusivamente a biblioteca padrão do Python 3.10+.
"""

from __future__ import annotations

import argparse
import datetime as dt
import glob
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT_DIR = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from pk31_verify import (  # noqa: E402
    inject_boot_kip_splash_into_package3,
    inject_splash_into_package3,
    inspect_package3_file,
    sha256_file,
)
from verify_pack import verify_zip_pack  # noqa: E402

ALLOWED_DOWNLOAD_HOSTS = {
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "codeload.github.com",
}


class RestrictedHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Restringe redirecionamentos apenas para HTTPS em hosts oficiais do GitHub."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme.lower() != "https":
            raise urllib.error.URLError(f"Redirecionamento não-HTTPS bloqueado: {newurl}")
        host = (parsed.hostname or "").lower()
        if host not in ALLOWED_DOWNLOAD_HOSTS and not host.endswith(".githubusercontent.com"):
            raise urllib.error.URLError(f"Host de redirecionamento não autorizado: {host}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def build_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(RestrictedHttpsRedirectHandler())


def http_headers(token: Optional[str], accept: str = "application/vnd.github+json") -> Dict[str, str]:
    headers = {
        "User-Agent": "FNS-Pack-Builder/1.0 (+https://github.com/feliphexp)",
        "Accept": accept,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def fetch_github_release_web_fallback(repo: str, token: Optional[str]) -> Dict[str, Any]:
    """Fallback HTTPS direto via github.com/releases/latest quando a API anônima atinge rate-limit (403)."""
    opener = build_opener()
    latest_url = f"https://github.com/{repo}/releases/latest"
    req = urllib.request.Request(latest_url, headers={"User-Agent": "FNS-Pack-Builder/1.0"})
    with opener.open(req, timeout=30) as resp:
        final_url = resp.geturl()
    if "/releases/tag/" not in final_url:
        raise RuntimeError(f"Não foi possível resolver release latest via web para {repo}: {final_url}")
    tag = urllib.parse.unquote(final_url.split("/releases/tag/", 1)[1].strip("/"))
    exp_url = f"https://github.com/{repo}/releases/expanded_assets/{urllib.parse.quote(tag, safe='')}"
    req2 = urllib.request.Request(exp_url, headers={"User-Agent": "FNS-Pack-Builder/1.0"})
    with opener.open(req2, timeout=30) as resp2:
        exp_html = resp2.read().decode("utf-8", errors="replace")

    assets: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for rel_href in re.findall(r'href="(/[^"]+/releases/download/[^"]+)"', exp_html):
        name = urllib.parse.unquote(rel_href.rsplit("/", 1)[-1])
        if name in seen:
            continue
        seen.add(name)
        assets.append({
            "name": name,
            "browser_download_url": f"https://github.com{rel_href}",
            "size": None,
            "digest": "",
        })
    return {
        "tag_name": tag,
        "published_at": "",
        "draft": False,
        "prerelease": False,
        "assets": assets,
    }


def fetch_github_release(
    repo: str,
    allow_prerelease: bool,
    token: Optional[str],
    cache_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    opener = build_opener()
    url = f"https://api.github.com/repos/{repo}/releases?per_page=10"
    req = urllib.request.Request(url, headers=http_headers(token))
    rel_cache_file = (
        cache_dir / "_releases" / f"{repo.replace('/', '__')}.json"
        if cache_dir is not None
        else None
    )

    try:
        with opener.open(req, timeout=30) as resp:
            releases = json.loads(resp.read().decode("utf-8"))
        if rel_cache_file is not None:
            rel_cache_file.parent.mkdir(parents=True, exist_ok=True)
            rel_cache_file.write_text(json.dumps(releases), encoding="utf-8")
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            if rel_cache_file is not None and rel_cache_file.is_file():
                print(f"  [WARN] Rate-limit GitHub API para {repo}; usando cache local de metadados.")
                releases = json.loads(rel_cache_file.read_text(encoding="utf-8"))
            else:
                print(f"  [INFO] Rate-limit GitHub API para {repo}; resolvendo release via github.com HTTPS.")
                releases = [fetch_github_release_web_fallback(repo, token)]
                if rel_cache_file is not None:
                    rel_cache_file.parent.mkdir(parents=True, exist_ok=True)
                    rel_cache_file.write_text(json.dumps(releases), encoding="utf-8")
        else:
            raise

    for rel in releases:
        if rel.get("draft"):
            continue
        if rel.get("prerelease") and not allow_prerelease:
            continue
        return rel

    raise RuntimeError(f"Nenhuma release elegível encontrada para {repo} (allow_prerelease={allow_prerelease}).")


def load_locked_releases(manifest_path: Path) -> Dict[str, Dict[str, Any]]:
    """Reconstrói metadados mínimos de release a partir de um manifesto existente (build reproduzível sem API)."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    locked: Dict[str, Dict[str, Any]] = {}
    for comp in manifest.get("components", []):
        assets = []
        for a in comp.get("assets", []):
            entry: Dict[str, Any] = {
                "name": a["name"],
                "browser_download_url": a.get("url", ""),
                "size": a.get("size"),
            }
            if a.get("sha256"):
                entry["digest"] = f"sha256:{a['sha256']}"
            assets.append(entry)
        locked[comp["id"]] = {
            "tag_name": comp["tag"],
            "published_at": comp.get("published_at", ""),
            "draft": False,
            "prerelease": False,
            "assets": assets,
        }
    return locked


def select_asset(release: Dict[str, Any], pattern: str, repo: str) -> Dict[str, Any]:
    rx = re.compile(pattern)
    matches = [a for a in release.get("assets", []) if rx.match(a["name"])]
    if len(matches) == 0:
        available = [a["name"] for a in release.get("assets", [])]
        raise RuntimeError(
            f"Nenhum asset compatível com '{pattern}' em {repo}@{release.get('tag_name')}. "
            f"Disponíveis: {available}"
        )
    if len(matches) > 1:
        names = [a["name"] for a in matches]
        raise RuntimeError(
            f"Asset ambíguo para '{pattern}' em {repo}@{release.get('tag_name')}: {names}"
        )
    return matches[0]


def download_asset(
    asset: Dict[str, Any],
    repo: str,
    tag: str,
    cache_dir: Path,
    token: Optional[str],
) -> Tuple[Path, str]:
    safe_repo = repo.replace("/", "__")
    safe_tag = re.sub(r"[^A-Za-z0-9._-]+", "_", tag)
    dest = cache_dir / safe_repo / safe_tag / asset["name"]
    dest.parent.mkdir(parents=True, exist_ok=True)

    expected_digest = asset.get("digest") or ""
    expected_sha256 = ""
    if expected_digest.lower().startswith("sha256:"):
        expected_sha256 = expected_digest.split(":", 1)[1].strip().lower()

    if dest.is_file():
        expected_size = asset.get("size")
        size_ok = (expected_size is None) or (dest.stat().st_size == expected_size)
        if size_ok and dest.stat().st_size > 0:
            actual_sha = sha256_file(dest)
            if not expected_sha256 or actual_sha == expected_sha256:
                return dest, actual_sha

    url = asset["browser_download_url"]
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        raise RuntimeError(f"URL de download não-HTTPS recusada: {url}")

    opener = build_opener()
    req = urllib.request.Request(url, headers=http_headers(token, accept="application/octet-stream"))
    tmp_path = dest.with_suffix(dest.suffix + ".part")

    h = hashlib.sha256()
    with opener.open(req, timeout=120) as resp, tmp_path.open("wb") as out:
        while True:
            chunk = resp.read(131072)
            if not chunk:
                break
            out.write(chunk)
            h.update(chunk)

    actual_sha = h.hexdigest()
    expected_size = asset.get("size")
    if expected_size is not None and tmp_path.stat().st_size != expected_size:
        tmp_path.unlink(missing_ok=True)
        raise RuntimeError(
            f"Tamanho divergente ao baixar {asset['name']}: esperado {expected_size}, recebido {tmp_path.stat().st_size}"
        )
    if expected_sha256 and actual_sha != expected_sha256:
        tmp_path.unlink(missing_ok=True)
        raise RuntimeError(
            f"SHA-256 divergente para {asset['name']}: esperado {expected_sha256}, obtido {actual_sha}"
        )

    tmp_path.replace(dest)
    return dest, actual_sha


def normalize_zip_relpath(raw_name: str) -> Optional[str]:
    if "\\" in raw_name:
        raw_name = raw_name.replace("\\", "/")
    if raw_name.startswith("/") or re.match(r"^[A-Za-z]:", raw_name):
        raise RuntimeError(f"Caminho absoluto proibido em ZIP upstream: {raw_name}")
    parts = [p for p in raw_name.split("/") if p]
    if any(p in (".", "..") for p in parts):
        raise RuntimeError(f"Path traversal proibido em ZIP upstream: {raw_name}")
    if not parts:
        return None
    return "/".join(parts)


def extract_zip_safely(
    zip_path: Path,
    stage_root: Path,
    dest_prefix: str = "",
    exclude_patterns: Optional[List[str]] = None,
) -> List[str]:
    excludes = [re.compile(p) for p in (exclude_patterns or [])]
    extracted: List[str] = []

    with zipfile.ZipFile(zip_path, "r") as zf:
        for zi in zf.infolist():
            unix_mode = (zi.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(unix_mode):
                raise RuntimeError(f"Symlink proibido em {zip_path.name}: {zi.filename}")

            if zi.is_dir():
                continue

            rel = normalize_zip_relpath(zi.filename)
            if not rel:
                continue

            if any(rx.match(rel) for rx in excludes):
                continue

            target_rel = f"{dest_prefix.strip('/')}/{rel}" if dest_prefix.strip("/") else rel
            out_path = stage_root / target_rel
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(zi, "r") as src, out_path.open("wb") as dst:
                shutil.copyfileobj(src, dst)
            extracted.append(target_rel)

    return extracted


def extract_hekate_zip(zip_path: Path, stage_root: Path, copy_bin_to: List[str]) -> Tuple[List[str], str]:
    extracted: List[str] = []
    hekate_bin_name = ""
    hekate_bin_bytes: Optional[bytes] = None

    with zipfile.ZipFile(zip_path, "r") as zf:
        for zi in zf.infolist():
            if zi.is_dir():
                continue
            rel = normalize_zip_relpath(zi.filename)
            if not rel:
                continue

            if rel.lower().startswith("bootloader/"):
                out_path = stage_root / rel
                out_path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(zi, "r") as src, out_path.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                extracted.append(rel)
            elif re.match(r"^hekate_ctcaer_[\d.]+\.bin$", rel, re.IGNORECASE):
                hekate_bin_name = rel
                hekate_bin_bytes = zf.read(zi)

    if hekate_bin_bytes is None:
        raise RuntimeError(f"Binário principal hekate_ctcaer_*.bin não encontrado em {zip_path.name}")

    for dest_rel in copy_bin_to:
        out_path = stage_root / dest_rel
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(hekate_bin_bytes)
        extracted.append(dest_rel)

    return extracted, hekate_bin_name


def extract_hekate_allowlist(
    zip_path: Path,
    stage_root: Path,
    allowlist_patterns: List[str],
    bin_source: str,
    copy_bin_to: List[str],
) -> Tuple[List[str], str]:
    """
    Extrai EXCLUSIVAMENTE arquivos permitidos de um ZIP contendo Hekate/Nyx PT-BR
    (ex: CNX), bloqueando quaisquer patches, logos, fundos ou arquivos extras.
    """
    allows = [re.compile(p, re.IGNORECASE) for p in allowlist_patterns]
    extracted: List[str] = []
    bin_bytes: Optional[bytes] = None
    bin_source_lower = bin_source.lower().lstrip("/")

    with zipfile.ZipFile(zip_path, "r") as zf:
        for zi in zf.infolist():
            unix_mode = (zi.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(unix_mode):
                raise RuntimeError(f"Symlink proibido em {zip_path.name}: {zi.filename}")
            if zi.is_dir():
                continue
            rel = normalize_zip_relpath(zi.filename)
            if not rel:
                continue

            if rel.lower() == bin_source_lower:
                bin_bytes = zf.read(zi)
                continue

            if any(rx.match(rel) for rx in allows):
                out_path = stage_root / rel
                out_path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(zi, "r") as src, out_path.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                extracted.append(rel)

    if bin_bytes is None:
        raise RuntimeError(f"Binário '{bin_source}' não encontrado em {zip_path.name}")

    for dest_rel in copy_bin_to:
        out_path = stage_root / dest_rel
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(bin_bytes)
        extracted.append(dest_rel)

    return extracted, bin_source


def disable_boot2_flags_for_extracted(extracted_files: List[str], stage_root: Path) -> List[str]:
    removed: List[str] = []
    for rel in extracted_files:
        if re.match(r"^atmosphere/contents/[0-9a-fA-F]{16}/flags/boot2\.flag$", rel):
            p = stage_root / rel
            if p.is_file():
                p.unlink()
                removed.append(rel)
    return removed


def resolve_local_fns_file(comp: Dict[str, Any]) -> Optional[Path]:
    if comp.get("local_fallback"):
        candidate = (ROOT_DIR / comp["local_fallback"]).resolve()
        if candidate.is_file():
            return candidate
    if comp.get("local_fallback_glob"):
        pattern = str((ROOT_DIR / comp["local_fallback_glob"]).resolve())
        matches = sorted(glob.glob(pattern))
        if matches:
            return Path(matches[-1])
    return None


def apply_overlay_sd(overlay_dir: Path, stage_root: Path) -> List[str]:
    copied: List[str] = []
    if not overlay_dir.is_dir():
        return copied
    for path in sorted(overlay_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(overlay_dir).as_posix()
        dst = stage_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dst)
        copied.append(rel)
    return copied


def create_deterministic_zip(stage_root: Path, output_zip: Path) -> str:
    output_zip.parent.mkdir(parents=True, exist_ok=True)
    files = sorted(p for p in stage_root.rglob("*") if p.is_file())

    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fpath in files:
            arcname = fpath.relative_to(stage_root).as_posix()
            zi = zipfile.ZipInfo(filename=arcname, date_time=(2026, 12, 12, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o100644 << 16
            zf.writestr(zi, fpath.read_bytes())

    return sha256_file(output_zip)


def main() -> int:
    parser = argparse.ArgumentParser(description="Construtor oficial do FNS-Pack para Nintendo Switch.")
    parser.add_argument("--config", type=Path, default=ROOT_DIR / "config" / "components.json")
    parser.add_argument("--profile", choices=["completo", "essencial"], default="completo")
    parser.add_argument("--version", type=str, default="", help="Versão do pacote (ex: 1.0.0)")
    parser.add_argument("--out-dir", type=Path, default=ROOT_DIR / "dist")
    parser.add_argument("--cache-dir", type=Path, default=ROOT_DIR / ".cache")
    parser.add_argument("--local-fns", action="store_true", help="Usa builds locais dos apps FNS quando disponíveis")
    parser.add_argument("--keep-staging", action="store_true", help="Mantém a pasta extraída em dist/sd_root/")
    parser.add_argument("--dry-run", action="store_true", help="Apenas resolve releases e exibe plano")
    parser.add_argument("--lock-manifest", type=Path, default=None, help="Reproduz build a partir de um .manifest.json existente (sem consultas à GitHub API)")
    parser.add_argument("--github-token", type=str, default=os.environ.get("GITHUB_TOKEN", ""))
    args = parser.parse_args()

    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    selected_ids = cfg["profiles"][args.profile]
    comp_by_id = {c["id"]: c for c in cfg["components"]}
    token = args.github_token.strip() or None
    locked_map = load_locked_releases(args.lock_manifest) if args.lock_manifest else {}

    print(f"=== {cfg['pack_display_name']} Builder (perfil={args.profile}) ===")
    if args.lock_manifest:
        print(f"Modo reproduzível (lock-manifest): {args.lock_manifest}")
    elif token:
        print("Autenticação GitHub API: ativa (GITHUB_TOKEN)")
    else:
        print("Autenticação GitHub API: anônima (dica: defina GITHUB_TOKEN se atingir rate-limit)")

    resolved_records: List[Dict[str, Any]] = []
    ams_tag = "unknown"
    hekate_tag = "unknown"

    with tempfile.TemporaryDirectory(prefix="fns_pack_stage_") as tmpdir:
        stage_root = Path(tmpdir)

        for cid in selected_ids:
            comp = comp_by_id[cid]
            local_file = resolve_local_fns_file(comp) if args.local_fns else None

            if local_file is not None:
                tag = "local-dev"
                published_at = dt.datetime.fromtimestamp(local_file.stat().st_mtime, tz=dt.timezone.utc).isoformat()
                print(f"  [LOCAL] {comp['name']:24s} -> {local_file.name}")
                asset_entries = []
                if not args.dry_run:
                    spec = comp["assets"][0]
                    action = spec["action"]
                    sha = sha256_file(local_file)
                    if action == "copy_file":
                        dst = stage_root / spec["dest"]
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(local_file, dst)
                        extracted = [spec["dest"]]
                    elif action == "extract_zip":
                        extracted = extract_zip_safely(
                            local_file, stage_root, spec.get("dest", ""), spec.get("exclude_patterns")
                        )
                    else:
                        raise RuntimeError(f"Ação local não suportada: {action}")
                    disabled_flags = []
                    if comp.get("disable_sysmodule_boot2"):
                        disabled_flags = disable_boot2_flags_for_extracted(extracted, stage_root)
                    asset_entries.append({
                        "name": local_file.name,
                        "source": "local",
                        "sha256": sha,
                        "size": local_file.stat().st_size,
                        "disabled_boot2_flags": disabled_flags,
                    })
                resolved_records.append({
                    "id": cid,
                    "name": comp["name"],
                    "category": comp["category"],
                    "repo": comp["repo"],
                    "tag": tag,
                    "published_at": published_at,
                    "sysmodule_enabled_by_default": comp.get("sysmodule_enabled_by_default"),
                    "assets": asset_entries,
                })
                continue

            # Resolve via lock-manifest ou GitHub Releases API
            if cid in locked_map:
                rel = locked_map[cid]
            else:
                rel = fetch_github_release(
                    comp["repo"],
                    comp.get("allow_prerelease", False),
                    token,
                    cache_dir=args.cache_dir,
                )
            tag = rel["tag_name"]
            published_at = rel.get("published_at", "")
            if cid == "atmosphere":
                ams_tag = tag
            elif cid in ("hekate", "hekate-ptbr"):
                hekate_tag = tag

            asset_entries = []
            for spec in comp["assets"]:
                asset = select_asset(rel, spec["pattern"], comp["repo"])
                print(f"  [GH]    {comp['name']:24s} -> {tag:14s} ({asset['name']})")
                if args.dry_run:
                    asset_entries.append({
                        "name": asset["name"],
                        "url": asset["browser_download_url"],
                        "size": asset.get("size", 0),
                    })
                    continue

                dl_path, actual_sha = download_asset(asset, comp["repo"], tag, args.cache_dir, token)
                action = spec["action"]
                extracted: List[str] = []
                extra_meta: Dict[str, Any] = {}

                if action == "copy_file":
                    dst = stage_root / spec["dest"]
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(dl_path, dst)
                    extracted = [spec["dest"]]
                elif action == "extract_zip":
                    extracted = extract_zip_safely(
                        dl_path, stage_root, spec.get("dest", ""), spec.get("exclude_patterns")
                    )
                elif action == "extract_hekate":
                    extracted, hekate_bin_name = extract_hekate_zip(
                        dl_path, stage_root, spec["copy_bin_to"]
                    )
                    extra_meta["hekate_bin"] = hekate_bin_name
                elif action == "extract_hekate_allowlist":
                    extracted, hekate_bin_name = extract_hekate_allowlist(
                        dl_path,
                        stage_root,
                        spec["allowlist_patterns"],
                        spec["bin_source"],
                        spec["copy_bin_to"],
                    )
                    extra_meta["hekate_bin"] = hekate_bin_name
                    extra_meta["allowlist_extracted_count"] = len(extracted)
                else:
                    raise RuntimeError(f"Ação desconhecida em components.json: {action}")

                disabled_flags = []
                if comp.get("disable_sysmodule_boot2"):
                    disabled_flags = disable_boot2_flags_for_extracted(extracted, stage_root)

                asset_entries.append({
                    "name": asset["name"],
                    "url": asset["browser_download_url"],
                    "sha256": actual_sha,
                    "size": dl_path.stat().st_size,
                    "disabled_boot2_flags": disabled_flags,
                    **extra_meta,
                })

            resolved_records.append({
                "id": cid,
                "name": comp["name"],
                "category": comp["category"],
                "repo": comp["repo"],
                "tag": tag,
                "published_at": published_at,
                "sysmodule_enabled_by_default": comp.get("sysmodule_enabled_by_default"),
                "assets": asset_entries,
            })

        if args.dry_run:
            print(f"\n[DRY-RUN] {len(resolved_records)} componentes resolvidos (AMS={ams_tag}, Hekate={hekate_tag}).")
            return 0

        # Aplica overlay FNS Midnight Violet por último (substitui 100% das logos, ícones, fundos e configs)
        overlay_files = apply_overlay_sd(ROOT_DIR / "overlay_sd", stage_root)
        print(f"\nOverlay FNS Midnight Violet aplicado: {len(overlay_files)} arquivos.")

        # Injeta a logo IA 'FNS Pack' nos DOIS slots oficiais de atmosphere/package3:
        # 1) Slot 0x400000..0x7C0000 (full-screen 1280x720 exibido pelo fusee.bin)
        # 2) KIP 'boot' (210x172 em .rodata, substituindo o triângulo branco do Atmosphère exibido pós-Hekate em pkg3= e fusee)
        pkg3_path = stage_root / "atmosphere" / "package3"
        splash_bmp_path = stage_root / "bootloader" / "res" / "bootlogo_fns.bmp"
        boot_kip_bmp_path = ROOT_DIR / "assets" / "boot_kip_fns_210x172.bmp"
        patched_pkg3, splash_sha256 = inject_splash_into_package3(
            pkg3_path.read_bytes(),
            splash_bmp_path.read_bytes(),
        )
        patched_pkg3, boot_kip_splash_sha256 = inject_boot_kip_splash_into_package3(
            patched_pkg3,
            boot_kip_bmp_path.read_bytes(),
        )
        pkg3_path.write_bytes(patched_pkg3)
        print(f"Splash IA 'FNS Pack' injetado em atmosphere/package3 (fusee={splash_sha256[:16]}..., boot_kip={boot_kip_splash_sha256[:16]}...).")

        # Inspeciona PK31 pós-injeção para metadados exatos do manifesto
        pk31_info = inspect_package3_file(pkg3_path)
        if not pk31_info.valid:
            raise RuntimeError(f"Falha na inspeção PK31 de package3: {pk31_info.error_message}")

        clean_ams = re.sub(r"^v", "", ams_tag)
        pack_version = args.version.strip() or f"1.0.0-AMS-{clean_ams}"
        suffix = "" if args.profile == "completo" else f"-{args.profile}"
        zip_name = f"{cfg['pack_name']}-{pack_version}{suffix}.zip"

        manifest: Dict[str, Any] = {
            "schema_version": 1,
            "pack_name": cfg["pack_name"],
            "pack_display_name": cfg["pack_display_name"],
            "pack_version": pack_version,
            "profile": args.profile,
            "author": cfg["author"],
            "brand_theme": cfg["brand_theme"],
            "license": cfg["license"],
            "built_at_utc": dt.datetime.now(tz=dt.timezone.utc).isoformat(),
            "security": {
                "forced_emummc_autoboot": True,
                "exosphere_blank_prodinfo_emummc": True,
                "exosphere_preserve_sysmmc": True,
                "dns_mitm_emummc_and_default": True,
                "includes_90dns_tester": True,
                "clean_opensource_policy": True,
            },
            "visuals": {
                "hekate_language": "pt-BR",
                "hekate_source": "CostelaCNX/CNX (allowlist exclusiva bootloader/sys + update.bin)",
                "ai_boot_splash_injected_in_package3": True,
                "package3_splash_sha256": splash_sha256,
                "boot_kip_splash_replaced_with_ai_logo": True,
                "boot_kip_splash_sha256": boot_kip_splash_sha256,
            },
            "compatibility": {
                "atmosphere_tag": ams_tag,
                "atmosphere_pk31_version": pk31_info.ams_version_str,
                "atmosphere_max_hos": pk31_info.supported_hos_str,
                "hekate_source_tag": hekate_tag,
                "package3_sha256": pk31_info.package3_sha256,
                "embedded_fusee_sha256": pk31_info.embedded_fusee_sha256,
                "fusee_bin_sha256": sha256_file(stage_root / "bootloader" / "payloads" / "fusee.bin"),
                "note_hos_2360": (
                    "O boot automático força a emuMMC via pkg3= (emummcforce=1 + cal0blank=1, HOS <= 23.5.0). "
                    "Para consoles em HOS 23.6.0, utilize 'FNS - CFW Fusee (23.6.0)' no Hekate PT-BR, que exibe "
                    "a logo IA 'FNS Pack' embutida em atmosphere/package3 logo após o Hekate fechar."
                ),
            },
            "components": resolved_records,
        }

        manifest_sd_path = stage_root / "config" / "fns-pack" / "manifest.json"
        manifest_sd_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_sd_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        args.out_dir.mkdir(parents=True, exist_ok=True)
        out_zip = args.out_dir / zip_name
        zip_sha256 = create_deterministic_zip(stage_root, out_zip)

        # Escreve .sha256 e manifesto externo ao lado do .zip
        sha_path = args.out_dir / f"{zip_name}.sha256"
        sha_path.write_text(f"{zip_sha256}  {zip_name}\n", encoding="utf-8")

        manifest["release_artifact"] = {
            "filename": zip_name,
            "size_bytes": out_zip.stat().st_size,
            "sha256": zip_sha256,
        }
        ext_manifest_path = args.out_dir / f"{out_zip.stem}.manifest.json"
        ext_manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        if args.keep_staging:
            sd_out = args.out_dir / "sd_root"
            if sd_out.exists():
                shutil.rmtree(sd_out)
            shutil.copytree(stage_root, sd_out)
            print(f"Pasta pronta para microSD exportada em: {sd_out}")

    print(f"\nPacote gerado: {out_zip} ({out_zip.stat().st_size / 1048576:.2f} MB)")
    print(f"SHA-256:       {zip_sha256}")

    # Auditoria obrigatória pós-build
    print()
    report = verify_zip_pack(out_zip)
    for msg in report.info:
        print(f"  [INFO] {msg}")
    for msg in report.warnings:
        print(f"  [WARN] {msg}")
    for msg in report.errors:
        print(f"  [ERRO] {msg}")

    if not report.ok:
        print(f"\nERRO: Auditoria falhou com {len(report.errors)} erro(s)!", file=sys.stderr)
        return 1

    print("\nSUCESSO: FNS-Pack construído e 100% aprovado na auditoria!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

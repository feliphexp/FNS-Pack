#!/usr/bin/env python3
"""
FNS-Pack - Auditor de Integridade, Segurança e Compatibilidade FAT32/Hekate/Atmosphère.

Valida um arquivo .zip gerado pelo FNS-Pack:
  1. Higiene estrita de ZIP (sem traversal, sem caminhos absolutos, sem symlinks,
     sem duplicatas e sem colisões case-insensitive em FAT32).
  2. Proteção de dados do usuário (bloqueia inclusão de emuMMC/, Nintendo/, JKSV/, etc.).
  3. Política limpa open-source (bloqueia patches de assinatura/DRM, chaves proprietárias, etc.).
  4. Consistência PK31/FSS0 entre atmosphere/package3 e bootloader/payloads/fusee.bin.
  5. Identidade entre payload.bin, bootloader/update.bin e atmosphere/reboot_payload.bin.
  6. Conformidade de todos os bitmaps 32-bit BGRA (bootlogo 720x1280, background 1280x720, ícones 192x192).
  7. Referências de bootloader/hekate_ipl.ini (pkg3=, payload=, logopath=, icon= existem no pacote).
  8. Auditoria de sysmodules e política de memória para HOS 23.x.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import struct
import sys
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from pk31_verify import (  # noqa: E402
    Package3Info,
    verify_package3_boot_kip_splash,
    verify_package3_fusee_pair,
    verify_package3_splash,
)

# Caminhos de usuário que NUNCA podem estar dentro de um pacote CFW distribuível
PROTECTED_USER_PREFIXES = (
    "emummc/",
    "nintendo/",
    "jksv/",
    "config/fns-updater/",
    "_fns_backup_cfw/",
    "switch/prod.keys",
    "switch/title.keys",
)

# Artefatos proibidos (chaves proprietárias, patches de assinatura/DRM, ferramentas de pirataria)
FORBIDDEN_PATH_PATTERNS = (
    re.compile(r"(^|/)prod\.keys$", re.IGNORECASE),
    re.compile(r"(^|/)title\.keys$", re.IGNORECASE),
    re.compile(r"(^|/)atmosphere/exefs_patches/es_patches/", re.IGNORECASE),
    re.compile(r"(^|/)atmosphere/kip_patches/loader_patches/", re.IGNORECASE),
    re.compile(r"(^|/)atmosphere/contents/420000000000000b/", re.IGNORECASE),  # sys-patch
    re.compile(r"(^|/)bootloader/patches\.ini$", re.IGNORECASE),
    re.compile(r"(^|/)sigpatch", re.IGNORECASE),
    re.compile(r"(^|/)sys-patch", re.IGNORECASE),
    re.compile(r"(^|/)tinfoil", re.IGNORECASE),
)

REQUIRED_FILES = (
    "atmosphere/package3",
    "atmosphere/stratosphere.romfs",
    "atmosphere/reboot_payload.bin",
    "atmosphere/hosts/emummc.txt",
    "atmosphere/hosts/default.txt",
    "atmosphere/config/system_settings.ini",
    "atmosphere/config/override_config.ini",
    "atmosphere/contents/0100000000001000/exefs.nsp",
    "exosphere.ini",
    "hbmenu.nro",
    "payload.bin",
    "bootloader/update.bin",
    "bootloader/hekate_ipl.ini",
    "bootloader/ini/fns_android.ini",
    "bootloader/ini/fns_avancado.ini",
    "bootloader/ini/fns_lakka.ini",
    "bootloader/ini/fns_linux.ini",
    "bootloader/nyx.ini",
    "bootloader/bootlogo.bmp",
    "bootloader/payloads/fusee.bin",
    "bootloader/payloads/TegraExplorer.bin",
    "bootloader/sys/nyx.bin",
    "bootloader/sys/emummc.kipm",
    "bootloader/res/background.bmp",
    "bootloader/res/bootlogo_fns.bmp",
    "switch/FNS-Updater/FNS-Updater.nro",
    "switch/CardsNX/bin/cardsnx.nro",
    "switch/NXToggle/NXToggle.nro",
    "switch/90DNS-Tester/Switch_90DNS_tester.nro",
    "config/fns-pack/manifest.json",
)


@dataclass
class AuditReport:
    ok: bool = True
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    info: List[str] = field(default_factory=list)
    pk31: Optional[Package3Info] = None
    active_sysmodules: List[str] = field(default_factory=list)
    inactive_sysmodules: List[str] = field(default_factory=list)

    def fail(self, msg: str) -> None:
        self.ok = False
        self.errors.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)

    def note(self, msg: str) -> None:
        self.info.append(msg)


def validate_bmp32_bytes(rel_path: str, data: bytes) -> Tuple[bool, str]:
    if len(data) < 54:
        return False, f"{rel_path}: arquivo menor que cabeçalho BMP (54 bytes)."
    if data[0:2] != b"BM":
        return False, f"{rel_path}: assinatura mágica não é 'BM'."

    file_size, _, _, data_offset = struct.unpack_from("<IHHI", data, 2)
    dib_size, width, height, planes, bpp, compression = struct.unpack_from("<IiiHHI", data, 14)

    if bpp != 32:
        return False, f"{rel_path}: profundidade inválida ({bpp}-bit); Hekate/Nyx exige 32-bit ARGB."
    if compression != 0:
        return False, f"{rel_path}: compressão BMP ({compression}) não é BI_RGB (0)."
    if planes != 1 or dib_size < 40:
        return False, f"{rel_path}: cabeçalho DIB inválido (dib_size={dib_size}, planes={planes})."
    if file_size > len(data) or data_offset >= len(data):
        return False, f"{rel_path}: tamanhos inconsistentes no cabeçalho BMP."

    abs_h = abs(height)
    lower = rel_path.lower()
    if lower.endswith("bootlogo.bmp") or lower.endswith("bootlogo_fns.bmp"):
        if width > 720 or abs_h > 1280:
            return False, f"{rel_path}: bootlogo ({width}x{abs_h}) excede limite do Hekate (720x1280)."
        if (file_size - data_offset) >= 4 * 1024 * 1024:
            return False, f"{rel_path}: payload do bootlogo excede 4 MB (SZ_4M)."
    elif lower.endswith("background.bmp"):
        if (width, abs_h) != (1280, 720):
            return False, f"{rel_path}: background Nyx deve ser 1280x720 (encontrado {width}x{abs_h})."
    elif "/icon_" in lower:
        if width > 192 or abs_h > 192:
            return False, f"{rel_path}: ícone Nyx ({width}x{abs_h}) excede 192x192."

    return True, f"{rel_path}: 32-bit BGRA OK ({width}x{abs_h}, {len(data):,} bytes)"


def inspect_sysmodules(file_map_lower: Dict[str, str], zf: zipfile.ZipFile) -> Tuple[List[str], List[str]]:
    titles: Set[str] = set()
    for rel_lower in file_map_lower:
        m = re.match(r"^atmosphere/contents/([0-9a-f]{16})/exefs\.nsp$", rel_lower)
        if m:
            titles.add(m.group(1).upper())

    active: List[str] = []
    inactive: List[str] = []
    for tid in sorted(titles):
        # 0100000000001000 é o qlaunch (CardsNX Home Menu), não um sysmodule em background
        if tid == "0100000000001000":
            continue
        name = tid
        toolbox_key = f"atmosphere/contents/{tid.lower()}/toolbox.json"
        if toolbox_key in file_map_lower:
            try:
                meta = json.loads(zf.read(file_map_lower[toolbox_key]).decode("utf-8", errors="replace"))
                if meta.get("name"):
                    name = f"{meta['name']} ({tid})"
            except Exception:
                pass
        boot2_key = f"atmosphere/contents/{tid.lower()}/flags/boot2.flag"
        if boot2_key in file_map_lower:
            active.append(name)
        else:
            inactive.append(name)
    return active, inactive


def verify_zip_pack(zip_path: Path) -> AuditReport:
    report = AuditReport()
    if not zip_path.is_file():
        report.fail(f"Arquivo ZIP não encontrado: {zip_path}")
        return report

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if not infos:
            report.fail("Arquivo ZIP está vazio.")
            return report

        seen_exact: Set[str] = set()
        seen_lower: Dict[str, str] = {}
        file_map_lower: Dict[str, str] = {}

        # 1. Higiene de ZIP, FAT32 e política limpa
        for zi in infos:
            raw_name = zi.filename
            if "\\" in raw_name:
                report.fail(f"Entrada ZIP usa barra invertida (incompatível POSIX): {raw_name}")
                continue
            if raw_name.startswith("/") or re.match(r"^[A-Za-z]:", raw_name):
                report.fail(f"Entrada ZIP com caminho absoluto proibida: {raw_name}")
                continue
            parts = [p for p in raw_name.split("/") if p]
            if any(p in (".", "..") for p in parts):
                report.fail(f"Path traversal detectado no ZIP: {raw_name}")
                continue

            # Detecta symlink via external_attr POSIX
            unix_mode = (zi.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(unix_mode):
                report.fail(f"Symlink proibido no ZIP: {raw_name}")
                continue

            norm = "/".join(parts) + ("/" if raw_name.endswith("/") else "")
            if not norm:
                continue

            if norm in seen_exact:
                report.fail(f"Entrada duplicada no ZIP: {norm}")
                continue
            seen_exact.add(norm)

            norm_lower = norm.lower().rstrip("/")
            if not norm.endswith("/"):
                if norm_lower in seen_lower and seen_lower[norm_lower] != norm:
                    report.fail(
                        f"Colisão case-insensitive em FAT32: '{seen_lower[norm_lower]}' vs '{norm}'"
                    )
                seen_lower[norm_lower] = norm
                file_map_lower[norm_lower] = raw_name

            for prefix in PROTECTED_USER_PREFIXES:
                if norm_lower == prefix.rstrip("/") or norm_lower.startswith(prefix):
                    report.fail(f"Caminho protegido de usuário presente no pacote: {norm}")

            for pat in FORBIDDEN_PATH_PATTERNS:
                if pat.search(norm):
                    report.fail(f"Artefato proibido pela política open-source do pacote: {norm}")

        # 2. Arquivos obrigatórios
        for req in REQUIRED_FILES:
            if req.lower() not in file_map_lower:
                report.fail(f"Arquivo obrigatório ausente no pacote: {req}")

        # 3. Verificação PK31/FSS0 + par package3/fusee.bin + splash IA embutido
        if "atmosphere/package3" in file_map_lower and "bootloader/payloads/fusee.bin" in file_map_lower:
            pkg3_bytes = zf.read(file_map_lower["atmosphere/package3"])
            fusee_bytes = zf.read(file_map_lower["bootloader/payloads/fusee.bin"])
            ok_pair, pk31_info, fusee_sha, msg = verify_package3_fusee_pair(pkg3_bytes, fusee_bytes)
            report.pk31 = pk31_info
            if ok_pair:
                report.note(f"PK31/fusee: {msg}")
            else:
                report.fail(f"PK31/fusee: {msg}")

            if "bootloader/res/bootlogo_fns.bmp" in file_map_lower:
                ok_sp, sp_msg = verify_package3_splash(
                    pkg3_bytes, zf.read(file_map_lower["bootloader/res/bootlogo_fns.bmp"])
                )
                if ok_sp:
                    report.note(sp_msg)
                else:
                    report.fail(sp_msg)

            boot_kip_bmp = SCRIPT_DIR.parent / "assets" / "boot_kip_fns_210x172.bmp"
            if boot_kip_bmp.is_file():
                ok_bk, bk_msg = verify_package3_boot_kip_splash(pkg3_bytes, boot_kip_bmp.read_bytes())
                if ok_bk:
                    report.note(bk_msg)
                else:
                    report.fail(bk_msg)

        # 4. Identidade de payload.bin == bootloader/update.bin == atmosphere/reboot_payload.bin + Hekate PT-BR limpo
        hekate_copies = ["payload.bin", "bootloader/update.bin", "atmosphere/reboot_payload.bin"]
        hashes: Dict[str, str] = {}
        for k in hekate_copies:
            if k in file_map_lower:
                hashes[k] = hashlib.sha256(zf.read(file_map_lower[k])).hexdigest()
        if len(set(hashes.values())) > 1:
            report.fail(f"Divergência entre cópias do Hekate ({hekate_copies}): {hashes}")
        elif hashes:
            sample_h = next(iter(hashes.values()))
            report.note(f"Hekate binários sincronizados (payload/update/reboot_payload): sha256={sample_h[:16]}...")

        if "bootloader/sys/nyx.bin" in file_map_lower:
            nyx_data = zf.read(file_map_lower["bootloader/sys/nyx.bin"])
            if b"Iniciar" in nyx_data and b"Ferramentas" in nyx_data:
                report.note("Hekate/Nyx PT-BR confirmado (menus em Português detectados em nyx.bin).")
            else:
                report.warn("nyx.bin não apresenta strings PT-BR esperadas ('Iniciar'/'Ferramentas').")
            if re.search(rb"costela|\bcnx\b", nyx_data, re.IGNORECASE):
                report.warn("nyx.bin contém strings residuais de marca externa.")

        # 5. Validação de hekate_ipl.ini e bootloader/ini/*.ini (referências + boot forçado emuMMC + sem nosigchk)
        ini_keys = [
            k for k in sorted(file_map_lower)
            if k == "bootloader/hekate_ipl.ini" or (k.startswith("bootloader/ini/") and k.endswith(".ini"))
        ]
        for ini_key in ini_keys:
            ipl_text = zf.read(file_map_lower[ini_key]).decode("utf-8", errors="replace")
            if "nosigchk" in ipl_text.lower():
                report.fail(f"{ini_key} contém referência proibida 'nosigchk'.")
            if ini_key == "bootloader/hekate_ipl.ini":
                if not re.search(r"^\s*autoboot\s*=\s*1\s*$", ipl_text, re.MULTILINE):
                    report.fail("bootloader/hekate_ipl.ini não força autoboot=1 na entrada principal (emuMMC).")
                if not re.search(r"^\s*emummcforce\s*=\s*1\s*$", ipl_text, re.MULTILINE):
                    report.fail("bootloader/hekate_ipl.ini não define emummcforce=1.")
                if not re.search(r"^\s*cal0blank\s*=\s*1\s*$", ipl_text, re.MULTILINE):
                    report.fail("bootloader/hekate_ipl.ini não define cal0blank=1.")
            for lineno, line in enumerate(ipl_text.splitlines(), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith(";") or stripped.startswith("#"):
                    continue
                m = re.match(r"^(pkg3|fss0|payload|logopath|icon)\s*=\s*(.+)$", stripped, re.IGNORECASE)
                if m:
                    key, target = m.group(1).lower(), m.group(2).strip().lstrip("/").replace("\\", "/")
                    if target.lower() not in file_map_lower:
                        report.fail(
                            f"{ini_key}:{lineno}: {key}={target} aponta para arquivo inexistente no pacote."
                        )

        # 6. Validação de exosphere.ini, emummc.txt e default.txt (proteção anti-ban)
        if "exosphere.ini" in file_map_lower:
            exo_text = zf.read(file_map_lower["exosphere.ini"]).decode("utf-8", errors="replace")
            if "blank_prodinfo_emummc=1" not in exo_text:
                report.fail("exosphere.ini não define blank_prodinfo_emummc=1.")
            if "blank_prodinfo_sysmmc=0" not in exo_text:
                report.warn("exosphere.ini não preserva blank_prodinfo_sysmmc=0.")
        for host_file in ("atmosphere/hosts/emummc.txt", "atmosphere/hosts/default.txt"):
            if host_file in file_map_lower:
                hosts_text = zf.read(file_map_lower[host_file]).decode("utf-8", errors="replace")
                if "*nintendo.*" not in hosts_text:
                    report.fail(f"{host_file} não contém bloqueio principal *nintendo.*.")

        # 7. Validação de todos os bitmaps .bmp dentro de bootloader/
        bmp_count = 0
        for rel_lower, orig_name in sorted(file_map_lower.items()):
            if rel_lower.startswith("bootloader/") and rel_lower.endswith(".bmp"):
                bmp_count += 1
                ok_bmp, bmp_msg = validate_bmp32_bytes(orig_name, zf.read(orig_name))
                if not ok_bmp:
                    report.fail(bmp_msg)
        if bmp_count:
            report.note(f"Bitmaps Hekate/Nyx validados: {bmp_count} arquivos (todos 32-bit BGRA BI_RGB).")

        # 8. Auditoria de sysmodules (orçamento de RAM HOS 23.x)
        active_sys, inactive_sys = inspect_sysmodules(file_map_lower, zf)
        report.active_sysmodules = active_sys
        report.inactive_sysmodules = inactive_sys
        report.note(f"Sysmodules ativos no boot ({len(active_sys)}): {', '.join(active_sys) or 'nenhum'}")
        report.note(f"Sysmodules prontos/desativados ({len(inactive_sys)}): {', '.join(inactive_sys) or 'nenhum'}")
        if len(active_sys) > 3:
            report.warn(
                f"Existem {len(active_sys)} sysmodules ativos no boot; no HOS 23.x recomenda-se manter no máximo 2-3 ativos para evitar falta de memória."
            )

        # 9. Manifesto interno JSON válido
        if "config/fns-pack/manifest.json" in file_map_lower:
            try:
                manifest = json.loads(zf.read(file_map_lower["config/fns-pack/manifest.json"]).decode("utf-8"))
                report.note(
                    f"Manifesto: {manifest.get('pack_name')} v{manifest.get('pack_version')} "
                    f"(perfil={manifest.get('profile')}, componentes={len(manifest.get('components', []))})"
                )
            except Exception as exc:
                report.fail(f"config/fns-pack/manifest.json inválido: {exc}")

        report.note(f"Total de arquivos no ZIP: {len(file_map_lower)}")

    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Audita a integridade e segurança de um FNS-Pack .zip.")
    parser.add_argument("zip_path", type=Path, help="Caminho para o arquivo FNS-Pack-*.zip")
    args = parser.parse_args()

    report = verify_zip_pack(args.zip_path)
    print(f"=== Auditoria FNS-Pack: {args.zip_path.name} ===")
    for msg in report.info:
        print(f"  [INFO] {msg}")
    for msg in report.warnings:
        print(f"  [WARN] {msg}")
    for msg in report.errors:
        print(f"  [ERRO] {msg}")

    if report.ok:
        print("RESULTADO: APROVADO (0 erros)")
        return 0
    print(f"RESULTADO: REPROVADO ({len(report.errors)} erro(s))")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

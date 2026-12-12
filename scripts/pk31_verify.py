#!/usr/bin/env python3
"""
FNS-Pack - Parser e Verificador Binário PK31 / FSS0 (Atmosphère package3 + fusee.bin).

Compatível com a mesma especificação binária implementada em
FNS-Updater/source/package3_verify.cpp:
  - Valida cabeçalho PK31 (0x20 bytes) e offset FSS0
  - Valida cabeçalho FSS0 (0x20 bytes), versões AMS/HOS suportadas e tabela de componentes
  - Extrai e calcula o SHA-256 do componente 'fusee' embutido dentro de package3
  - Compara byte-a-byte (via SHA-256) o 'fusee' embutido contra bootloader/payloads/fusee.bin
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional


@dataclass
class Fss0Component:
    name: str
    offset: int
    size: int
    comp_type: int
    flags: int
    sha256: Optional[str] = None


@dataclass
class Package3Info:
    valid: bool = False
    error_code: str = ""
    error_message: str = ""
    file_size: int = 0
    package3_sha256: str = ""
    fss0_offset: int = 0
    total_size: int = 0
    content_header_offset: int = 0
    num_content_headers: int = 0
    supported_hos_raw: int = 0
    ams_version_raw: int = 0
    supported_hos_str: str = ""
    ams_version_str: str = ""
    has_embedded_fusee: bool = False
    embedded_fusee_offset: int = 0
    embedded_fusee_size: int = 0
    embedded_fusee_sha256: str = ""
    components: List[Fss0Component] = field(default_factory=list)


def format_packed_version(packed: int) -> str:
    maj = (packed >> 24) & 0xFF
    minor = (packed >> 16) & 0xFF
    micro = (packed >> 8) & 0xFF
    return f"{maj}.{minor}.{micro}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_package3_bytes(data: bytes) -> Package3Info:
    info = Package3Info()
    info.file_size = len(data)
    info.package3_sha256 = sha256_bytes(data)

    if info.file_size < 0x60:
        info.error_code = "PACKAGE3_TOO_SMALL"
        info.error_message = "package3 truncado ou menor que o cabeçalho mínimo PK31/FSS0 (0x60 bytes)."
        return info

    # 1. Cabeçalho PK31 (0x20 bytes)
    if data[0:4] != b"PK31":
        info.error_code = "INVALID_PK31_MAGIC"
        info.error_message = "Assinatura PK31 inválida em package3."
        return info

    (fss0_offset,) = struct.unpack_from("<I", data, 0x04)
    if fss0_offset < 0x20 or fss0_offset + 0x20 > info.file_size:
        info.error_code = "INVALID_FSS0_OFFSET"
        info.error_message = f"Offset FSS0 ({fss0_offset:#x}) fora dos limites de package3."
        return info
    info.fss0_offset = fss0_offset

    # 2. Cabeçalho FSS0 (0x20 bytes)
    if data[fss0_offset : fss0_offset + 4] != b"FSS0":
        info.error_code = "INVALID_FSS0_MAGIC"
        info.error_message = "Assinatura FSS0 inválida em package3."
        return info

    total_size = struct.unpack_from("<I", data, fss0_offset + 0x04)[0]
    content_header_offset = struct.unpack_from("<I", data, fss0_offset + 0x0C)[0]
    num_content_headers = struct.unpack_from("<I", data, fss0_offset + 0x10)[0]
    supported_hos_raw = struct.unpack_from("<I", data, fss0_offset + 0x14)[0]
    ams_version_raw = struct.unpack_from("<I", data, fss0_offset + 0x18)[0]

    if total_size < fss0_offset + 0x20 or total_size > info.file_size:
        info.error_code = "INVALID_FSS0_SIZE"
        info.error_message = f"Tamanho total FSS0 ({total_size}) fora dos limites de package3 ({info.file_size})."
        return info

    if num_content_headers == 0 or num_content_headers > 64:
        info.error_code = "INVALID_FSS0_COUNT"
        info.error_message = f"Número de componentes FSS0 inválido ({num_content_headers})."
        return info

    table_bytes = num_content_headers * 0x20
    if (
        content_header_offset < fss0_offset + 0x20
        or content_header_offset + table_bytes > total_size
        or content_header_offset + table_bytes > info.file_size
    ):
        info.error_code = "INVALID_FSS0_TABLE"
        info.error_message = "Tabela de componentes FSS0 excede os limites de package3."
        return info

    info.total_size = total_size
    info.content_header_offset = content_header_offset
    info.num_content_headers = num_content_headers
    info.supported_hos_raw = supported_hos_raw
    info.ams_version_raw = ams_version_raw
    info.supported_hos_str = format_packed_version(supported_hos_raw)
    info.ams_version_str = format_packed_version(ams_version_raw)

    # 3. Tabela de componentes (0x20 bytes cada)
    for idx in range(num_content_headers):
        ent_off = content_header_offset + idx * 0x20
        c_off, c_size = struct.unpack_from("<II", data, ent_off)
        c_type = data[ent_off + 0x08]
        c_flags = data[ent_off + 0x09]
        raw_name = data[ent_off + 0x10 : ent_off + 0x20]
        comp_name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")

        if c_off > total_size or c_size > total_size - c_off or c_off + c_size > info.file_size:
            info.error_code = "INVALID_COMPONENT_BOUNDS"
            info.error_message = f"Componente FSS0 #{idx} ({comp_name}) fora dos limites."
            return info

        comp = Fss0Component(
            name=comp_name,
            offset=c_off,
            size=c_size,
            comp_type=c_type,
            flags=c_flags,
        )

        if comp_name.lower() == "fusee":
            if c_size == 0:
                info.error_code = "EMPTY_EMBEDDED_FUSEE"
                info.error_message = "Componente embutido 'fusee' tem tamanho zero."
                return info
            comp.sha256 = sha256_bytes(data[c_off : c_off + c_size])
            info.has_embedded_fusee = True
            info.embedded_fusee_offset = c_off
            info.embedded_fusee_size = c_size
            info.embedded_fusee_sha256 = comp.sha256

        info.components.append(comp)

    if not info.has_embedded_fusee:
        info.error_code = "MISSING_EMBEDDED_FUSEE"
        info.error_message = "Componente 'fusee' não encontrado dentro de package3."
        return info

    info.valid = True
    return info


def inspect_package3_file(path: Path) -> Package3Info:
    if not path.is_file():
        return Package3Info(
            valid=False,
            error_code="PACKAGE3_MISSING",
            error_message=f"Arquivo package3 não encontrado: {path}",
        )
    return inspect_package3_bytes(path.read_bytes())


def verify_package3_fusee_pair(package3_bytes: bytes, fusee_bytes: bytes) -> tuple[bool, Package3Info, str, str]:
    """
    Valida package3 e confere se o SHA-256 de fusee.bin coincide exatamente com o
    componente 'fusee' embutido dentro de package3.
    """
    info = inspect_package3_bytes(package3_bytes)
    fusee_sha = sha256_bytes(fusee_bytes)
    if not info.valid:
        return False, info, fusee_sha, info.error_message

    if len(fusee_bytes) != info.embedded_fusee_size or fusee_sha != info.embedded_fusee_sha256:
        msg = (
            f"Divergência entre fusee.bin ({len(fusee_bytes)} B, sha256={fusee_sha[:16]}...) "
            f"e o fusee embutido em package3 ({info.embedded_fusee_size} B, "
            f"sha256={info.embedded_fusee_sha256[:16]}...)."
        )
        return False, info, fusee_sha, msg

    return True, info, fusee_sha, (
        f"OK: AMS {info.ams_version_str} (HOS <= {info.supported_hos_str}), "
        f"fusee.bin == package3/fusee ({fusee_sha[:16]}...)"
    )


SPLASH_OFFSET = 0x400000
SPLASH_SIZE = 0x3C0000  # 1280 * 768 * 4
SPLASH_END = SPLASH_OFFSET + SPLASH_SIZE  # 0x7C0000
PACKAGE3_EXPECTED_SIZE = 0x800000
SPLASH_WIDTH_PORTRAIT = 720
SPLASH_HEIGHT_PORTRAIT = 1280
SPLASH_STRIDE = 768


def bmp32_portrait_to_atmosphere_splash(bmp_bytes: bytes) -> bytes:
    """
    Converte um BMP 32-bit BGRA 720x1280 (BI_RGB) para o buffer de splash oficial
    do Atmosphère (0x3C0000 bytes, stride 768, top-to-bottom BGRA) em Python puro,
    produzindo saída idêntica ao utilities/insert_splash_screen.py oficial.
    """
    if len(bmp_bytes) < 54 or bmp_bytes[0:2] != b"BM":
        raise ValueError("Arquivo BMP inválido para splash do Atmosphère.")
    file_size, _, _, data_offset = struct.unpack_from("<IHHI", bmp_bytes, 2)
    dib_size, width, height, planes, bpp, compression = struct.unpack_from("<IiiHHI", bmp_bytes, 14)

    if bpp != 32 or compression != 0 or planes != 1 or dib_size < 40:
        raise ValueError(f"BMP deve ser 32-bit BGRA BI_RGB (bpp={bpp}, comp={compression}).")

    bottom_up = height > 0
    abs_h = abs(height)
    if (width, abs_h) != (SPLASH_WIDTH_PORTRAIT, SPLASH_HEIGHT_PORTRAIT):
        raise ValueError(
            f"Splash BMP deve ser 720x1280 (rotacionado 90° CCW), encontrado {width}x{abs_h}."
        )

    row_bytes = SPLASH_WIDTH_PORTRAIT * 4
    pad_bytes = b"\x00" * ((SPLASH_STRIDE - SPLASH_WIDTH_PORTRAIT) * 4)
    needed_end = data_offset + row_bytes * SPLASH_HEIGHT_PORTRAIT
    if needed_end > len(bmp_bytes) or file_size > len(bmp_bytes):
        raise ValueError("Dados de pixel truncados no BMP de splash.")

    out = bytearray(SPLASH_SIZE)
    stride_bytes = SPLASH_STRIDE * 4
    for row in range(SPLASH_HEIGHT_PORTRAIT):
        bmp_row = (SPLASH_HEIGHT_PORTRAIT - 1 - row) if bottom_up else row
        src_start = data_offset + bmp_row * row_bytes
        dst_start = row * stride_bytes
        out[dst_start : dst_start + row_bytes] = bmp_bytes[src_start : src_start + row_bytes]
        out[dst_start + row_bytes : dst_start + stride_bytes] = pad_bytes

    if len(out) != SPLASH_SIZE:
        raise AssertionError(f"Tamanho inesperado de splash: {len(out):#x}")
    return bytes(out)


def inject_splash_into_package3(package3_bytes: bytes, bmp_bytes: bytes) -> tuple[bytes, str]:
    """
    Injeta o splash screen oficial (0x400000..0x7C0000) em atmosphere/package3,
    verificando antes que nenhum componente FSS0 (incluindo fusee) sobrepõe essa faixa.
    """
    info = inspect_package3_bytes(package3_bytes)
    if not info.valid:
        raise ValueError(f"package3 inválido antes da injeção de splash: {info.error_message}")
    if len(package3_bytes) != PACKAGE3_EXPECTED_SIZE:
        raise ValueError(
            f"package3 deve ter exatamente {PACKAGE3_EXPECTED_SIZE:#x} bytes (encontrado {len(package3_bytes):#x})."
        )

    for comp in info.components:
        comp_end = comp.offset + comp.size
        if comp.offset < SPLASH_END and comp_end > SPLASH_OFFSET:
            raise ValueError(
                f"Componente FSS0 '{comp.name}' ({comp.offset:#x}..{comp_end:#x}) "
                f"sobrepõe a região de splash ({SPLASH_OFFSET:#x}..{SPLASH_END:#x})."
            )

    splash_bin = bmp32_portrait_to_atmosphere_splash(bmp_bytes)
    patched = package3_bytes[:SPLASH_OFFSET] + splash_bin + package3_bytes[SPLASH_END:]

    # Verificação imediata pós-injeção: PK31/FSS0 e fusee permanecem 100% intactos
    after = inspect_package3_bytes(patched)
    if not after.valid or after.embedded_fusee_sha256 != info.embedded_fusee_sha256:
        raise RuntimeError("Injeção de splash corrompeu cabeçalho PK31 ou componente fusee!")

    return patched, sha256_bytes(splash_bin)


def verify_package3_splash(package3_bytes: bytes, bmp_bytes: bytes) -> tuple[bool, str]:
    """Confere se o slot de splash de package3 (0x400000..0x7C0000) coincide byte-a-byte com o BMP esperado."""
    if len(package3_bytes) != PACKAGE3_EXPECTED_SIZE:
        return False, f"package3 com tamanho inesperado ({len(package3_bytes):#x})."
    expected_bin = bmp32_portrait_to_atmosphere_splash(bmp_bytes)
    actual_bin = package3_bytes[SPLASH_OFFSET:SPLASH_END]
    exp_sha = sha256_bytes(expected_bin)
    act_sha = sha256_bytes(actual_bin)
    if act_sha != exp_sha:
        return False, f"Splash embutido em package3 diverge de bootlogo_fns.bmp ({act_sha[:16]} != {exp_sha[:16]})."
    return True, f"Splash IA 'FNS Pack' embutido em package3 (0x400000..0x7C0000) verificado (sha256={act_sha[:16]}...)"


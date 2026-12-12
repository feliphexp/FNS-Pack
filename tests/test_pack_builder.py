#!/usr/bin/env python3
"""Suíte de testes automatizados do FNS-Pack (PK31, BMP32, segurança ZIP e configs)."""

from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from pk31_verify import (  # noqa: E402
    PACKAGE3_EXPECTED_SIZE,
    inject_splash_into_package3,
    inspect_package3_bytes,
    verify_package3_fusee_pair,
    verify_package3_splash,
)
from verify_pack import validate_bmp32_bytes, verify_zip_pack  # noqa: E402


def build_synthetic_package3(
    ams_ver: tuple[int, int, int] = (1, 12, 3),
    hos_ver: tuple[int, int, int] = (23, 6, 0),
    fusee_payload: bytes = b"SYNTHETIC_FUSEE_PAYLOAD_V1123" * 64,
) -> bytes:
    """Monta um binário PK31/FSS0 sintético válido para testes unitários."""
    fss0_offset = 0x20
    content_header_offset = 0x40
    num_headers = 2
    data_start = content_header_offset + num_headers * 0x20

    exosphere_blob = b"EXOSPHERE_BLOB" * 16
    fusee_offset = data_start + len(exosphere_blob)
    total_size = fusee_offset + len(fusee_payload)

    def pack_ver(v: tuple[int, int, int]) -> int:
        return (v[0] << 24) | (v[1] << 16) | (v[2] << 8)

    pk31 = bytearray(0x20)
    pk31[0:4] = b"PK31"
    struct.pack_into("<I", pk31, 0x04, fss0_offset)

    fss0 = bytearray(0x20)
    fss0[0:4] = b"FSS0"
    struct.pack_into("<I", fss0, 0x04, total_size)
    struct.pack_into("<I", fss0, 0x0C, content_header_offset)
    struct.pack_into("<I", fss0, 0x10, num_headers)
    struct.pack_into("<I", fss0, 0x14, pack_ver(hos_ver))
    struct.pack_into("<I", fss0, 0x18, pack_ver(ams_ver))

    table = bytearray(num_headers * 0x20)
    # Componente 0: exosphere
    struct.pack_into("<IIBB", table, 0, data_start, len(exosphere_blob), 1, 0)
    table[0x10 : 0x10 + 9] = b"exosphere"
    # Componente 1: fusee
    struct.pack_into("<IIBB", table, 0x20, fusee_offset, len(fusee_payload), 2, 0)
    table[0x30 : 0x30 + 5] = b"fusee"

    return bytes(pk31 + fss0 + table + exosphere_blob + fusee_payload)


def make_minimal_bmp32(width: int, height: int, bpp: int = 32, compression: int = 0) -> bytes:
    row_size = width * (bpp // 8)
    img_size = row_size * abs(height)
    file_size = 54 + img_size
    hdr = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, 54)
    dib = struct.pack("<IiiHHIIIIII", 40, width, height, 1, bpp, compression, img_size, 2835, 2835, 0, 0)
    return hdr + dib + (b"\x00" * img_size)


class TestPk31Verifier(unittest.TestCase):
    def test_valid_pair(self) -> None:
        fusee = b"FUSEE_1123_BIN" * 128
        pkg3 = build_synthetic_package3((1, 12, 3), (23, 6, 0), fusee)
        ok, info, _, msg = verify_package3_fusee_pair(pkg3, fusee)
        self.assertTrue(ok, msg)
        self.assertEqual(info.ams_version_str, "1.12.3")
        self.assertEqual(info.supported_hos_str, "23.6.0")
        self.assertTrue(info.has_embedded_fusee)

    def test_mismatched_fusee_rejected(self) -> None:
        fusee_a = b"A" * 1024
        fusee_b = b"B" * 1024  # Mesmo tamanho, conteúdo diferente!
        pkg3 = build_synthetic_package3((1, 12, 3), (23, 6, 0), fusee_a)
        ok, _, _, msg = verify_package3_fusee_pair(pkg3, fusee_b)
        self.assertFalse(ok)
        self.assertIn("Divergência", msg)

    def test_invalid_magic_rejected(self) -> None:
        info = inspect_package3_bytes(b"NOPE" + b"\x00" * 128)
        self.assertFalse(info.valid)
        self.assertEqual(info.error_code, "INVALID_PK31_MAGIC")

    def test_splash_injection_preserves_pk31_and_fusee(self) -> None:
        fusee = b"FUSEE_AFTER_SPLASH_SLOT" * 128
        # Monta um package3 completo de 8 MB com fusee em 0x7C0000 (mesmo layout real do AMS 1.12.3)
        buf = bytearray(PACKAGE3_EXPECTED_SIZE)
        buf[0:4] = b"PK31"
        struct.pack_into("<I", buf, 0x04, 0x20)
        buf[0x20:0x24] = b"FSS0"
        struct.pack_into("<I", buf, 0x24, PACKAGE3_EXPECTED_SIZE)
        struct.pack_into("<I", buf, 0x2C, 0x40)
        struct.pack_into("<I", buf, 0x30, 1)
        struct.pack_into("<I", buf, 0x34, (23 << 24) | (6 << 16))
        struct.pack_into("<I", buf, 0x38, (1 << 24) | (12 << 16) | (3 << 8))
        struct.pack_into("<IIBB", buf, 0x40, 0x7C0000, len(fusee), 2, 0)
        buf[0x50:0x55] = b"fusee"
        buf[0x7C0000 : 0x7C0000 + len(fusee)] = fusee

        bmp_path = ROOT_DIR / "overlay_sd" / "bootloader" / "res" / "bootlogo_fns.bmp"
        bmp_bytes = bmp_path.read_bytes()
        patched, _ = inject_splash_into_package3(bytes(buf), bmp_bytes)

        ok_pair, info, _, msg = verify_package3_fusee_pair(patched, fusee)
        self.assertTrue(ok_pair, msg)
        self.assertEqual(info.ams_version_str, "1.12.3")
        ok_sp, sp_msg = verify_package3_splash(patched, bmp_bytes)
        self.assertTrue(ok_sp, sp_msg)


class TestBmp32Validation(unittest.TestCase):
    def test_rejects_24bit_bmp(self) -> None:
        data = make_minimal_bmp32(192, 192, bpp=24)
        ok, msg = validate_bmp32_bytes("bootloader/res/icon_test.bmp", data)
        self.assertFalse(ok)
        self.assertIn("32-bit", msg)

    def test_rejects_oversized_bootlogo(self) -> None:
        data = make_minimal_bmp32(1280, 720, bpp=32)  # Não rotacionado!
        ok, msg = validate_bmp32_bytes("bootloader/bootlogo.bmp", data)
        self.assertFalse(ok)
        self.assertIn("720x1280", msg)

    def test_all_generated_overlay_bmps_valid(self) -> None:
        bmps = list((ROOT_DIR / "overlay_sd" / "bootloader").rglob("*.bmp"))
        self.assertGreaterEqual(len(bmps), 8)
        for p in bmps:
            rel = p.relative_to(ROOT_DIR / "overlay_sd").as_posix()
            ok, msg = validate_bmp32_bytes(rel, p.read_bytes())
            self.assertTrue(ok, msg)


class TestStaticConfigAndZipSecurity(unittest.TestCase):
    def test_components_json_integrity(self) -> None:
        cfg = json.loads((ROOT_DIR / "config" / "components.json").read_text(encoding="utf-8"))
        comp_ids = {c["id"] for c in cfg["components"]}
        for prof_name, ids in cfg["profiles"].items():
            for cid in ids:
                self.assertIn(cid, comp_ids, f"Perfil '{prof_name}' referencia componente inexistente: {cid}")

    def test_overlay_configs_clean(self) -> None:
        ipl = (ROOT_DIR / "overlay_sd" / "bootloader" / "hekate_ipl.ini").read_text(encoding="utf-8")
        self.assertNotIn("nosigchk", ipl.lower())
        self.assertIn("autoboot=1", ipl)
        self.assertIn("emummcforce=1", ipl)
        self.assertIn("cal0blank=1", ipl)
        self.assertIn("pkg3=atmosphere/package3", ipl)
        self.assertIn("payload=bootloader/payloads/fusee.bin", ipl)

        exo = (ROOT_DIR / "overlay_sd" / "exosphere.ini").read_text(encoding="utf-8")
        self.assertIn("blank_prodinfo_emummc=1", exo)
        self.assertIn("blank_prodinfo_sysmmc=0", exo)

        for name in ("emummc.txt", "default.txt"):
            hosts = (ROOT_DIR / "overlay_sd" / "atmosphere" / "hosts" / name).read_text(encoding="utf-8")
            self.assertIn("127.0.0.1 *nintendo.*", hosts)

        l4t_expected = {
            "fns_android.ini": ("/switchroot/android/", "SWANDR", "icon_fns_android.bmp"),
            "fns_linux.ini": ("/switchroot/ubuntu/", "SWR-UBU", "icon_fns_linux.bmp"),
            "fns_lakka.ini": ("/lakka/boot/", "LAKKA", "icon_fns_lakka.bmp"),
        }
        for ini_name, (prefix, l4t_id, icon_name) in l4t_expected.items():
            txt = (ROOT_DIR / "overlay_sd" / "bootloader" / "ini" / ini_name).read_text(encoding="utf-8")
            self.assertIn("l4t=1", txt)
            self.assertIn(f"boot_prefixes={prefix}", txt)
            self.assertIn(f"id={l4t_id}", txt)
            self.assertIn("r2p_action=self", txt)
            self.assertIn(icon_name, txt)

    def test_zip_verifier_blocks_traversal_and_protected_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_zip = Path(td) / "bad.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("../escape.txt", "boom")
                zf.writestr("emuMMC/emummc.ini", "[emummc]")
                zf.writestr("switch/prod.keys", "secret")
                zf.writestr("atmosphere/Foo.txt", "1")
                zf.writestr("atmosphere/foo.txt", "2")
            report = verify_zip_pack(bad_zip)
            self.assertFalse(report.ok)
            joined = "\n".join(report.errors)
            self.assertIn("Path traversal", joined)
            self.assertIn("Caminho protegido", joined)
            self.assertIn("Artefato proibido", joined)
            self.assertIn("Colisão case-insensitive", joined)


if __name__ == "__main__":
    unittest.main()

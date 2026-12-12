#!/usr/bin/env python3
"""
FNS-Pack - Gerador de Assets Visuais (Midnight Violet) para Hekate / Nyx.

Gera bitmaps 32-bit BGRA (BITMAPINFOHEADER 54 bytes, BI_RGB, bottom-up)
100% compatíveis com o loader nativo de Hekate (bootlogo.bmp) e Nyx
(background.bmp e ícones 192x192 ARGB).
"""

from __future__ import annotations

import math
import shutil
import struct
from pathlib import Path
from typing import Iterable, Tuple

from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT_DIR = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT_DIR / "assets"
OVERLAY_BOOTLOADER = ROOT_DIR / "overlay_sd" / "bootloader"
OVERLAY_RES = OVERLAY_BOOTLOADER / "res"
LOGO_SOURCE = ASSETS_DIR / "fns_logo_source.png"
AI_SPLASH_SOURCE = ASSETS_DIR / "ai_fns_pack_splash.jpg"
AI_BG_SOURCE = ASSETS_DIR / "ai_hekate_bg.jpg"

# Paleta Midnight Violet (sincronizada com FNS-Updater/source/fns_theme.cpp)
BG_DEEP = (15, 7, 30)        # #0F071E
BG_MID = (26, 12, 54)        # #1A0C36
BG_DARK = (10, 4, 22)        # #0A0416
CARD_BASE = (24, 12, 48)     # #180C30
VIOLET_ROYAL = (124, 58, 237)   # #7C3AED
VIOLET_ELECTRIC = (147, 51, 234)  # #9333EA
AMETHYST = (168, 85, 247)    # #A855F7
LAVENDER = (192, 132, 252)   # #C084FC
MAGENTA_GLOW = (232, 121, 249)  # #E879F9
TEXT_PRIMARY = (245, 243, 255)  # #F5F3FF
TEXT_MUTED = (180, 158, 224)    # #B49EE0
SLATE_LIGHT = (203, 213, 225)   # #CBD5E1
SLATE_MID = (100, 116, 139)     # #64748B
AMBER_ACCENT = (245, 158, 11)   # #F59E0B
EMERALD_NEON = (52, 211, 153)   # #34D399
CYAN_NEON = (56, 189, 248)      # #38BDF8
ROSE_NEON = (244, 114, 182)     # #F472B6


def save_bmp32_argb(img: Image.Image, dest: Path) -> None:
    """Salva uma imagem RGBA como BMP 32-bit BGRA estrito (cabeçalho de 54 bytes, BI_RGB)."""
    rgba = img.convert("RGBA")
    width, height = rgba.size
    raw_rgba = rgba.tobytes()

    # Converte RGBA -> BGRA em ordem bottom-up (exigido pelo gfx_render_bmp_argb do Hekate)
    row_bytes = width * 4
    rows = bytearray(width * height * 4)
    for y in range(height):
        src_row_start = (height - 1 - y) * row_bytes
        dst_row_start = y * row_bytes
        for x in range(0, row_bytes, 4):
            r = raw_rgba[src_row_start + x]
            g = raw_rgba[src_row_start + x + 1]
            b = raw_rgba[src_row_start + x + 2]
            a = raw_rgba[src_row_start + x + 3]
            dst_idx = dst_row_start + x
            rows[dst_idx] = b
            rows[dst_idx + 1] = g
            rows[dst_idx + 2] = r
            rows[dst_idx + 3] = a

    pixel_data_size = len(rows)
    file_size = 54 + pixel_data_size

    bmp_header = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, 54)
    dib_header = struct.pack(
        "<IIIHHIIIIII",
        40,              # biSize (BITMAPINFOHEADER)
        width,           # biWidth
        height,          # biHeight (> 0 = bottom-up)
        1,               # biPlanes
        32,              # biBitCount (32-bit ARGB/BGRA)
        0,               # biCompression (BI_RGB)
        pixel_data_size, # biSizeImage
        2835,            # biXPelsPerMeter (72 DPI)
        2835,            # biYPelsPerMeter (72 DPI)
        0,               # biClrUsed
        0,               # biClrImportant
    )

    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(bmp_header + dib_header + bytes(rows))


def load_font(size: int, bold: bool = True) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = [
        r"C:\Windows\Fonts\segoeuib.ttf" if bold else r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arialbd.ttf" if bold else r"C:\Windows\Fonts\arial.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]
    for path in candidates:
        if Path(path).exists():
            return ImageFont.truetype(path, size=size)
    return ImageFont.load_default()


def make_diagonal_gradient(
    width: int,
    height: int,
    c1: Tuple[int, int, int],
    c2: Tuple[int, int, int],
    c3: Tuple[int, int, int],
) -> Image.Image:
    """Cria gradiente diagonal suave de 3 paradas em RGBA."""
    # Renderiza em escala reduzida e amplia com bicúbica para rapidez e suavidade sem banding
    sw, sh = max(width // 4, 64), max(height // 4, 64)
    grad = Image.new("RGBA", (sw, sh))
    px = grad.load()
    denom = float(sw + sh - 2)
    for y in range(sh):
        for x in range(sw):
            t = (x + y) / denom
            if t < 0.5:
                u = t * 2.0
                r = int(c1[0] + (c2[0] - c1[0]) * u)
                g = int(c1[1] + (c2[1] - c1[1]) * u)
                b = int(c1[2] + (c2[2] - c1[2]) * u)
            else:
                u = (t - 0.5) * 2.0
                r = int(c2[0] + (c3[0] - c2[0]) * u)
                g = int(c2[1] + (c3[1] - c2[1]) * u)
                b = int(c2[2] + (c3[2] - c2[2]) * u)
            px[x, y] = (r, g, b, 255)
    return grad.resize((width, height), Image.Resampling.BICUBIC)


def add_radial_glow(
    base: Image.Image,
    center: Tuple[int, int],
    radius: int,
    color: Tuple[int, int, int],
    peak_alpha: int,
) -> None:
    glow = Image.new("RGBA", base.size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(glow)
    cx, cy = center
    steps = 18
    for i in range(steps, 0, -1):
        frac = i / steps
        r = int(radius * frac)
        alpha = int(peak_alpha * ((1.0 - frac) ** 1.8) / 2.2)
        if alpha <= 0:
            continue
        draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=(*color, alpha))
    glow = glow.filter(ImageFilter.GaussianBlur(radius=max(8, radius // 8)))
    base.alpha_composite(glow)


def load_circular_logo(diameter: int) -> Image.Image:
    """Carrega o emblema FNS recortado em círculo com borda suave."""
    if LOGO_SOURCE.exists():
        src = Image.open(LOGO_SOURCE).convert("RGBA")
        src = src.resize((diameter, diameter), Image.Resampling.LANCZOS)
    else:
        src = Image.new("RGBA", (diameter, diameter), (*BG_MID, 255))
        d = ImageDraw.Draw(src)
        f = load_font(diameter // 3, bold=True)
        bbox = d.textbbox((0, 0), "FNS", font=f)
        tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
        d.text(((diameter - tw) // 2, (diameter - th) // 2 - 4), "FNS", font=f, fill=(*TEXT_PRIMARY, 255))

    mask = Image.new("L", (diameter, diameter), 0)
    md = ImageDraw.Draw(mask)
    md.ellipse((2, 2, diameter - 3, diameter - 3), fill=255)
    mask = mask.filter(ImageFilter.GaussianBlur(radius=1.0))

    out = Image.new("RGBA", (diameter, diameter), (0, 0, 0, 0))
    out.paste(src, (0, 0), mask)
    return out


def generate_nyx_background() -> Image.Image:
    """Wallpaper 1280x720 Midnight Violet para Nyx (usa arte IA quando disponível)."""
    w, h = 1280, 720
    if AI_BG_SOURCE.is_file():
        img = Image.open(AI_BG_SOURCE).convert("RGBA").resize((w, h), Image.Resampling.LANCZOS)
        # Escurece sutilmente as barras superior/inferior para máxima legibilidade do Nyx PT-BR
        bars = Image.new("RGBA", (w, h), (0, 0, 0, 0))
        bd = ImageDraw.Draw(bars)
        bd.rectangle((0, 0, w, 60), fill=(10, 4, 22, 115))
        bd.rectangle((0, h - 52, w, h), fill=(10, 4, 22, 125))
        bd.line([(0, 60), (w, 60)], fill=(168, 85, 247, 70), width=2)
        bd.line([(0, h - 52), (w, h - 52)], fill=(168, 85, 247, 65), width=2)
        img.alpha_composite(bars)
    else:
        img = make_diagonal_gradient(w, h, BG_DARK, BG_MID, BG_DEEP)
        add_radial_glow(img, (200, 140), 460, VIOLET_ROYAL, 95)
        add_radial_glow(img, (1080, 590), 500, VIOLET_ELECTRIC, 80)
        add_radial_glow(img, (640, 360), 380, AMETHYST, 35)

    # Marca d'água minimalista no rodapé direito
    draw = ImageDraw.Draw(img)
    font_small = load_font(16, bold=True)
    watermark = "FNS PACK  •  MIDNIGHT VIOLET"
    bbox = draw.textbbox((0, 0), watermark, font=font_small)
    tw = bbox[2] - bbox[0]
    draw.text((w - tw - 28, h - 36), watermark, font=font_small, fill=(216, 180, 254, 155))

    return img


def generate_bootlogo_landscape() -> Image.Image:
    """Bootlogo e Splash Atmosphère 1280x720 (usa logo IA 'FNS Pack' quando disponível)."""
    w, h = 1280, 720
    if AI_SPLASH_SOURCE.is_file():
        return Image.open(AI_SPLASH_SOURCE).convert("RGBA").resize((w, h), Image.Resampling.LANCZOS)

    img = make_diagonal_gradient(w, h, BG_DARK, (22, 10, 48), BG_DARK)

    # Halo central violeta neon
    add_radial_glow(img, (w // 2, 265), 360, VIOLET_ELECTRIC, 165)
    add_radial_glow(img, (w // 2, 265), 220, MAGENTA_GLOW, 90)

    # Anel orbital suave atrás do emblema (super-amostrado 2x para anti-aliasing perfeito)
    ring_layer = Image.new("RGBA", (w * 2, h * 2), (0, 0, 0, 0))
    rd = ImageDraw.Draw(ring_layer)
    cx, cy = w // 2, 260
    rd.ellipse(((cx - 142) * 2, (cy - 142) * 2, (cx + 142) * 2, (cy + 142) * 2), outline=(*LAVENDER, 200), width=8)
    rd.ellipse(((cx - 156) * 2, (cy - 156) * 2, (cx + 156) * 2, (cy + 156) * 2), outline=(*VIOLET_ROYAL, 95), width=4)
    img.alpha_composite(ring_layer.resize((w, h), Image.Resampling.LANCZOS))

    # Emblema FNS central
    logo = load_circular_logo(260)
    img.alpha_composite(logo, (cx - 130, cy - 130))

    draw = ImageDraw.Draw(img)
    title_font = load_font(62, bold=True)
    title = "FNS Pack"
    tb = draw.textbbox((0, 0), title, font=title_font)
    tw = tb[2] - tb[0]
    draw.text(((w - tw) // 2, 428), title, font=title_font, fill=(*TEXT_PRIMARY, 255))
    return img


def generate_boot_kip_logo_210x172() -> Image.Image:
    """
    Gera a logo 210x172 (ARGB em fundo preto puro #000000) para substituir o triângulo
    branco do Atmosphère dentro do KIP stratosphere/boot (boot_splash_screen_notext.inc),
    com remoção suave do fundo escuro para fusão OLED invisível na tela preta do Switch.
    """
    w, h = 210, 172
    if AI_SPLASH_SOURCE.is_file():
        src = Image.open(AI_SPLASH_SOURCE).convert("RGBA")
        sw, sh = src.size
        # Recorte com folga confortável nas laterais para "FNS Pack" nunca encostar na borda
        crop_h = int(sh * 0.84)
        crop_w = int(crop_h * (w / h))
        cx, cy = sw // 2, int(sh * 0.50)
        x0 = max(0, cx - crop_w // 2)
        y0 = max(0, cy - crop_h // 2)
        cropped = src.crop((x0, y0, min(sw, x0 + crop_w), min(sh, y0 + crop_h)))
        img = cropped.resize((w, h), Image.Resampling.LANCZOS)
    else:
        img = generate_bootlogo_landscape().resize((w, h), Image.Resampling.LANCZOS)

    px = img.load()
    margin_x, margin_y = 14.0, 14.0
    for y in range(h):
        vy = min(y / margin_y, (h - 1 - y) / margin_y, 1.0)
        for x in range(w):
            vx = min(x / margin_x, (w - 1 - x) / margin_x, 1.0)
            edge_fade = vx * vy
            edge_fade = edge_fade * edge_fade * (3.0 - 2.0 * edge_fade)
            r, g, b, _ = px[x, y]
            # Remove o piso de fundo escuro violeta (#1A0C30) mantendo o neon e as letras metálicas nítidos
            peak = max(r, g, b)
            if peak <= 52:
                lum_gate = 0.0
            elif peak < 96:
                t = (peak - 52) / 44.0
                lum_gate = t * t * (3.0 - 2.0 * t)
            else:
                lum_gate = 1.0
            gain = edge_fade * lum_gate
            r_out = min(255, int(max(0, r - 18) * 1.12 * gain))
            g_out = min(255, int(max(0, g - 12) * 1.12 * gain))
            b_out = min(255, int(max(0, b - 28) * 1.12 * gain))
            px[x, y] = (r_out, g_out, b_out, 255)
    return img


def draw_rounded_card_base(
    size: int,
    accent: Tuple[int, int, int],
    accent2: Tuple[int, int, int],
) -> Image.Image:
    """Base de cartão 192x192 (super-amostrado 2x) com borda luminosa e fundo translúcido."""
    s = size * 2
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))

    # Glow externo suave
    glow = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.rounded_rectangle((22, 22, s - 22, s - 22), radius=52, fill=(*accent, 85))
    glow = glow.filter(ImageFilter.GaussianBlur(radius=16))
    img.alpha_composite(glow)

    # Corpo escuro Midnight Violet com leve gradiente vertical
    card_grad = make_diagonal_gradient(s, s, (28, 14, 58), (18, 8, 38), (36, 16, 72))
    mask = Image.new("L", (s, s), 0)
    md = ImageDraw.Draw(mask)
    md.rounded_rectangle((24, 24, s - 24, s - 24), radius=48, fill=255)
    card_layer = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    card_layer.paste(card_grad, (0, 0), mask)
    img.alpha_composite(card_layer)

    # Destaque radial no topo do cartão
    add_radial_glow(img, (s // 2, int(s * 0.34)), 140, accent2, 110)

    # Borda nítida dupla
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((24, 24, s - 24, s - 24), radius=48, outline=(*accent2, 240), width=6)
    d.rounded_rectangle((32, 32, s - 32, s - 32), radius=42, outline=(*accent, 110), width=2)
    return img


def draw_switch_glyph(draw: ImageDraw.ImageDraw, cx: int, cy: int, color_l: Tuple[int, int, int], color_r: Tuple[int, int, int]) -> None:
    """Desenha um ícone vetorial estilizado de Joy-Con/Switch (escala 2x = 384px)."""
    # Joy-Con esquerdo
    draw.rounded_rectangle((cx - 86, cy - 68, cx - 12, cy + 62), radius=24, fill=(*color_l, 255))
    draw.rounded_rectangle((cx - 72, cy - 54, cx - 26, cy + 48), radius=14, fill=(20, 10, 40, 255))
    draw.ellipse((cx - 61, cy - 34, cx - 37, cy - 10), fill=(*TEXT_PRIMARY, 255))
    # Joy-Con direito
    draw.rounded_rectangle((cx + 12, cy - 68, cx + 86, cy + 62), radius=24, fill=(*color_r, 255))
    draw.ellipse((cx + 37, cy + 6, cx + 61, cy + 30), fill=(20, 10, 40, 255))


def draw_fusee_glyph(draw: ImageDraw.ImageDraw, cx: int, cy: int) -> None:
    """Desenha emblema de estrela/raio estilo Atmosphère/Fusee (escala 2x)."""
    # Anel externo
    draw.ellipse((cx - 74, cy - 74, cx + 74, cy + 74), outline=(*LAVENDER, 230), width=8)
    # Raio central
    bolt = [
        (cx + 14, cy - 58),
        (cx - 38, cy + 6),
        (cx - 4, cy + 6),
        (cx - 18, cy + 58),
        (cx + 38, cy - 8),
        (cx + 4, cy - 8),
    ]
    draw.polygon(bolt, fill=(*TEXT_PRIMARY, 255), outline=(*MAGENTA_GLOW, 255))


def draw_stock_glyph(draw: ImageDraw.ImageDraw, cx: int, cy: int) -> None:
    """Desenha escudo limpo OFW (escala 2x)."""
    shield = [
        (cx, cy - 68),
        (cx + 64, cy - 44),
        (cx + 56, cy + 18),
        (cx, cy + 68),
        (cx - 56, cy + 18),
        (cx - 64, cy - 44),
    ]
    draw.polygon(shield, fill=(40, 48, 68, 255), outline=(*SLATE_LIGHT, 255))
    draw.line(shield + [shield[0]], fill=(*SLATE_LIGHT, 255), width=7, joint="curve")
    # Checkmark interno
    draw.line([(cx - 26, cy + 2), (cx - 6, cy + 22), (cx + 30, cy - 20)], fill=(*TEXT_PRIMARY, 255), width=11, joint="curve")


def draw_sysmmc_glyph(draw: ImageDraw.ImageDraw, cx: int, cy: int) -> None:
    """Desenha chip NAND estilizado para CFW sysMMC (escala 2x)."""
    # Pinos laterais e verticais
    for offset in (-36, -12, 12, 36):
        draw.line([(cx + offset, cy - 72), (cx + offset, cy + 72)], fill=(*AMBER_ACCENT, 220), width=6)
        draw.line([(cx - 72, cy + offset), (cx + 72, cy + offset)], fill=(*AMBER_ACCENT, 220), width=6)
    # Corpo do chip
    draw.rounded_rectangle((cx - 50, cy - 50, cx + 50, cy + 50), radius=14, fill=(32, 18, 60, 255), outline=(*AMBER_ACCENT, 255), width=7)
    draw.rounded_rectangle((cx - 24, cy - 24, cx + 24, cy + 24), radius=6, fill=(*AMBER_ACCENT, 240))


def draw_payload_glyph(draw: ImageDraw.ImageDraw, cx: int, cy: int) -> None:
    """Desenha ícone de terminal/payload (escala 2x)."""
    draw.rounded_rectangle((cx - 72, cy - 54, cx + 72, cy + 54), radius=18, fill=(24, 12, 48, 255), outline=(*LAVENDER, 245), width=7)
    draw.line([(cx - 42, cy - 20), (cx - 14, cy), (cx - 42, cy + 20)], fill=(*MAGENTA_GLOW, 255), width=10, joint="curve")
    draw.line([(cx - 2, cy + 22), (cx + 42, cy + 22)], fill=(*TEXT_PRIMARY, 255), width=10)


def draw_android_glyph(draw: ImageDraw.ImageDraw, cx: int, cy: int) -> None:
    """Desenha cabeça estilizada do robô Android em neon esmeralda/violeta (escala 2x)."""
    # Antenas
    draw.line([(cx - 40, cy - 42), (cx - 58, cy - 72)], fill=(*EMERALD_NEON, 255), width=9)
    draw.line([(cx + 40, cy - 42), (cx + 58, cy - 72)], fill=(*EMERALD_NEON, 255), width=9)
    # Semicírculo superior da cabeça
    draw.pieslice((cx - 74, cy - 48, cx + 74, cy + 94), start=180, end=360, fill=(*EMERALD_NEON, 255))
    # Base arredondada da cabeça
    draw.rounded_rectangle((cx - 74, cy + 16, cx + 74, cy + 36), radius=10, fill=(*EMERALD_NEON, 255))
    # Olhos
    draw.ellipse((cx - 38, cy - 12, cx - 20, cy + 6), fill=(18, 8, 38, 255))
    draw.ellipse((cx + 20, cy - 12, cx + 38, cy + 6), fill=(18, 8, 38, 255))


def draw_linux_glyph(draw: ImageDraw.ImageDraw, cx: int, cy: int) -> None:
    """Desenha emblema Tux/Linux minimalista em ciano-violeta (escala 2x)."""
    # Corpo oval do Tux
    draw.ellipse((cx - 58, cy - 66, cx + 58, cy + 62), fill=(26, 20, 52, 255), outline=(*CYAN_NEON, 255), width=8)
    # Barriga clara
    draw.ellipse((cx - 38, cy - 10, cx + 38, cy + 52), fill=(*TEXT_PRIMARY, 245))
    # Olhos
    draw.ellipse((cx - 26, cy - 44, cx - 8, cy - 24), fill=(*TEXT_PRIMARY, 255))
    draw.ellipse((cx + 8, cy - 44, cx + 26, cy - 24), fill=(*TEXT_PRIMARY, 255))
    draw.ellipse((cx - 19, cy - 38, cx - 11, cy - 30), fill=(18, 8, 38, 255))
    draw.ellipse((cx + 11, cy - 38, cx + 19, cy - 30), fill=(18, 8, 38, 255))
    # Bico
    beak = [(cx - 18, cy - 18), (cx + 18, cy - 18), (cx, cy - 2)]
    draw.polygon(beak, fill=(*AMBER_ACCENT, 255))
    # Pés
    draw.rounded_rectangle((cx - 48, cy + 44, cx - 8, cy + 64), radius=10, fill=(*AMBER_ACCENT, 255))
    draw.rounded_rectangle((cx + 8, cy + 44, cx + 48, cy + 64), radius=10, fill=(*AMBER_ACCENT, 255))


def draw_lakka_glyph(draw: ImageDraw.ImageDraw, cx: int, cy: int) -> None:
    """Desenha prisma/controle retrô estilizado para Lakka (escala 2x)."""
    # Corpo de controle retrô
    draw.rounded_rectangle((cx - 80, cy - 42, cx + 80, cy + 44), radius=40, fill=(32, 14, 58, 255), outline=(*ROSE_NEON, 255), width=8)
    # D-Pad esquerdo
    draw.rectangle((cx - 54, cy - 8, cx - 18, cy + 8), fill=(*TEXT_PRIMARY, 255))
    draw.rectangle((cx - 44, cy - 18, cx - 28, cy + 18), fill=(*TEXT_PRIMARY, 255))
    # Botões retrô direitos
    draw.ellipse((cx + 16, cy - 6, cx + 36, cy + 14), fill=(*LAVENDER, 255))
    draw.ellipse((cx + 38, cy - 22, cx + 58, cy - 2), fill=(*ROSE_NEON, 255))
    # Mini prisma Lakka no topo
    prism = [(cx, cy - 72), (cx + 18, cy - 50), (cx, cy - 34), (cx - 18, cy - 50)]
    draw.polygon(prism, fill=(*MAGENTA_GLOW, 255))


def draw_badge_text(draw: ImageDraw.ImageDraw, s: int, label: str, pill_color: Tuple[int, int, int]) -> None:
    font = load_font(34, bold=True)
    bbox = draw.textbbox((0, 0), label, font=font)
    tw = bbox[2] - bbox[0]
    pad_x = 28
    pill_h = 52
    bx0 = (s - tw) // 2 - pad_x
    bx1 = (s + tw) // 2 + pad_x
    by0 = s - 96
    by1 = by0 + pill_h
    draw.rounded_rectangle((bx0, by0, bx1, by1), radius=26, fill=(*pill_color, 238))
    draw.text((s // 2, (by0 + by1) // 2), label, font=font, fill=(*TEXT_PRIMARY, 255), anchor="mm")


def build_icon(kind: str) -> Image.Image:
    size = 192
    s = size * 2
    if kind == "emummc":
        img = draw_rounded_card_base(size, VIOLET_ROYAL, LAVENDER)
        d = ImageDraw.Draw(img)
        draw_switch_glyph(d, s // 2, s // 2 - 30, AMETHYST, MAGENTA_GLOW)
        draw_badge_text(d, s, "emuMMC", VIOLET_ROYAL)
    elif kind == "fusee":
        img = draw_rounded_card_base(size, VIOLET_ELECTRIC, MAGENTA_GLOW)
        d = ImageDraw.Draw(img)
        draw_fusee_glyph(d, s // 2, s // 2 - 32)
        draw_badge_text(d, s, "FUSEE", VIOLET_ELECTRIC)
    elif kind == "stock":
        img = draw_rounded_card_base(size, SLATE_MID, SLATE_LIGHT)
        d = ImageDraw.Draw(img)
        draw_stock_glyph(d, s // 2, s // 2 - 32)
        draw_badge_text(d, s, "STOCK", (71, 85, 105))
    elif kind == "sysmmc":
        img = draw_rounded_card_base(size, VIOLET_ROYAL, AMBER_ACCENT)
        d = ImageDraw.Draw(img)
        draw_sysmmc_glyph(d, s // 2, s // 2 - 32)
        draw_badge_text(d, s, "sysMMC", (180, 83, 9))
    elif kind == "switch_default":
        img = draw_rounded_card_base(size, VIOLET_ROYAL, LAVENDER)
        logo = load_circular_logo(196)
        img.alpha_composite(logo, ((s - 196) // 2, 54))
        d = ImageDraw.Draw(img)
        draw_badge_text(d, s, "FNS CFW", VIOLET_ROYAL)
    elif kind == "payload_default":
        img = draw_rounded_card_base(size, VIOLET_ELECTRIC, LAVENDER)
        d = ImageDraw.Draw(img)
        draw_payload_glyph(d, s // 2, s // 2 - 32)
        draw_badge_text(d, s, "PAYLOAD", VIOLET_ROYAL)
    elif kind == "android":
        img = draw_rounded_card_base(size, (16, 185, 129), EMERALD_NEON)
        d = ImageDraw.Draw(img)
        draw_android_glyph(d, s // 2, s // 2 - 22)
        draw_badge_text(d, s, "ANDROID", (5, 150, 105))
    elif kind == "linux":
        img = draw_rounded_card_base(size, (14, 165, 233), CYAN_NEON)
        d = ImageDraw.Draw(img)
        draw_linux_glyph(d, s // 2, s // 2 - 30)
        draw_badge_text(d, s, "LINUX", (2, 132, 199))
    elif kind == "lakka":
        img = draw_rounded_card_base(size, (219, 39, 119), ROSE_NEON)
        d = ImageDraw.Draw(img)
        draw_lakka_glyph(d, s // 2, s // 2 - 26)
        draw_badge_text(d, s, "LAKKA", (190, 24, 93))
    else:
        raise ValueError(f"Unknown icon kind: {kind}")

    return img.resize((size, size), Image.Resampling.LANCZOS)


def main() -> None:
    OVERLAY_BOOTLOADER.mkdir(parents=True, exist_ok=True)
    OVERLAY_RES.mkdir(parents=True, exist_ok=True)

    # 1. Wallpaper Nyx 1280x720
    bg = generate_nyx_background()
    save_bmp32_argb(bg, OVERLAY_RES / "background.bmp")
    bg.save(ASSETS_DIR / "preview_background.png")

    # 2. Bootlogo 720x1280 (paisagem 1280x720 rotacionado 90° anti-horário conforme Hekate)
    boot_land = generate_bootlogo_landscape()
    boot_land.save(ASSETS_DIR / "preview_bootlogo_landscape.png")
    boot_portrait = boot_land.transpose(Image.Transpose.ROTATE_90)
    assert boot_portrait.size == (720, 1280), f"Unexpected bootlogo size: {boot_portrait.size}"
    save_bmp32_argb(boot_portrait, OVERLAY_BOOTLOADER / "bootlogo.bmp")
    shutil.copy2(OVERLAY_BOOTLOADER / "bootlogo.bmp", OVERLAY_RES / "bootlogo_fns.bmp")

    # 2b. Logo 210x172 para substituir o triângulo interno do Atmosphère no KIP stratosphere/boot
    boot_kip_logo = generate_boot_kip_logo_210x172()
    save_bmp32_argb(boot_kip_logo, ASSETS_DIR / "boot_kip_fns_210x172.bmp")
    preview_kip = Image.new("RGBA", (1280, 720), (0, 0, 0, 255))
    preview_kip.paste(boot_kip_logo, (535, 274))
    preview_kip.save(ASSETS_DIR / "preview_boot_kip_720p.png")

    # 3. Ícones 192x192 32-bit ARGB (substitui TODOS os ícones padrão do Hekate/Nyx + L4T)
    icons = [
        ("emummc", "icon_fns_emummc.bmp"),
        ("fusee", "icon_fns_fusee.bmp"),
        ("stock", "icon_fns_stock.bmp"),
        ("sysmmc", "icon_fns_sysmmc.bmp"),
        ("switch_default", "icon_switch_custom.bmp"),
        ("payload_default", "icon_payload_custom.bmp"),
        ("android", "icon_fns_android.bmp"),
        ("linux", "icon_fns_linux.bmp"),
        ("lakka", "icon_fns_lakka.bmp"),
    ]
    sheet = Image.new("RGBA", (192 * 3 + 64, 192 * 3 + 64), (*BG_DEEP, 255))
    for idx, (kind, filename) in enumerate(icons):
        icon = build_icon(kind)
        save_bmp32_argb(icon, OVERLAY_RES / filename)
        col, row = idx % 3, idx // 3
        sheet.alpha_composite(icon, (16 + col * 208, 16 + row * 208))
    # Garante também substituição de icon_switch.bmp, icon_payload.bmp e icon_lakka.bmp padrão
    shutil.copy2(OVERLAY_RES / "icon_switch_custom.bmp", OVERLAY_RES / "icon_switch.bmp")
    shutil.copy2(OVERLAY_RES / "icon_payload_custom.bmp", OVERLAY_RES / "icon_payload.bmp")
    shutil.copy2(OVERLAY_RES / "icon_fns_lakka.bmp", OVERLAY_RES / "icon_lakka.bmp")
    sheet.save(ASSETS_DIR / "preview_icons_sheet.png")

    print("Assets Midnight Violet gerados com sucesso:")
    for p in sorted(OVERLAY_BOOTLOADER.rglob("*.bmp")):
        print(f"  - {p.relative_to(ROOT_DIR)} ({p.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()

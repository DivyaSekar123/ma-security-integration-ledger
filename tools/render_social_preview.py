"""Generate 1280x640 OpenGraph social preview card at assets/social-preview.png."""
from __future__ import annotations

import json
from pathlib import Path
import sys

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent


def _font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    path = (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
        if bold
        else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
    )
    if Path(path).exists():
        return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def main() -> int:
    metrics = json.loads((ROOT / "docs/metrics.json").read_text(encoding="utf-8"))
    img = Image.new("RGB", (1280, 640), color=(11, 17, 32))
    draw = ImageDraw.Draw(img)

    draw.rectangle([(0, 0), (1280, 12)], fill=(56, 189, 248))
    draw.rounded_rectangle(
        [(44, 48), (1236, 592)],
        radius=24,
        fill=(19, 28, 49),
        outline=(51, 65, 85),
        width=2,
    )
    draw.text(
        (88, 92),
        "DivyaSekar123 / ma-security-integration-ledger",
        fill=(56, 189, 248),
        font=_font(26, True),
    )
    draw.text(
        (88, 144),
        "M&A Security Integration Ledger",
        fill=(248, 250, 252),
        font=_font(50, True),
    )
    draw.text(
        (88, 222),
        "Standalone due diligence misses transitive Day-1/Day-90 attack paths.",
        fill=(203, 213, 225),
        font=_font(25, False),
    )
    draw.text(
        (88, 262),
        "Deterministic ePHI/CDE scope-bleed, AD privilege escalation & zero-trust gating.",
        fill=(148, 163, 184),
        font=_font(22, False),
    )

    boxes = [
        (
            "DAY-90 SCOPE BLEED",
            f"{metrics['day90_scope_bleed_assets']}/{metrics['non_enclave_assets']} "
            f"({metrics['day90_bleed_rate_pct']}%)",
            (251, 113, 133),
        ),
        (
            "ATTACK PATHS",
            f"{metrics['day90_priv_esc_paths']} PrivEsc | {metrics['day90_inet_cj_paths']} Inet",
            (251, 191, 36),
        ),
        (
            "ZERO-TRUST GATE",
            f"{metrics['zero_trust_blocked_links']} Blocked -> 0",
            (52, 211, 153),
        ),
    ]
    for idx, (label, val, color) in enumerate(boxes):
        x0 = 88 + idx * 372
        draw.rounded_rectangle(
            [(x0, 344), (x0 + 344, 484)],
            radius=16,
            fill=(15, 23, 42),
            outline=(51, 65, 85),
            width=2,
        )
        draw.text((x0 + 24, 368), label, fill=(148, 163, 184), font=_font(17, True))
        draw.text((x0 + 24, 412), val, fill=color, font=_font(30, True))

    draw.text(
        (88, 526),
        (
            f"Python 3.11+ Stdlib & SQLite  |  {metrics['tests_run']} Tests  |  "
            f"{metrics['line_coverage_pct']}% Coverage  |  Zero External Runtime Deps"
        ),
        fill=(148, 163, 184),
        font=_font(19, False),
    )

    out = ROOT / "assets/social-preview.png"
    out.parent.mkdir(parents=True, exist_ok=True)
    img.save(out)
    print(f"Generated {out} (1280x640).")
    return 0


if __name__ == "__main__":
    sys.exit(main())

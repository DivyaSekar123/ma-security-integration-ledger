"""Capture real CLI stdout and transcode to docs/demo.mp4, docs/demo.gif, and manifest.json."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent

SEGMENTS = [
    (
        "1. Compare standalone DD vs Day-1/30/90 exposure and 4 integration postures",
        ["python3", "-m", "ma_ledger.cli", "audit", "--compare"],
    ),
    (
        "2. Enforce strict CI gate on Day-90 unsegmented integration (exits 1)",
        ["python3", "-m", "ma_ledger.cli", "audit", "--strict"],
    ),
    (
        "3. Simulate zero-trust segmentation and MFA gate (exits 0)",
        ["python3", "-m", "ma_ledger.cli", "audit", "--zero-trust", "--strict"],
    ),
    (
        "4. Verify offline lint and repository hygiene gates",
        ["python3", "tools/check_repo_hygiene.py"],
    ),
]


def _mono_font(size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for path in (
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    ):
        if Path(path).exists():
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def _render_frame(lines: list[tuple[str, tuple[int, int, int]]], title: str) -> Image.Image:
    w, h = 1040, 560
    img = Image.new("RGB", (w, h), color=(13, 17, 23))
    draw = ImageDraw.Draw(img)
    draw.rectangle([(0, 0), (w, 36)], fill=(22, 27, 34))
    draw.ellipse([(14, 11), (26, 23)], fill=(255, 95, 86))
    draw.ellipse([(34, 11), (46, 23)], fill=(255, 189, 46))
    draw.ellipse([(54, 11), (66, 23)], fill=(39, 201, 63))
    font = _mono_font(15)
    small = _mono_font(13)
    draw.text(
        (86, 10),
        f"ma-security-integration-ledger  |  {title}",
        fill=(139, 148, 158),
        font=small,
    )

    y = 50
    for text, color in lines[-24:]:
        draw.text((20, y), text[:106], fill=color, font=font)
        y += 20
    return img


def main() -> int:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    frames: list[Image.Image] = []
    manifest_segments: list[dict[str, object]] = []

    for title, cmd in SEGMENTS:
        proc = subprocess.run(
            cmd,
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        cmd_str = "$ " + " ".join(cmd)
        lines: list[tuple[str, tuple[int, int, int]]] = [(cmd_str, (88, 166, 255))]
        frames.append(_render_frame(lines, title))

        output_lines = (proc.stdout + proc.stderr).splitlines()
        for raw_line in output_lines:
            color = (230, 237, 243)
            if "FAIL" in raw_line or "VIOLATION" in raw_line:
                color = (255, 123, 114)
            elif "PASS" in raw_line or "passed" in raw_line:
                color = (63, 185, 80)
            elif raw_line.startswith("=") or raw_line.startswith("-"):
                color = (139, 148, 158)
            lines.append((raw_line, color))
            frames.append(_render_frame(lines, title))

        lines.append((f"[exit code: {proc.returncode}]", (210, 153, 34)))
        end_frame = _render_frame(lines, title)
        for _ in range(10):
            frames.append(end_frame)

        manifest_segments.append(
            {
                "title": title,
                "command": " ".join(cmd),
                "exit_code": proc.returncode,
                "stdout_lines": len(output_lines),
            }
        )

    out_gif = ROOT / "docs/demo.gif"
    out_mp4 = ROOT / "docs/demo.mp4"
    out_manifest = ROOT / "docs/video/manifest.json"
    out_manifest.parent.mkdir(parents=True, exist_ok=True)

    frames[0].save(
        out_gif,
        save_all=True,
        append_images=frames[1:],
        duration=160,
        loop=0,
        optimize=True,
    )

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        for idx, frame in enumerate(frames):
            frame.save(tmp_path / f"frame_{idx:04d}.png")
        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-framerate",
                "6",
                "-i",
                str(tmp_path / "frame_%04d.png"),
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-movflags",
                "+faststart",
                str(out_mp4),
            ],
            capture_output=True,
            check=True,
        )

    manifest = {
        "gif": "docs/demo.gif",
        "mp4": "docs/demo.mp4",
        "frame_count": len(frames),
        "fps": 6,
        "resolution": "1040x560",
        "segments": manifest_segments,
    }
    out_manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Generated {out_gif.name}, {out_mp4.name} ({len(frames)} frames), and manifest.json.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

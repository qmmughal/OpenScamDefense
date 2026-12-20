"""Generate OpenScamDefense v1.0.0 demo video (60s MP4) and README GIF from real local UI & CLI outputs."""

from __future__ import annotations

import functools
import http.server
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import List, Tuple

from PIL import Image, ImageDraw, ImageFont
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
SPACE_DIR = ROOT / "huggingface" / "space-static"
ASSETS_DIR = ROOT / "docs" / "assets"
WIDTH, HEIGHT = 1280, 720


def _load_font(size: int, bold: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = []
    if mono:
        candidates = [
            "C:/Windows/Fonts/consolab.ttf" if bold else "C:/Windows/Fonts/consola.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        ]
    else:
        candidates = [
            "C:/Windows/Fonts/segoeuib.ttf" if bold else "C:/Windows/Fonts/segoeui.ttf",
            "C:/Windows/Fonts/arialbd.ttf" if bold else "C:/Windows/Fonts/arial.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        ]
    for path in candidates:
        if Path(path).exists():
            return ImageFont.truetype(path, size=size)
    return ImageFont.load_default()


def _add_caption_bar(img_path: Path, step_label: str, subtitle: str) -> None:
    img = Image.open(img_path).convert("RGBA")
    overlay = Image.new("RGBA", img.size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    bar_h = 58
    draw.rectangle([(0, HEIGHT - bar_h), (WIDTH, HEIGHT)], fill=(12, 24, 38, 232))
    draw.rectangle([(0, HEIGHT - bar_h), (WIDTH, HEIGHT - bar_h + 3)], fill=(20, 184, 166, 255))

    pill_font = _load_font(16, bold=True)
    sub_font = _load_font(19, bold=False)

    pill_w = int(draw.textlength(step_label, font=pill_font)) + 26
    draw.rounded_rectangle([(22, HEIGHT - bar_h + 14), (22 + pill_w, HEIGHT - 12)], radius=6, fill=(20, 184, 166, 255))
    draw.text((35, HEIGHT - bar_h + 18), step_label, font=pill_font, fill=(10, 22, 34, 255))
    draw.text((22 + pill_w + 18, HEIGHT - bar_h + 16), subtitle, font=sub_font, fill=(241, 245, 249, 255))

    out = Image.alpha_composite(img, overlay).convert("RGB")
    out.save(img_path, format="PNG")


def _make_intro_card(path: Path) -> None:
    img = Image.new("RGB", (WIDTH, HEIGHT), (11, 23, 38))
    draw = ImageDraw.Draw(img)

    # Subtle accent stripes
    for i in range(0, HEIGHT, 40):
        alpha_c = (15, 31, 49) if (i // 40) % 2 == 0 else (11, 23, 38)
        draw.rectangle([(0, i), (WIDTH, i + 40)], fill=alpha_c)
    draw.rectangle([(0, 0), (14, HEIGHT)], fill=(20, 184, 166))
    draw.rounded_rectangle([(72, 130), (268, 172)], radius=20, fill=(19, 78, 74))
    draw.text((92, 139), "APACHE 2.0 • v1.0.0", font=_load_font(17, bold=True), fill=(94, 234, 212))

    draw.text((72, 200), "OpenScamDefense", font=_load_font(68, bold=True), fill=(248, 250, 252))
    draw.text(
        (72, 294),
        "Local-first, privacy-preserving scam & phishing defense",
        font=_load_font(31, bold=False),
        fill=(148, 210, 205),
    )
    draw.text(
        (72, 342),
        "Zero cloud uploads  •  Zero telemetry  •  No mandatory paid AI APIs",
        font=_load_font(22, bold=False),
        fill=(203, 213, 225),
    )

    badges = [
        ("13 Country Packs", 72),
        ("20 Language Tags", 290),
        ("10-Tool MCP Guard", 522),
        ("PyPI • NuGet • npm", 760),
    ]
    for label, x in badges:
        w = int(draw.textlength(label, font=_load_font(18, bold=True))) + 34
        draw.rounded_rectangle([(x, 428), (x + w, 474)], radius=10, fill=(30, 41, 59), outline=(45, 212, 191), width=2)
        draw.text((x + 17, 439), label, font=_load_font(18, bold=True), fill=(241, 245, 249))

    draw.text(
        (72, 540),
        "60-Second Walkthrough — Live Browser Demo, Conversations, Recovery, Agent Guard & CLI",
        font=_load_font(20, bold=False),
        fill=(148, 163, 184),
    )
    draw.text((72, 622), "github.com/qmmughal/OpenScamDefense", font=_load_font(20, bold=True), fill=(45, 212, 191))
    img.save(path, format="PNG")


def _make_cli_card(path: Path, cli_output: str) -> None:
    img = Image.new("RGB", (WIDTH, HEIGHT), (11, 18, 28))
    draw = ImageDraw.Draw(img)

    # Terminal window frame
    draw.rounded_rectangle([(56, 44), (WIDTH - 56, HEIGHT - 76)], radius=14, fill=(15, 23, 42), outline=(51, 65, 85), width=2)
    draw.rounded_rectangle([(56, 44), (WIDTH - 56, 86)], radius=14, fill=(30, 41, 59))
    draw.rectangle([(56, 70), (WIDTH - 56, 86)], fill=(30, 41, 59))
    for i, c in enumerate([(239, 68, 68), (234, 179, 8), (34, 197, 94)]):
        draw.ellipse([(76 + i * 24, 58), (90 + i * 24, 72)], fill=c)
    draw.text((160, 54), "OpenScamDefense CLI — Offline URL Analysis (Zero Network Calls)", font=_load_font(16, bold=True), fill=(203, 213, 225))

    mono_cmd = _load_font(18, bold=True, mono=True)
    mono = _load_font(15, bold=False, mono=True)
    draw.text((82, 108), '$ openscamdefense analyze-url "https://paypa1-security-verify.xyz/signin"', font=mono_cmd, fill=(94, 234, 212))

    y = 148
    lines = [ln.rstrip() for ln in cli_output.splitlines() if ln.strip()][:23]
    for line in lines:
        color = (226, 232, 240)
        if "CRITICAL" in line or "HIGH" in line:
            color = (252, 165, 165)
        elif "Recommended" in line or "Limitations" in line:
            color = (253, 224, 71)
        elif line.startswith("┌") or line.startswith("├") or line.startswith("└") or line.startswith("│"):
            color = (148, 163, 184)
        draw.text((82, y), line[:104], font=mono, fill=color)
        y += 21

    img.save(path, format="PNG")
    _add_caption_bar(path, "CLI", "Offline command-line inspection — zero outbound socket or DNS requests")


def _make_outro_card(path: Path) -> None:
    img = Image.new("RGB", (WIDTH, HEIGHT), (11, 23, 38))
    draw = ImageDraw.Draw(img)
    draw.rectangle([(0, 0), (14, HEIGHT)], fill=(20, 184, 166))

    draw.text((72, 92), "Install & Try OpenScamDefense v1.0.0", font=_load_font(48, bold=True), fill=(248, 250, 252))
    draw.text((72, 158), "Apache 2.0  •  Self-hostable  •  LOW risk never guarantees safety", font=_load_font(22), fill=(148, 210, 205))

    rows = [
        ("PyPI (Core CLI & API)", "pip install openscamdefense"),
        ("PyPI (Python SDK)", "pip install openscamdefense-sdk"),
        ("NuGet (.NET 10 SDK)", "dotnet add package OpenScamDefense.Sdk"),
        ("npm (TypeScript SDK)", "npm install @qmmughal/openscamdefense-sdk"),
        ("Live Zero-Upload Demo", "huggingface.co/spaces/qmmughal/OpenScamDefense"),
        ("GitHub & 10 Starter Issues", "github.com/qmmughal/OpenScamDefense"),
    ]
    y = 228
    for label, cmd in rows:
        draw.rounded_rectangle([(72, y), (WIDTH - 72, y + 58)], radius=10, fill=(22, 35, 53), outline=(45, 71, 96), width=1)
        draw.text((96, y + 16), label, font=_load_font(19, bold=True), fill=(94, 234, 212))
        draw.text((430, y + 17), cmd, font=_load_font(20, bold=False, mono=True), fill=(241, 245, 249))
        y += 72

    img.save(path, format="PNG")


def _capture_ui_scenes(tmp: Path) -> List[Tuple[Path, float]]:
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(SPACE_DIR))

    class _QuietHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(SPACE_DIR), **kwargs)

        def log_message(self, format, *args):  # noqa: A002
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _QuietHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}/index.html"

    scenes: List[Tuple[Path, float]] = []

    intro = tmp / "01_intro.png"
    _make_intro_card(intro)
    scenes.append((intro, 5.0))

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, channel="chrome")
            page = browser.new_page(viewport={"width": WIDTH, "height": HEIGHT}, device_scale_factor=1)
            page.goto(base_url, wait_until="networkidle")
            page.wait_for_timeout(400)

            # Scroll helper so the result card starts clearly near the top above the caption bar
            def _scroll_to(selector: str, pad: int = 24) -> None:
                page.evaluate(
                    f"""() => {{
                        const el = document.querySelector('{selector}');
                        if (el) {{
                            const y = el.getBoundingClientRect().top + window.scrollY - {pad};
                            window.scrollTo(0, Math.max(0, y));
                        }}
                    }}"""
                )
                page.wait_for_timeout(250)

            # Scene 2: Fake Bank SMS -> Critical Risk
            page.click('button[data-example="phishing"]')
            page.click('button[type="submit"]')
            page.wait_for_selector("#result-card:not(.hidden)")
            _scroll_to("#result-card")
            s2 = tmp / "02_bank_sms.png"
            page.screenshot(path=str(s2))
            _add_caption_bar(s2, "1 / 7  TEXT", "Fake Bank SMS — explainable risk indicators & actions (zero uploads)")
            scenes.append((s2, 8.0))

            # Scene 3: Lookalike URL -> Critical Risk
            page.evaluate("window.scrollTo(0, 0)")
            page.click('button[data-example="url"]')
            page.click('button[type="submit"]')
            page.wait_for_selector("#result-card:not(.hidden)")
            _scroll_to("#result-card")
            s3 = tmp / "03_url.png"
            page.screenshot(path=str(s3))
            _add_caption_bar(s3, "2 / 7  URL", "Offline lookalike / typosquat detection — suspicious links are never opened")
            scenes.append((s3, 6.0))

            # Scene 4: Legitimate 2FA Notice -> LOW Risk + non-guarantee disclaimer
            page.evaluate("window.scrollTo(0, 0)")
            page.click('button[data-example="legit"]')
            page.click('button[type="submit"]')
            page.wait_for_selector("#result-card:not(.hidden)")
            _scroll_to("#result-card")
            s4 = tmp / "04_legit.png"
            page.screenshot(path=str(s4))
            _add_caption_bar(s4, "3 / 7  HONESTY", "Legitimate 2FA notice stays LOW — explicitly never a guarantee of safety")
            scenes.append((s4, 6.0))

            # Scene 5: Conversation Analyzer
            page.evaluate("window.scrollTo(0, 0)")
            page.click('button[data-tab="conversation"]')
            page.click("#conv-demo-btn")
            page.click("#conv-btn")
            page.wait_for_selector("#conv-out:not(.hidden)")
            _scroll_to("#conv-out")
            s5 = tmp / "05_conversation.png"
            page.screenshot(path=str(s5))
            _add_caption_bar(s5, "4 / 7  CHAT", "Multi-turn conversation timeline flags grooming, secrecy & urgency escalation")
            scenes.append((s5, 7.0))

            # Scene 6: Country Packs + Recovery + Dark Mode
            page.evaluate("window.scrollTo(0, 0)")
            page.click('button[data-tab="countries"]')
            page.click("#country-demo-btn")
            page.click("#country-btn")
            page.wait_for_selector("#country-out:not(.hidden)")
            _scroll_to("#country-out")
            s6 = tmp / "06_countries.png"
            page.screenshot(path=str(s6))
            _add_caption_bar(s6, "5 / 7  GLOBAL", "13 regional country packs & 20 language/script tags (including Roman Urdu)")
            scenes.append((s6, 6.0))

            page.evaluate("window.scrollTo(0, 0)")
            page.click("#dark-mode-btn")
            page.click('button[data-tab="recovery"]')
            page.click("#rec-btn")
            page.wait_for_selector("#rec-out:not(.hidden)")
            _scroll_to("#rec-out")
            s7 = tmp / "07_recovery_dark.png"
            page.screenshot(path=str(s7))
            _add_caption_bar(s7, "6 / 7  SAFETY", "Dark Mode + Accessible Recovery Assistant (8 scenarios, zero secret collection)")
            scenes.append((s7, 6.0))

            # Scene 7: OpenScamGuard AI Agent Policy Sandbox
            page.evaluate("window.scrollTo(0, 0)")
            page.click('button[data-tab="guard"]')
            page.click("#guard-secret-btn")
            page.click("#guard-btn")
            page.wait_for_selector("#guard-out:not(.hidden)")
            _scroll_to("#guard-out")
            s8 = tmp / "08_guard.png"
            page.screenshot(path=str(s8))
            _add_caption_bar(s8, "7 / 7  MCP", "OpenScamGuard blocks seed-phrase leaks & requires approval for sensitive actions")
            scenes.append((s8, 6.0))

            browser.close()
    finally:
        server.shutdown()
        server.server_close()

    # Scene 8: Real CLI output + Outro
    cli_proc = subprocess.run(
        [
            str(ROOT / ".venv" / "Scripts" / "openscamdefense.exe"),
            "analyze-url",
            "https://paypa1-security-verify.xyz/signin",
        ],
        capture_output=True,
        text=True,
        check=False,
        encoding="utf-8",
        errors="replace",
    )
    cli_img = tmp / "09_cli.png"
    _make_cli_card(cli_img, cli_proc.stdout or cli_proc.stderr)
    scenes.append((cli_img, 5.0))

    outro = tmp / "10_outro.png"
    _make_outro_card(outro)
    scenes.append((outro, 5.0))

    # Sanity check: total duration = 60.0s
    return scenes


def _encode_video_and_gif(scenes: List[Tuple[Path, float]], mp4_path: Path, gif_path: Path, tmp: Path) -> None:
    fade = 0.45
    inputs: List[str] = []
    filter_parts: List[str] = []

    # Because each xfade overlaps by `fade`, extend intermediate clips by `fade` so total = sum(durations)
    for idx, (path, dur) in enumerate(scenes):
        clip_dur = dur + (fade if idx < len(scenes) - 1 else 0.0)
        inputs.extend(["-loop", "1", "-t", f"{clip_dur:.3f}", "-framerate", "30", "-i", str(path)])
        filter_parts.append(f"[{idx}:v]scale={WIDTH}:{HEIGHT},format=yuv420p,setsar=1[v{idx}]")

    prev = "v0"
    offset = 0.0
    for idx in range(1, len(scenes)):
        offset += scenes[idx - 1][1]
        out_label = f"xf{idx}"
        filter_parts.append(f"[{prev}][v{idx}]xfade=transition=fade:duration={fade}:offset={offset:.3f}[{out_label}]")
        prev = out_label

    filter_complex = ";".join(filter_parts)
    cmd_mp4 = [
        "ffmpeg",
        "-y",
        *inputs,
        "-filter_complex",
        filter_complex,
        "-map",
        f"[{prev}]",
        "-c:v",
        "libx264",
        "-preset",
        "slow",
        "-crf",
        "24",
        "-pix_fmt",
        "yuv420p",
        "-movflags",
        "+faststart",
        "-t",
        "60.0",
        str(mp4_path),
    ]
    subprocess.run(cmd_mp4, check=True)

    # Compact crisp README highlight GIF (6 curated key scenes, 2.5s each = 15s total, 900px wide, 8 fps)
    gif_indices = [0, 1, 3, 4, 7, 8, 9]
    gif_dur = 2.4
    gif_fade = 0.3
    gif_inputs: List[str] = []
    gif_filters: List[str] = []
    for gi, si in enumerate(gif_indices):
        path = scenes[si][0]
        clip_dur = gif_dur + (gif_fade if gi < len(gif_indices) - 1 else 0.0)
        gif_inputs.extend(["-loop", "1", "-t", f"{clip_dur:.3f}", "-framerate", "8", "-i", str(path)])
        gif_filters.append(f"[{gi}:v]scale=900:-1:flags=lanczos,format=rgba,setsar=1[gv{gi}]")

    gprev = "gv0"
    goffset = 0.0
    for gi in range(1, len(gif_indices)):
        goffset += gif_dur
        gout = f"gxf{gi}"
        gif_filters.append(f"[{gprev}][gv{gi}]xfade=transition=fade:duration={gif_fade}:offset={goffset:.3f}[{gout}]")
        gprev = gout

    palette = tmp / "palette.png"
    gif_fc = ";".join(gif_filters)
    subprocess.run(
        [
            "ffmpeg",
            "-y",
            *gif_inputs,
            "-filter_complex",
            f"{gif_fc};[{gprev}]palettegen=max_colors=128:stats_mode=diff[pal]",
            "-map",
            "[pal]",
            str(palette),
        ],
        check=True,
    )
    subprocess.run(
        [
            "ffmpeg",
            "-y",
            *gif_inputs,
            "-i",
            str(palette),
            "-filter_complex",
            f"{gif_fc};[{gprev}][{len(gif_indices)}:v]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle[gifout]",
            "-map",
            "[gifout]",
            "-loop",
            "0",
            str(gif_path),
        ],
        check=True,
    )


def main() -> None:
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    mp4_path = ASSETS_DIR / "openscamdefense-demo-60s.mp4"
    gif_path = ASSETS_DIR / "demo.gif"

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        scenes = _capture_ui_scenes(tmp)
        total = sum(d for _, d in scenes)
        print(f"Captured {len(scenes)} scenes, target duration={total:.1f}s")
        _encode_video_and_gif(scenes, mp4_path, gif_path, tmp)
        # Keep two representative PNG frames? No—clean up temp; script generates MP4 & GIF directly.

    print(f"MP4: {mp4_path} ({mp4_path.stat().st_size / (1024 * 1024):.2f} MB)")
    print(f"GIF: {gif_path} ({gif_path.stat().st_size / (1024 * 1024):.2f} MB)")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Render authored Shellumi icons; requires Inkscape and ImageMagick 7."""

import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
SIZES = (32, 48, 64, 128, 256)
SVG_DEFS = """
<defs>
  <linearGradient id="steel" x2=".24" y2="1">
    <stop stop-color="#f4f9ff"/><stop offset=".32" stop-color="#aebdd1"/>
    <stop offset=".58" stop-color="#536981"/><stop offset=".83" stop-color="#9cb3cd"/>
    <stop offset="1" stop-color="#536477"/>
  </linearGradient>
  <linearGradient id="panel" x2=".22" y2="1">
    <stop stop-color="#41536d"/><stop offset=".42" stop-color="#233249"/>
    <stop offset="1" stop-color="#0d1727"/>
  </linearGradient>
  <linearGradient id="blue" x2=".25" y2="1">
    <stop stop-color="#a5f3ff"/><stop offset=".32" stop-color="#24beff"/>
    <stop offset=".62" stop-color="#0778e5"/><stop offset="1" stop-color="#063d99"/>
  </linearGradient>
  <linearGradient id="orange" x2="0" y2="1">
    <stop stop-color="#ffe5a1"/><stop offset=".48" stop-color="#ff9f38"/>
    <stop offset="1" stop-color="#dd5210"/>
  </linearGradient>
  <linearGradient id="tile" x2=".35" y2="1">
    <stop stop-color="#273544"/><stop offset=".54" stop-color="#18222f"/>
    <stop offset="1" stop-color="#0c1420"/>
  </linearGradient>
  <radialGradient id="glow" cx=".5" cy="1" r=".62">
    <stop stop-color="#187cff" stop-opacity=".7"/>
    <stop offset="1" stop-color="#187cff" stop-opacity="0"/>
  </radialGradient>
  <linearGradient id="beam" x1="0" y1="1" x2="1" y2="0">
    <stop stop-color="#0b85ff" stop-opacity="0"/>
    <stop offset="1" stop-color="#54d9ff" stop-opacity=".7"/>
  </linearGradient>
</defs>
"""

HOVER_TILE = """
<rect x="5.5" y="5.5" width="117" height="117" rx="23" fill="#080f18"
      stroke="#293d55" stroke-width="2.8"/>
<rect x="7" y="7" width="114" height="114" rx="21.5" fill="url(#tile)"
      stroke="url(#steel)" stroke-width="1.4"/>
<rect x="8" y="8" width="112" height="112" rx="20.5" fill="url(#glow)"/>
<path d="M13 28Q15 11 32 10h64q15 1 19 13" fill="none"
      stroke="#cbe5ff" stroke-opacity=".25" stroke-width="1.6"/>
"""

def node(x, y, r=5):
    """Recessed sapphire status light with a beveled bezel."""
    return f'''<circle cx="{x}" cy="{y}" r="{r + 1.5}" fill="#09263e"/>
<circle cx="{x}" cy="{y}" r="{r}" fill="url(#blue)" stroke="#49c5ff" stroke-width="1"/>
<circle cx="{x-0.8}" cy="{y-1.1}" r="{r * 0.37}" fill="#cbf5ff" opacity=".8"/>'''


def switch_body(extra):
    ports = "".join(
        f'<rect x="{x}" y="84" width="10" height="6" rx="1.6" fill="#0b1728" stroke="#94a8bf" stroke-width="1.25"/>'
        for x in (32, 47, 62, 77)
    )
    return f'''
<ellipse cx="64" cy="98" rx="48" ry="6" fill="#0c1728" opacity=".21"/>
<path d="M23 70l9-10h65l9 10" fill="url(#steel)" stroke="#2e455d" stroke-width="2.6"/>
<rect x="19" y="69" width="90" height="28" rx="7" fill="url(#steel)"
      stroke="#253c56" stroke-width="2.7"/>
<rect x="24" y="73" width="80" height="19" rx="4" fill="url(#panel)"
      stroke="#e0ecfb" stroke-opacity=".7" stroke-width="1.2"/>
<path d="M29 76h69" stroke="#cee4f9" stroke-opacity=".32" stroke-width="1.4"/>
{ports}{node(95, 85, 3)}
{extra}
'''


def cisco_bridge(color="#6ee2ff"):
    heights = (6, 11, 16, 22, 14, 9, 14, 22, 16, 11, 6)
    bars = "".join(
        f'<path d="M{x} {47-h/2:.1f}v{h}" />'
        for x, h in zip(range(35, 96, 6), heights, strict=True)
    )
    return f'''<g fill="none" stroke="#142b47" stroke-width="5.7"
  stroke-linecap="round" transform="translate(0 1)">{bars}</g>
<g fill="none" stroke="{color}" stroke-width="3.5" stroke-linecap="round">{bars}</g>'''


CISCO_SWITCH = switch_body(
    '''
<path d="M46 56h37M47 56l9-8m-9 8 9 8m26-17H47m35 0-9-8m9 8-9 8"
      fill="none" stroke="#173755" stroke-width="8.5" stroke-linecap="round" stroke-linejoin="round"/>
<path d="M46 56h37M47 56l9-8m-9 8 9 8m26-17H47m35 0-9-8m9 8-9 8"
      fill="none" stroke="url(#blue)" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>
'''
)
CISCO_IOS = switch_body(
    '''
<rect x="24" y="29" width="80" height="36" rx="9" fill="url(#steel)" stroke="#233952" stroke-width="2.5"/>
<rect x="28" y="33" width="72" height="28" rx="6" fill="url(#panel)"/>
''' + cisco_bridge()
)
CISCO_NXOS = switch_body(
    '''
<path d="M64 26l34 19-34 20-34-20z" fill="url(#steel)" stroke="#233952"
      stroke-linejoin="round" stroke-width="2.6"/>
<path d="M64 30l27 15-27 16-27-16z" fill="url(#blue)" stroke="#b1edff"
      stroke-linejoin="round" stroke-width="1.1"/>
<path d="M53 39l22 12m0-12L53 51" fill="none" stroke="#103768" stroke-width="6"
      stroke-linecap="round" transform="translate(0 1)"/>
<path d="M53 39l22 12m0-12L53 51" fill="none" stroke="#daefff" stroke-width="3.5"
      stroke-linecap="round"/>
'''
)
ESXI = f'''
<ellipse cx="64" cy="101" rx="49" ry="6" fill="#142437" opacity=".23"/>
<path d="M23 51l47-17 34 15-47 15z" fill="url(#steel)" stroke="#314a64"
      stroke-linejoin="round" stroke-width="2.5"/>
<path d="M57 62l47-13v37l-47 16z" fill="url(#panel)" stroke="#30475f"
      stroke-linejoin="round" stroke-width="2.5"/>
<path d="M23 51l34 12v39l-34-14z" fill="url(#blue)" stroke="#1f537e"
      stroke-linejoin="round" stroke-width="2.5"/>
<path d="M27 55l26 10v32L27 87z" fill="none" stroke="#9be9ff" stroke-opacity=".65" stroke-width="1.4"/>
<path d="M62 71l33-11m-33 24 33-11" stroke="#a7bdd3" stroke-width="4" stroke-linecap="round"/>
<path d="M37 47l34-12 10 4-34 12z" fill="#eef6ff" opacity=".8"/>
{node(92, 75, 3.7)}{node(92, 62, 3.7)}
'''
PROXMOX = f'''
<ellipse cx="64" cy="104" rx="47" ry="6" fill="#142437" opacity=".22"/>
<rect x="22" y="28" width="84" height="72" rx="13" fill="url(#steel)"
      stroke="#2b435c" stroke-width="2.8"/>
<rect x="27" y="33" width="74" height="62" rx="9" fill="url(#panel)" stroke="#bed0e5" stroke-width="1.15"/>
<path d="M41 46h14l10 13 10-13h14L72 67l17 19H74L65 74l-11 12H40l17-19z"
      fill="url(#orange)" stroke="#5d2e14" stroke-linejoin="round" stroke-width="2"/>
<path d="M44 48h9l12 14 12-14h8" fill="none" stroke="#ffedba" stroke-width="1.8"
      stroke-linecap="round" stroke-linejoin="round"/>
{node(34, 87, 3.2)}{node(94, 87, 3.2)}
'''
DISCOVERY = f'''
<ellipse cx="64" cy="108" rx="45" ry="7" fill="#0b2340" opacity=".22"/>
<circle cx="62" cy="61" r="44" fill="url(#steel)" stroke="#243950" stroke-width="2.6"/>
<circle cx="62" cy="61" r="37.5" fill="url(#panel)" stroke="#a4c6e5" stroke-width="1.6"/>
<path d="M62 61l-4-37a37 37 0 0 1 32 11z" fill="url(#beam)"/>
<circle cx="62" cy="61" r="26.5" fill="none" stroke="#78bfff" stroke-opacity=".57" stroke-width="1.6"/>
<circle cx="62" cy="61" r="14.5" fill="none" stroke="#78bfff" stroke-opacity=".65" stroke-width="1.6"/>
<path d="M30 61h64M62 29v64" stroke="#90d7ff" stroke-opacity=".39" stroke-width="1.5"/>
<path d="M62 61l27-27" stroke="#69daff" stroke-width="3.4" stroke-linecap="round"/>
{node(48, 43, 4.8)}{node(79, 75, 5)}{node(62, 61, 3.5)}
<path d="M26 50a38 38 0 0 1 50-25" fill="none" stroke="#ecf6ff" stroke-opacity=".8"
      stroke-linecap="round" stroke-width="1.6"/>
<path d="M96 91l15 15" stroke="#24354b" stroke-width="11" stroke-linecap="round"/>
<path d="M96 91l15 15" stroke="url(#steel)" stroke-width="7" stroke-linecap="round"/>
'''

SNIPPET_PACKAGE = """
<ellipse cx="64" cy="110" rx="49" ry="6" fill="#142437" opacity=".22"/>
<rect x="18" y="18" width="80" height="64" rx="11" fill="url(#steel)"
      stroke="#253c56" stroke-width="3"/>
<rect x="23" y="23" width="70" height="54" rx="7" fill="url(#panel)"/>
<rect x="28" y="30" width="80" height="64" rx="11" fill="url(#steel)"
      stroke="#253c56" stroke-width="3"/>
<rect x="33" y="35" width="70" height="54" rx="7" fill="url(#panel)"/>
<rect x="39" y="44" width="76" height="61" rx="11" fill="url(#blue)"
      stroke="#24476a" stroke-width="3"/>
<rect x="45" y="50" width="64" height="49" rx="6" fill="url(#panel)"
      stroke="#a0d5f8" stroke-width="1.6"/>
<path d="M64 64 54 74l10 10m25-20 10 10-10 10m-9-23-7 26"
      fill="none" stroke="#8de7ff" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/>
"""

SIDEBAR_TOGGLE = """
<ellipse cx="64" cy="100" rx="51" ry="5" fill="#10283b" opacity=".23"/>
<rect x="9" y="25" width="110" height="75" rx="14" fill="url(#steel)"
      stroke="#233b59" stroke-width="3.5"/>
<rect x="15" y="31" width="98" height="63" rx="9" fill="url(#panel)"
      stroke="#e6f1ff" stroke-width="2"/>
<path d="M26 34h20v57H26a8 8 0 0 1-8-8V42a8 8 0 0 1 8-8z" fill="url(#blue)"/>
<path d="M47 35v55" stroke="#b2d8fb" stroke-width="3.5"/>
<path d="M25 49h12m-12 11h12m-12 11h12" stroke="#d4f1ff"
      stroke-width="3.5" stroke-linecap="round"/>
<path d="M56 39h47" stroke="#a4c6ec" stroke-opacity=".5" stroke-width="2"
      stroke-linecap="round"/>
"""


JUMPSERVER = f"""
<ellipse cx="64" cy="109" rx="46" ry="6" fill="#142437" opacity=".22"/>
<rect x="17" y="24" width="94" height="76" rx="15" fill="url(#steel)"
      stroke="#253c56" stroke-width="3"/>
<rect x="23" y="30" width="82" height="63" rx="10" fill="url(#panel)"
      stroke="#d9eafa" stroke-width="1.5"/>
<path d="M37 67l16-14 14 9 23-17m-12 1 12-1-3 11" fill="none"
      stroke="#102c50" stroke-width="9" stroke-linecap="round" stroke-linejoin="round"/>
<path d="M37 67l16-14 14 9 23-17m-12 1 12-1-3 11" fill="none"
      stroke="#83dcff" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/>
<path d="M38 78h24" stroke="#a9bdd5" stroke-width="3.4" stroke-linecap="round"/>
{node(92, 78, 4)}
"""

VCENTER = f"""
<ellipse cx="64" cy="108" rx="48" ry="6" fill="#142437" opacity=".22"/>
<rect x="17" y="22" width="94" height="80" rx="14" fill="url(#steel)"
      stroke="#253c56" stroke-width="3"/>
<rect x="23" y="28" width="82" height="68" rx="9" fill="url(#panel)"
      stroke="#d9eafa" stroke-width="1.5"/>
<path d="M44 74V62h40v12m-20-17v5" stroke="#a6c9e8" stroke-width="3.8"
      fill="none" stroke-linecap="round" stroke-linejoin="round"/>
<rect x="50" y="37" width="28" height="20" rx="5" fill="url(#blue)"
      stroke="#a5e9ff" stroke-width="1.35"/>
<rect x="33" y="72" width="22" height="15" rx="4" fill="url(#steel)" stroke="#3a668d" stroke-width="1.3"/>
<rect x="73" y="72" width="22" height="15" rx="4" fill="url(#steel)" stroke="#3a668d" stroke-width="1.3"/>
{node(64, 47, 3.4)}{node(48, 79.5, 2.3)}{node(88, 79.5, 2.3)}
"""

# Hand-drawn Discovery guide artwork, readable at a 24-point heading size.
_TRUST_SHIELD = """
<path d="M64 15l40 15v31c0 25-16 42-40 54-24-12-40-29-40-54V30Z"
      fill="url(#steel)" stroke="#203852" stroke-width="3"/>
<path d="M64 22l32 13v26c0 21-12 36-32 47-20-11-32-26-32-47V35Z"
      fill="url(#panel)" stroke="#b3d2ee" stroke-width="1.7"/>
"""
DISCOVERY_SSH_TRUST = _TRUST_SHIELD + """
<path d="m45 63 13 13 25-28" fill="none" stroke="#09263e"
      stroke-width="15" stroke-linecap="round" stroke-linejoin="round"/>
<path d="m45 62 13 13 25-28" fill="none" stroke="url(#blue)"
      stroke-width="10" stroke-linecap="round" stroke-linejoin="round"/>
<path d="m45 60 13 13 25-28" fill="none" stroke="#a5f3ff"
      stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
"""
DISCOVERY_OTP = _TRUST_SHIELD + f"""
<rect x="17" y="53" width="94" height="32" rx="8" fill="url(#steel)" stroke="#254364" stroke-width="3"/>
<rect x="23" y="58" width="82" height="22" rx="5" fill="url(#panel)" stroke="#b3d2ee" stroke-width="1.4"/>
{''.join(node(x, 69, 3.4) for x in (34, 45, 56, 72, 83, 94))}
"""
DISCOVERY_CREDENTIALS = f"""
<rect x="14" y="28" width="61" height="42" rx="8" fill="url(#steel)" stroke="#243d58" stroke-width="3"/>
<rect x="19" y="33" width="51" height="32" rx="5" fill="url(#panel)"/>
<circle cx="31" cy="49" r="6.5" fill="url(#blue)" stroke="#a5f3ff" stroke-width="2"/>
<path d="M43 45h17m-17 8h13" stroke="#a7bed6" stroke-width="3.5" stroke-linecap="round"/>
<path d="M51 79v10h15" stroke="#83accd" stroke-width="3" stroke-dasharray="4 5" fill="none"/>
<rect x="58" y="63" width="56" height="41" rx="8" fill="url(#steel)" stroke="#243d58" stroke-width="3"/>
<rect x="63" y="68" width="46" height="31" rx="5" fill="url(#panel)"/>
<path d="M82 83h18m-5 0v5" fill="none" stroke="url(#blue)" stroke-width="4" stroke-linecap="round"/>
<circle cx="78" cy="83" r="5" fill="none" stroke="#8bdcff" stroke-width="3.5"/>
"""

ARTWORK = {
    "discovery_otp": DISCOVERY_OTP,
    "discovery_ssh_trust": DISCOVERY_SSH_TRUST,
    "discovery_credentials": DISCOVERY_CREDENTIALS,
    "provider_jumpserver": JUMPSERVER,
    "provider_vmware_vcenter": VCENTER,
    "discovery": DISCOVERY,
    "os_cisco_switch": CISCO_SWITCH,
    "os_cisco_ios": CISCO_IOS,
    "os_cisco_nxos": CISCO_NXOS,
    "os_vmware_esxi": ESXI,
    "os_proxmox": PROXMOX,
    "snippet_package": SNIPPET_PACKAGE,
    "sidebar_toggle": SIDEBAR_TOGGLE,
}


def source(art, hovered):
    layer = f'{HOVER_TILE}<g transform="translate(11.52 11.52) scale(.82)">{art}</g>' if hovered else art
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128">{SVG_DEFS}{layer}</svg>'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("icons", nargs="*", metavar="ICON", help="Only regenerate these icons.")
    args = parser.parse_args()
    names = args.icons or ARTWORK
    for name in names:
        if name not in ARTWORK:
            parser.error(f"unknown icon: {name}")
    inkscape = shutil.which("inkscape")
    magick = shutil.which("magick")
    if not inkscape or not magick:
        raise SystemExit("Regeneration needs Inkscape and ImageMagick 7 in PATH.")
    with tempfile.TemporaryDirectory() as temporary:
        master = Path(temporary) / "master.png"
        for name in names:
            art = ARTWORK[name]
            for state in ("regular", "hover"):
                subprocess.run(
                    [inkscape, "--pipe", "--export-width=512", "--export-type=png",
                     f"--export-filename={master}"],
                    input=source(art, state == "hover").encode(),
                    check=True,
                    stdout=subprocess.DEVNULL,
                )
                for size in SIZES:
                    target = ROOT / "icons" / str(size) / state / f"{name}.png"
                    subprocess.run(
                        [magick, str(master), "-resize", f"{size}x{size}", "-strip", f"PNG32:{target}"],
                        check=True,
                    )


if __name__ == "__main__":
    main()

# Arbella OS brand

Masters for the Arbella OS look (design `docs/specs/2026-11-04-visual-identity-design.md`). The rendered files live in
`image/mkosi.extra` and are committed; the image build does not render anything.

| Master | Renders to |
|---|---|
| `logo.svg` | `usr/share/icons/hicolor/<N>x<N>/apps/mastersos-logo.png` (16 to 512) and `scalable/apps/mastersos-logo.svg` |
| `logo-symbolic.svg` | `usr/share/icons/hicolor/symbolic/apps/mastersos-logo-symbolic.svg` |
| `wordmark.py` + `fonts/` | `usr/share/mastersos/brand/wordmark-light.svg` (outlines; devices need no font) |
| `wallpaper.html` | `usr/share/backgrounds/mastersos/mastersos-{day,night}.jpg` (3840x2400) |

Re-render after changing a master:

```bash
pip install pillow fonttools   # once
bash image/brand/render.sh     # needs Chrome or Chromium; CHROME=<path> to choose
```

`render.sh` fails when a wallpaper shows banding (`banding.py`). `image/tests/check-tree.sh` item 51 checks the outputs.

The meaning, for whoever changes these: Master is the Lord; the light where the strokes of the M meet, and the rings
spreading from the light over the hills, are influence going out into the world. The look itself carries no religious
symbol, so every school can use it.

Plus Jakarta Sans is licensed under the SIL Open Font License 1.1 (`fonts/OFL.txt`).

## The product name

The product is called Arbella OS (task 28, 2026-12-15; it replaced the earlier plan of a build-time brand config).
Everything a person sees says Arbella OS: os-release `NAME`/`PRETTY_NAME`, the wordmark, session, wallpaper and
extension names, notification titles, installer, first-run and Ventoy text, the firmware boot entry of a new install,
the downloads (`ArbellaOS-installer_*`, `ArbellaOS-ventoy_*`, the `ArbellaOS` Ventoy folder) and the command line
`arbella-os`. `image/tests/check-tree.sh` item 86 fails when the old name reaches such a place.

"MastersOS" stays as the internal code name wherever machines in the field depend on it, and is never renamed:
`ImageId`, partition labels and update file names (`MastersOS_<v>`, `MastersOS-root`), `EFI/MastersOS/` on the ESP,
`DesktopNames`, unit, directory and package names, the protocol, and key material (the MOK certificate CN
"MastersOS Secure Boot 2026", key names).

The logo, the boot splash and the wallpapers still show the M: Arbella OS 1.0 uses the wordmark alone until the owner
gives a logo.

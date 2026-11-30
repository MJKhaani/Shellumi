# Terminal fonts

Official builds provision Nerd Fonts v3.4.0 from upstream with pinned Git blob IDs:
JetBrainsMono Nerd Font Mono (default), FiraCode Nerd Font Mono, and Hack Nerd Font Mono.
The script downloads regular and bold faces and their upstream notices; it does not install system fonts.

Run `python3 scripts/provision-terminal-fonts.py` (Windows: `python scripts/provision-terminal-fonts.py`) before an offline build. Cargo never downloads fonts and an unprovisioned development build uses a system monospace fallback. The application embeds available assets and displays attribution in Settings → Font Licenses.

See [upstream license audit](https://github.com/ryanoasis/nerd-fonts/blob/v3.4.0/license-audit.md) and [Nerd Fonts](https://github.com/ryanoasis/nerd-fonts).

#!/usr/bin/env python3
"""Render a clean static landing page (index.html) for Sentinux's GitHub Pages APT & RPM repositories."""

from __future__ import annotations

import html
import os
import pathlib
import re
import sys
from datetime import UTC, datetime


def _extract_version(names: list[str], pattern: str) -> str:
    versions: list[tuple[list[int | str], str]] = []
    for name in names:
        m = re.search(pattern, name)
        if m:
            raw = m.group(1)
            key: list[int | str] = [int(x) if x.isdigit() else x for x in re.split(r"([0-9]+)", raw)]
            versions.append((key, raw))
    if not versions:
        return "latest"
    versions.sort(key=lambda item: item[0], reverse=True)
    return versions[0][1]


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: render-repo-index.py <site_dir>", file=sys.stderr)
        return 2

    site_dir = pathlib.Path(sys.argv[1])
    base_url = os.environ.get("REPO_BASE_URL", "https://airoine.github.io/sentinux").rstrip("/")
    gpg_fpr = os.environ.get("GPG_FINGERPRINT", "").strip()
    gpg_uid = os.environ.get("GPG_UID", "Sentinux Package Signing Key").strip()
    gpg_expires = os.environ.get("GPG_EXPIRES", "").strip()

    deb_names = sorted(p.name for p in (site_dir / "apt/pool/main/s/sentinux").glob("sentinux_*_all.deb"))
    rpm_names = sorted(p.name for p in (site_dir / "rpm/packages").glob("sentinux-*.rpm"))
    latest_ver = _extract_version(deb_names, r"sentinux_([^_]+)_all\.deb$")
    if latest_ver == "latest":
        latest_ver = _extract_version(rpm_names, r"sentinux-([^-]+)-")

    updated_utc = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    fpr_formatted = " ".join(gpg_fpr[i : i + 4] for i in range(0, len(gpg_fpr), 4)) if gpg_fpr else "See sentinux.asc"
    exp_badge = f" · Expires: {html.escape(gpg_expires)}" if gpg_expires else ""

    apt_cmd = (
        f"curl -fsSL {base_url}/sentinux.gpg \\\n"
        f"  | sudo tee /usr/share/keyrings/sentinux-archive-keyring.gpg >/dev/null\n"
        f"curl -fsSL {base_url}/apt/sentinux.sources \\\n"
        f"  | sudo tee /etc/apt/sources.list.d/sentinux.sources >/dev/null\n"
        f"sudo apt update\n"
        f"sudo apt install sentinux                         # Desktop (CLI + GTK 4)\n"
        f"# or: sudo apt install --no-install-recommends sentinux  # Server (CLI only)"
    )

    rpm_cmd = (
        f"sudo curl -fsSL {base_url}/rpm/sentinux.repo \\\n"
        f"  -o /etc/yum.repos.d/sentinux.repo\n"
        f"sudo dnf install sentinux                         # Workstation (CLI + GTK 4)\n"
        f"# or: sudo dnf install --setopt=install_weak_deps=False sentinux  # Server (CLI only)"
    )

    deb_list_html = "".join(
        f'<li><a href="apt/pool/main/s/sentinux/{html.escape(n)}">{html.escape(n)}</a></li>'
        for n in reversed(deb_names)
    ) or "<li>None yet</li>"
    rpm_list_html = "".join(
        f'<li><a href="rpm/packages/{html.escape(n)}">{html.escape(n)}</a></li>'
        for n in reversed(rpm_names)
    ) or "<li>None yet</li>"

    doc = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <link rel="icon" type="image/svg+xml" href="sentinux.svg" />
  <title>Sentinux — Official APT &amp; RPM Package Repositories</title>
  <style>
    :root {{
      color-scheme: light dark;
      --bg: #f6f8fa; --card: #ffffff; --fg: #1f2328; --muted: #59636e;
      --border: #d0d7de; --code-bg: #eef1f4; --accent: #0969da;
    }}
    @media (prefers-color-scheme: dark) {{
      :root {{
        --bg: #0d1117; --card: #161b22; --fg: #e6edf3; --muted: #8b949e;
        --border: #30363d; --code-bg: #0b0f14; --accent: #58a6ff;
      }}
    }}
    body {{
      margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg); color: var(--fg); line-height: 1.55;
    }}
    main {{ max-width: 860px; margin: 2.5rem auto; padding: 0 1.25rem; }}
    .card {{
      background: var(--card); border: 1px solid var(--border);
      border-radius: 10px; padding: 1.25rem 1.5rem; margin-bottom: 1.25rem;
    }}
    .hero {{ display: flex; align-items: center; gap: .85rem; margin-bottom: .35rem; }}
    .hero img {{ width: 46px; height: 46px; flex-shrink: 0; }}
    h1 {{ margin: 0; font-size: 1.85rem; }}
    h2 {{ margin: 0 0 .75rem; font-size: 1.2rem; }}
    p.meta {{ margin: 0; color: var(--muted); font-size: .95rem; }}
    pre {{
      background: var(--code-bg); border: 1px solid var(--border);
      border-radius: 8px; padding: .9rem 1rem; overflow-x: auto; font-size: .88rem;
    }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
    a {{ color: var(--accent); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    ul {{ margin: .4rem 0 0; padding-left: 1.25rem; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 1rem; }}
  </style>
</head>
<body>
  <main>
    <div class="card">
      <div class="hero">
        <img src="sentinux.svg" alt="Sentinux logo" />
        <h1>Sentinux Package Repositories</h1>
      </div>
      <p class="meta">
        Official GPG-signed <strong>APT</strong> (Ubuntu, Debian, Raspberry Pi OS) and
        <strong>DNF / RPM</strong> (Fedora) repositories for automatic updates ·
        Latest version: <strong>v{html.escape(latest_ver)}</strong> · Updated: {html.escape(updated_utc)}
      </p>
      <p style="margin-top:.75rem;">
        <a href="https://github.com/airoine/sentinux">GitHub Repository</a> ·
        <a href="https://github.com/airoine/sentinux/releases">Releases</a> ·
        <a href="https://github.com/airoine/sentinux/wiki">Documentation Wiki</a> ·
        <a href="https://github.com/airoine/sentinux/discussions">Discussions</a>
      </p>
    </div>

    <div class="card">
      <h2>Ubuntu / Debian / Linux Mint / Raspberry Pi OS (APT)</h2>
      <p class="meta">Once added, Sentinux updates automatically with <code>sudo apt update &amp;&amp; sudo apt upgrade</code>.</p>
      <pre><code>{html.escape(apt_cmd)}</code></pre>
    </div>

    <div class="card">
      <h2>Fedora (DNF)</h2>
      <p class="meta">Once added, Sentinux updates automatically with <code>sudo dnf upgrade</code>.</p>
      <pre><code>{html.escape(rpm_cmd)}</code></pre>
    </div>

    <div class="card">
      <h2>GPG Signing Key</h2>
      <p class="meta"><strong>Signer:</strong> {html.escape(gpg_uid)}{exp_badge}</p>
      <p class="meta"><strong>Fingerprint:</strong> <code>{html.escape(fpr_formatted)}</code></p>
      <p style="margin-top:.6rem;">
        Public key downloads:
        <a href="sentinux.gpg"><code>sentinux.gpg</code></a> (binary keyring for APT) ·
        <a href="sentinux.asc"><code>sentinux.asc</code></a> (ASCII-armored for DNF / verification) ·
        <a href="apt/sentinux.sources"><code>apt/sentinux.sources</code></a> ·
        <a href="rpm/sentinux.repo"><code>rpm/sentinux.repo</code></a>
      </p>
    </div>

    <div class="grid">
      <div class="card">
        <h2>Available .deb Packages</h2>
        <ul>{deb_list_html}</ul>
      </div>
      <div class="card">
        <h2>Available .rpm Packages</h2>
        <ul>{rpm_list_html}</ul>
      </div>
    </div>
  </main>
</body>
</html>
"""
    (site_dir / "index.html").write_text(doc, encoding="utf-8")
    (site_dir / ".nojekyll").write_text("", encoding="utf-8")
    print(f"Rendered {site_dir / 'index.html'} (latest v{latest_ver})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# Run from the repository root: uv run docs/build.py
# /// script
# dependencies = ["mkdocs-material==9.6.23", "mkdocs<2"]
# ///
import json
from pathlib import Path
import subprocess
import tempfile

base = 'https://rcanoff.github.io/tailcat-rust/'
repo = 'https://github.com/rcanoff/tailcat-rust'
title = 'Tailcat for Rust, Swift, Node.js and Bun'
summary = 'Connect apps behind NAT with Tailcat client and server libraries for Rust, Node.js and Bun, or the Swift client for iOS and macOS.'
# Explicit allowlist: never publish planning files or contributor instructions.
pages = {
    'index': ('Start here', 'README.md'),
    'guide': ('Run a Tailcat service', 'docs/guide.md'),
    'ios': ('Swift Tailcat client', 'docs/ios.md'),
    'javascript': ('Node.js and Bun', 'node/README.md'),
    'integrate': ('Coding agents', 'docs/integrate.md'),
}
output = Path('dist/site').resolve()
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    source = root / 'pages'
    source.mkdir()
    links = [f'# {title}', f'> {summary}', '## Documentation']
    full = []
    for slug, (label, path) in pages.items():
        text = Path(path).read_text().replace('../README.md#', repo + '#').replace('../CONTRIBUTING.md#', repo + '/blob/main/CONTRIBUTING.md#')
        if slug == 'index':
            text = text.replace(repo + '/blob/main/docs/ios.md', 'ios.md').replace(repo + '/tree/main/node#readme', 'javascript.md').replace(repo + '/blob/main/docs/guide.md', 'guide.md')
            text = text.replace('## Choose your runtime', f'## Choose your runtime\n\n{summary}', 1)
            text = text.replace('## Installation', '## API references\n\n[Tokio streams](https://docs.rs/tailcat-rust/) · [Swift DocC](/tailcat-rust/swift/documentation/tailcat/) · [TypeScript](/tailcat-rust/typescript/) · [Agent checklist](integrate.md)\n\n## Installation', 1)
        raw = text.replace('](/tailcat-rust/', f']({base}')
        for target in pages:
            raw = raw.replace(f']({target}.md)', f']({base}{target}/)')
        (source / f'{slug}.md').write_text(text + f'\n[Raw Markdown]({base}{slug}.md) · [Agent index]({base}llms.txt) · [Full text]({base}llms-full.txt)\n')
        links.append(f'- [{label}]({base}{slug}.md)')
        full.append(raw)
    for name, body in [('llms', '\n\n'.join(links)), ('llms-full', '\n\n'.join(full))]:
        (source / f'{name}.txt').write_text(body + '\n')
    (source / 'robots.txt').write_text(f'User-agent: *\nAllow: /tailcat-rust/\nSitemap: {base}sitemap.xml\n')
    theme = {'name': 'material', 'font': False, 'features': ['content.code.copy'], 'palette': [
        {'scheme': 'default', 'toggle': {'icon': 'material/weather-night', 'name': 'Dark mode'}},
        {'scheme': 'slate', 'toggle': {'icon': 'material/weather-sunny', 'name': 'Light mode'}}]}
    config = {'site_name': title, 'site_url': base, 'site_description': summary, 'repo_url': repo,
              'docs_dir': 'pages', 'site_dir': str(output), 'theme': theme, 'plugins': ['search'],
              'markdown_extensions': ['pymdownx.highlight', 'pymdownx.superfences'],
              'nav': [{label: slug + '.md'} for slug, (label, _) in pages.items()]}
    (root / 'mkdocs.yml').write_text(json.dumps(config))
    subprocess.run(['mkdocs', 'build', '--strict', '-f', str(root / 'mkdocs.yml')], check=True)
    for (slug, (label, _)), raw in zip(pages.items(), full):
        (output / f'{slug}.md').write_text(raw)
        path = output / ('' if slug == 'index' else slug) / 'index.html'
        url = base if slug == 'index' else base + slug + '/'
        schema = {'@context': 'https://schema.org', '@type': 'SoftwareSourceCode', 'name': title,
                  'codeRepository': repo, 'url': base, 'programmingLanguage': ['Rust', 'Swift', 'TypeScript']}
        meta = f'''<meta property="og:title" content="{label} · {title}">
<meta property="og:description" content="{summary}">
<meta property="og:type" content="website"><meta property="og:url" content="{url}">
<meta name="twitter:card" content="summary">
<script type="application/ld+json">{json.dumps(schema)}</script>'''
        if slug == 'index':
            meta += '\n<meta name="google-site-verification" content="NJXvpuVpmWaTDbka51msgRPQGi_gmP-KipvgF6bsCfQ" />'
        path.write_text(path.read_text().replace('</head>', meta + '</head>'))

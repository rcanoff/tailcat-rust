# From the repository root: uv run docs/build.py [--api-dir dist/api]
# /// script
# dependencies = ["mkdocs-material==9.6.23", "mkdocs<2"]
# ///
import argparse
from datetime import date
import gzip
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.parse import quote
import xml.etree.ElementTree as ET
from zipfile import ZIP_DEFLATED, ZipFile

import material
import yaml

base = 'https://rcanoff.github.io/tailcat-rust/'
repo = 'https://github.com/rcanoff/tailcat-rust'
output = Path('dist/site').resolve()
theme = Path('docs/theme').resolve()
chat_files = [Path('docs/ollama') / name for name in ('ContentView.swift', 'serve.sh', 'chat.mjs')]

# Only these documents enter navigation, search, Markdown and the sitemap.
# Keep existing public paths even when the navigation labels change.
sections = {
    '': [
        ('index', 'Home', 'Connect applications across networks with encrypted peer-to-peer TCP streams in Rust, Swift, Node.js and Bun. No VPN, account or port forwarding required.'),
    ],
    'Getting started': [
        ('what-is-tailcat', 'What is Tailcat?', 'See when to embed Tailcat in an app, which peers can listen, and what your application must handle.'),
        ('installation', 'Installation', 'Install tailcat-rust, the Tailcat Swift package or tailcat-napi. Check compiler, runtime and platform requirements.'),
        ('first-connection', 'Your first connection', 'Pair the Rust examples in two terminals, exchange keys safely and verify a complete ping and pong.'),
    ],
    'Use Cases': [
        ('node-rust-p2p', 'Node.js to Rust behind NAT', 'Connect a Node.js client to a Rust server over P2P without port forwarding, a VPN or Go. Run both apps with tailcat-napi and tailcat-rust and check relay fallback.'),
        ('iphone-ollama', 'Ollama on your iPhone', 'Chat with Ollama running on your Mac from an iPhone over cellular or Wi-Fi. Stream replies to SwiftUI through a private Node.js service without a VPN or port forwarding.'),
    ],
    'Guides': [
        ('client', 'Build a Tailcat client', 'Enroll a client identity, use an invitation and open an authenticated stream to a virtual port.'),
        ('guide', 'Run a Tailcat service', 'Run a private service behind NAT with Rust, Node.js or Bun. Admit a device and issue a Swift-compatible invitation.'),
        ('nat', 'Connect behind NAT', 'Check relay access, firewall requirements and virtual ports when connecting apps on different networks.'),
        ('iphone', 'Connect an iPhone to a desktop', 'Pair an iOS app with a desktop service and protect requests over the Swift loopback forward with mutual TLS.'),
        ('interop', 'Cross-language interoperability', 'Run a Node.js or Bun client against a Rust server and choose compatible message framing and relay settings.'),
    ],
    'Libraries': [
        ('rust', 'Rust', 'Embed a Tokio client and server with tailcat-rust. Configure admission, stream buffers, timeouts and network recovery.'),
        ('ios', 'Swift', 'Use the Tailcat Swift client on iOS and macOS. Add the signed Swift package, enroll a device and forward a TCP port.'),
        ('node', 'Node.js', 'Install the Node.js native add-on, verify it offline and handle duplex streams, backpressure and shutdown.'),
        ('bun', 'Bun', 'Install tailcat-napi with Bun, test the native binary and connect to Rust, JavaScript and Swift peers.'),
    ],
    'Concepts': [
        ('how-it-works', 'How it works', 'Follow a request from peer enrollment and relay discovery to an authenticated TCP stream and an application reply.'),
        ('security', 'Security and authentication', 'Protect invitations and device keys, authorize requests, secure Swift forwarding and revoke access.'),
        ('relays', 'Direct connections and relay fallback', 'Understand DERP relays, direct UDP paths, relay-only connections and recovery after a network change.'),
    ],
    'Reference': [
        ('api', 'API documentation', 'Find the Rust, Swift and TypeScript API references for clients, servers, listeners, streams and tunnels.'),
        ('javascript', 'JavaScript streams and errors', 'Use the shared TypeScript client and server example and look up tailcat-napi stream behavior and error codes.'),
        ('compatibility', 'Compatibility', 'Compare Tailcat implementations, supported runtimes, classic TCP compatibility and pairing constraints.'),
        ('troubleshooting', 'Troubleshooting', 'Diagnose install failures, refused invitations, failed dials, relay-only paths and incomplete replies.'),
        ('faq', 'FAQ', 'Answers about VPNs, hosting private services, browser support, relay choices and package versions.'),
    ],
    'AI agents': [
        ('integrate', 'Integration guide', 'An integration checklist for coding agents: choose the correct package, secure pairing and test delivery.'),
        ('context7', 'Context7', 'Look up /rcanoff/tailcat-rust in Context7 and ask for examples for a specific client and server pairing.'),
        ('machine-readable', 'Machine-readable docs', 'Find the raw Markdown for each article, llms.txt, llms-full.txt and the XML sitemap.'),
    ],
}


def article(slug, readme):
    path = Path(f'docs/{slug}.md')
    text = path.read_text().strip()
    sources = [path]
    # Ship the same examples tested by the packages, not independent website forks.
    if slug == 'javascript':
        sources.append(Path('node/README.md'))
        text += '\n\n## Install\n' + sources[-1].read_text().split('\n## Install\n', 1)[1]
    if slug == 'iphone-ollama':
        sources.extend(chat_files)
    if slug == 'interop':
        sources.append(Path('docs/node-rust-p2p.md'))
        client, = re.findall(r'^```js\n.*?^```$', sources[-1].read_text(), re.M | re.S)
        text += '\n\n' + client
    extras = {
        'installation': ['Installation'],
        'rust': ['Embed the library', 'Network and lifetime'],
        'compatibility': ['Choose your runtime', 'Compatibility and measurements'],
        'security': ['Security', 'License'],
    }
    if slug in extras:
        sources.append(Path('README.md'))
        for heading in extras[slug]:
            body = readme[heading]
            if heading == 'Installation':
                text += '\n\n' + body.replace('### ', '## ')
            else:
                label = 'Report a vulnerability' if heading == 'Security' else heading
                text += f'\n\n## {label}\n\n{body}'
    links = {
        '../README.md#embed-the-library': 'rust.md#embed-the-library',
        '../CONTRIBUTING.md#': repo + '/blob/main/CONTRIBUTING.md#',
        repo + '/blob/main/docs/ios.md': 'ios.md',
        repo + '/blob/main/docs/guide.md': 'guide.md',
        repo + '/tree/main/node#readme': 'javascript.md',
        repo + '#pair-two-processes': 'first-connection.md',
        repo + '#compatibility-and-measurements': 'compatibility.md#compatibility-and-measurements',
        base + 'guide/#': 'guide.md#',
    }
    for old, new in links.items():
        text = text.replace('](' + old, '](' + new)
    return text.rstrip(), sources


def revision_dates():
    # Avoid stamping every page with today's date when only one article changed.
    dates = {}
    if Path('.git').exists():
        history = subprocess.check_output([
            'git', 'log', '--format=@%cs', '--name-only', '--', 'docs', 'README.md',
            'node/README.md', 'node/index.ts', 'node/native.d.ts',
        ], text=True)
        for line in history.splitlines():
            if line.startswith('@'):
                day = line[1:]
            elif line:
                dates.setdefault(line, day)
    return dates


def write_sitemap(pages, api_dir):
    dates = revision_dates()
    sitemap = ET.Element('urlset', xmlns='http://www.sitemaps.org/schemas/sitemap/0.9')

    def add(path, changed):
        item = ET.SubElement(sitemap, 'url')
        ET.SubElement(item, 'loc').text = base + quote(path, safe='/:()')
        if changed:
            ET.SubElement(item, 'lastmod').text = changed

    for slug, sources in pages.items():
        changed = [dates.get(str(p)) or date.fromtimestamp(p.stat().st_mtime).isoformat() for p in sources]
        add('' if slug == 'index' else f'{slug}/', max(changed) if dates else None)
    if api_dir:
        for name in ('swift', 'typescript'):
            shutil.copytree(api_dir / name, output / name)
        for index in ('swift/documentation/tailcat/index.html', 'typescript/index.html'):
            if not (output / index).is_file():
                raise FileNotFoundError(f'Missing API reference: {index}')
        released = api_dir / 'swift.date'
        swift = date.fromisoformat(released.read_text().strip()).isoformat() if released.exists() else None
        js = max((dates[p] for p in ('node/index.ts', 'node/native.d.ts') if p in dates), default=None)
        for doc in sorted((output / 'swift/documentation').rglob('index.html')):
            add(doc.parent.relative_to(output).as_posix() + '/', swift)
        for doc in sorted((output / 'typescript').rglob('*.html')):
            add(doc.relative_to(output).as_posix().removesuffix('index.html'), js)
    ET.indent(sitemap)
    xml = ET.tostring(sitemap, encoding='utf-8', xml_declaration=True)
    (output / 'sitemap.xml').write_bytes(xml)
    (output / 'sitemap.xml.gz').write_bytes(gzip.compress(xml, mtime=0))


def build(source, api_dir):
    readme = {}
    for part in Path('README.md').read_text().split('\n## ')[1:]:
        heading, _, body = part.partition('\n')
        readme[heading] = body.strip()
    articles, sources, nav = {}, {}, []
    for group, pages in sections.items():
        items = [{label: slug + '.md'} for slug, label, _ in pages]
        if group:
            nav.append({group: items})
        else:
            nav.extend(items)
        for slug, label, description in pages:
            text, sources[slug] = article(slug, readme)
            heading = text.splitlines()[0].removeprefix('# ')
            meta = {'description': description, 'heading': heading}
            if slug == 'index':
                meta['hide'] = ['navigation', 'toc']
            articles[slug] = re.sub(r'\]\(([\w-]+)\.md(?=[#)])', rf']({base}\1/', text)
            # Keep the private preview on its own host, including raw files and API links.
            if api_dir:
                text = text.replace('](' + base, '](/tailcat-rust/')
            (source / f'{slug}.md').write_text('---\n' + yaml.safe_dump(meta) + '---\n\n' + text + '\n')
    # Never package dependencies, invitations or keys from a local example run.
    with ZipFile(source / 'iphone-ollama.zip', 'w', compression=ZIP_DEFLATED) as archive:
        for path in chat_files:
            archive.write(path, 'iphone-ollama/' + path.name)
    # Keep the task-oriented index in sync with the guides published above.
    index = Path('docs/llms.txt').read_text()
    targets = set(re.findall(r'\]\(([^)]+)\)', index))
    expected = {f'{slug}.md' for slug in articles} | {'llms-full.txt'}
    if targets != expected:
        raise ValueError(f'Update links in docs/llms.txt: {sorted(targets ^ expected)}')
    (source / 'llms.txt').write_text(index.replace('](', f']({base}'))
    (source / 'llms-full.txt').write_text('\n\n'.join(articles.values()) + '\n')
    (source / 'robots.txt').write_text(f'User-agent: *\nAllow: /tailcat-rust/\nSitemap: {base}sitemap.xml\n')
    # Keep unrendered Jinja templates out of documentation indexes that ingest HTML.
    overrides = shutil.copytree(theme, source.parent / 'overrides')
    for template in overrides.rglob('*.html.j2'):
        template.rename(template.with_suffix(''))
    shutil.copy(theme / 'site.css', source)
    icons = Path(material.__file__).parent / 'templates/.icons/simple'
    for name in ('rust', 'swift', 'nodedotjs', 'bun'):
        shutil.copy(icons / f'{name}.svg', source)
    config = {
        'site_name': 'Tailcat', 'site_url': base, 'repo_url': repo, 'nav': nav,
        'copyright': (
            'An independent implementation of <a href="https://github.com/tailscale/tailcat">Tailcat</a>. '
            'Not affiliated with or endorsed by Tailscale.'
        ),
        'docs_dir': str(source), 'site_dir': str(output), 'extra_css': ['site.css'],
        'plugins': ['search'], 'markdown_extensions': ['pymdownx.highlight', 'pymdownx.superfences'],
        'theme': {
            'name': 'material', 'custom_dir': str(overrides), 'font': False,
            'icon': {'logo': 'material/transit-connection-variant'},
            'features': ['navigation.tabs', 'navigation.sections', 'navigation.footer', 'content.code.copy'],
            'palette': [
                {'scheme': 'default', 'toggle': {'icon': 'material/weather-night', 'name': 'Dark mode'}},
                {'scheme': 'slate', 'toggle': {'icon': 'material/weather-sunny', 'name': 'Light mode'}},
            ],
        },
    }
    config_path = source.parent / 'mkdocs.yml'
    config_path.write_text(json.dumps(config))
    subprocess.run(['mkdocs', 'build', '--strict', '-f', config_path], check=True)
    for slug, raw in articles.items():
        (output / f'{slug}.md').write_text(raw + '\n')
    write_sitemap(sources, api_dir)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--api-dir', type=Path, help='Directory with swift/ (DocC) and typescript/ (TypeDoc) outputs')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / 'pages'
        source.mkdir()
        build(source, args.api_dir)

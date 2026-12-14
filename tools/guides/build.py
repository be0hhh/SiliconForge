"""Generate the bilingual docs, guides and demo. From the repository root run
python tools/guides/build.py to rebuild or add --check for validation only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from html import escape, unescape
from pathlib import Path
from xml.etree import ElementTree as ET

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SITE = ROOT / 'site'
BASE = 'https://siliconforge.tech'
REPO = 'https://github.com/decoded-brain/SiliconForge'
VERSION = '1.0.4'  # File links and instructions refer to this reviewed release.
TAG = 'v' + VERSION
RELEASE = REPO + '/releases/tag/' + TAG
SOURCE = REPO + '/blob/' + TAG + '/'
SITE_ID = BASE + '/#website'
SKILL_ID = BASE + '/#skill'
LANGS = ('en', 'ru')
GUIDES = json.loads((HERE / 'guides.json').read_text('utf8'))
DOCS = json.loads((HERE / 'docs.json').read_text('utf8'))
DEMOS = json.loads((HERE / 'demo.json').read_text('utf8'))
EXAMPLES = json.loads((HERE / 'examples.json').read_text('utf8'))
AUDIT = 'skills/silicon-forge/scripts/audit_hardware.py'
DEMO_LABEL = {'en': 'Interactive demo', 'ru': 'Интерактивное демо'}
ART = {'all': 'cover', 'games': 'tools', 'input': 'tools', 'network': 'tools',
       'stability': 'plan', 'quiet': 'tools', 'firmware': 'guides',
       'installation': 'cover', 'compatibility': 'guides', '': 'plan'}
RELATED = {
    'all': ['games', 'stability'], 'games': ['input', 'network'],
    'input': ['games', 'all'], 'network': ['games', 'all'],
    'stability': ['quiet', 'firmware'], 'quiet': ['stability', 'all'],
    'firmware': ['stability', 'all'],
}
VENDOR_DOCS = {
    'installation': ('https://github.com/vercel-labs/skills/blob/main/docs/commands.md',
        'Skills CLI · vercel-labs'),
    'stability': ('https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart',
        'Microsoft · Kernel-Power 41'),
    'input': ('https://learn.microsoft.com/en-us/windows-hardware/test/wpt/step-1--starting-and-stopping-a-recording-using-wpr',
        'Microsoft · Windows Performance Recorder'),
    'firmware': ('https://learn.microsoft.com/en-us/windows/wsl/troubleshooting',
        'Microsoft · WSL'),
    'network': ('https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netstat',
        'Microsoft · netstat'),
    'quiet': ('https://docs.nvidia.com/deploy/nvidia-smi/',
        'NVIDIA · nvidia-smi'),
    'games': ('https://github.com/GameTechDev/PresentMon/blob/main/README-ConsoleApplication.md',
        'Intel · PresentMon'),
}
FILES = {}


def local(lang, path=''):
    return ('/ru/' if lang == 'ru' else '/') + path


def route(row):
    section = 'docs/' if row in DOCS else 'guides/'
    return section + (row['slug'] + '/' if row['slug'] else '')


def save(path, text):
    assert path.startswith('/') and '..' not in path and path not in FILES
    FILES[path] = text.strip() + '\n'


def rich(text):
    return re.sub(r'`([^`]+)`', r'<code>\1</code>', escape(text))


def link(url, label):
    return f'<a href="{escape(url)}">{escape(label)}</a>'


def mdlink(url, label):
    return f'[{label}]({url})'


def source_links(row):
    for path in row['sources']:
        if not (ROOT / path).is_file() or not (ROOT / path).resolve().is_relative_to(ROOT):
            raise ValueError(path)
        names = {'plugin.json': 'Antigravity · plugin.json',
                 '.claude-plugin/plugin.json': 'Claude Code · plugin.json'}
        yield SOURCE + path, names.get(path, Path(path).name)
    key = row['slug'] if row in DOCS else row['case']
    if key in VENDOR_DOCS:
        yield VENDOR_DOCS[key]


def alternate(lang, path):
    root = BASE + local(lang, path)
    links = [f'<link rel="canonical" href="{root}">']
    for code in (*LANGS, 'x-default'):
        links.append(f'<link rel="alternate" hreflang="{code}" href="{BASE + local(code, path)}">')
    links.append(f'<link rel="alternate" type="text/markdown" href="{root}index.md">')
    links.append(f'<link rel="describedby" type="text/plain" href="{BASE + local(lang)}llms.txt">')
    return '\n'.join(links)


def graph(lang, path, title, description, row=None):
    ru = lang == 'ru'
    url = BASE + local(lang, path)
    home = BASE + local(lang)
    skill = {
        '@type': 'SoftwareSourceCode', '@id': SKILL_ID, 'name': 'SiliconForge',
        'alternateName': 'silicon-forge', 'url': BASE + '/', 'codeRepository': REPO,
        'version': VERSION, 'license': SOURCE + 'LICENSE',
        'programmingLanguage': ['Python', 'PowerShell'],
        'description': ('Открытый навык для ИИ-агентов, который помогает проверять и настраивать ПК с Windows 10 и 11 x64.'
                        if ru else 'An open-source AI agent skill to diagnose and tune Windows 10 and 11 x64 PCs.'),
    }
    website = {'@type': 'WebSite', '@id': SITE_ID, 'url': BASE + '/',
               'name': 'SiliconForge', 'inLanguage': list(LANGS), 'mainEntity': {'@id': SKILL_ID}}
    page = {'@type': 'WebPage', '@id': url + '#page', 'url': url, 'name': title,
            'description': description, 'inLanguage': lang,
            'isPartOf': {'@id': SITE_ID}, 'about': {'@id': SKILL_ID}}
    entities = [website, skill, page]
    if path:
        crumbs = [('SiliconForge', home)]
        if row:
            crumbs.append(('Руководства' if ru else 'Guides', home + 'guides/'))
        crumbs.append((title, url))
        entities.append({'@type': 'BreadcrumbList', '@id': url + '#trail',
                         'itemListElement': [{'@type': 'ListItem', 'position': i, 'name': name, 'item': href}
                                             for i, (name, href) in enumerate(crumbs, 1)]})
        page['breadcrumb'] = {'@id': url + '#trail'}
    if row:
        page['mainEntity'] = {'@id': url + '#article'}
        entities.append({'@type': 'TechArticle', '@id': url + '#article', 'headline': title,
                         'mainEntityOfPage': {'@id': url + '#page'}, 'inLanguage': lang,
                         'about': {'@id': SKILL_ID}, 'description': description,
                         'citation': [u for u, _ in source_links(row)]})
    elif path == 'demo/':
        page['citation'] = [SOURCE + AUDIT + '#' + demo['src'] for demo in DEMOS]
    elif path == 'guides/':
        page['@type'] = 'CollectionPage'
        page['mainEntity'] = {'@type': 'ItemList', 'itemListElement': [
            {'@type': 'ListItem', 'position': i, 'url': home + route(item), 'name': item[lang]['title']}
            for i, item in enumerate(GUIDES + DOCS, 1)]}
    else:
        page['mainEntity'] = {'@id': SKILL_ID}
    raw = json.dumps({'@context': 'https://schema.org', '@graph': entities}, ensure_ascii=False, indent=2)
    return '<script type="application/ld+json">\n' + raw.replace('<', r'\u003c') + '\n</script>'


def document(lang, path, title, description, body, row=None):
    ru = lang == 'ru'
    other = 'en' if ru else 'ru'
    home = local(lang)
    url = BASE + home + path
    label = 'Руководства' if ru else 'Guides'
    social = BASE + '/brand/social' + ('-ru' if ru else '') + '.png'
    tab = escape(title + ' | SiliconForge')
    desc = escape(description)
    switch = local(other, path)
    demo = path == 'demo/'
    assets = '<link rel="stylesheet" href="/demo.css">\n<script src="/demo.js" defer></script>' if demo else ''
    crumb = link(home, 'SiliconForge')
    if row:
        crumb += ' / ' + link(home + 'guides/', label)
    crumb += ' / ' + escape(row[lang]['label'] if row else label)
    trail = '' if demo else f'<nav aria-label="{"Путь к странице" if ru else "Breadcrumb"}">{crumb}</nav>'
    return f"""<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{tab}</title>
<meta name="description" content="{desc}">
<meta name="theme-color" content="#efeee9">
{alternate(lang, path)}
<meta property="og:type" content="{'article' if row else 'website'}">
<meta property="og:title" content="{tab}">
<meta property="og:description" content="{desc}">
<meta property="og:site_name" content="SiliconForge">
<meta property="og:url" content="{url}">
<meta property="og:locale" content="{'ru_RU' if ru else 'en_US'}">
<meta property="og:image" content="{social}">
<meta property="og:image:alt" content="{'Один навык. Весь ПК.' if ru else 'One skill. Your entire PC.'}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="{tab}">
<meta name="twitter:description" content="{desc}">
<meta name="twitter:image" content="{social}">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="icon" href="/favicon.png" sizes="64x64" type="image/png">
<link rel="stylesheet" href="/page.css?v=5">
<link rel="stylesheet" href="/guide.css">
<script src="/guide.js?v=2" defer></script>
{assets}
{graph(lang, path, title, description, row)}
</head>
<body class="manual" id="start">
<a class="skip" href="#main">{'К содержанию' if ru else 'Skip to content'}</a>
<header class="page">
  <a class="word" href="{home}"><img src="/lockup.svg" width="254" height="32" alt="SiliconForge"></a>
  <div class="go">{link(REPO, 'GitHub')}<a class="language" href="{switch}" lang="{other}" hreflang="{other}">{other.upper()}</a></div>
</header>
<main id="main" class="page">
{trail}
  {body}
</main>
<footer class="page">
  {link(home + 'guides/', label)}
  {link(home + 'demo/', DEMO_LABEL[lang]) if not demo else link(RELEASE, TAG)}
  {link(home + 'docs/installation/', 'Установка' if ru else 'Install')}
  {link(home + 'docs/compatibility/', 'Совместимость' if ru else 'Compatibility')}
  {link(home + 'docs/', 'Обновления и откат' if ru else 'Updates and recovery')}
  {link(home + path + 'index.md', 'Markdown')}
  {link('#start', 'Наверх ↑' if ru else 'Top ↑')}
</footer>
</body>
</html>"""


def head_art(asset, text):
    return f'<img class="plate" src="/brand/{asset}.webp" alt="{escape(text)}" width="960" height="680">'


def article(lang, row):
    ru = lang == 'ru'
    page = row[lang]
    path = route(row)
    home = local(lang)
    item = page['title']
    slug = row['slug']
    asset = ART[slug if row in DOCS else row['case']]
    alt = {
        'plan': ('План действий', 'Action plan'), 'tools': ('Панель диагностики', 'Diagnostics panel'),
        'guides': ('Руководство', 'Reference manual'), 'cover': ('Крышка картриджа', 'Cartridge cover')
    }[asset][0 if ru else 1] + ' SiliconForge'
    prompt = 'Запрос для ИИ-агента' if ru else 'Ask your AI agent'
    note = 'Что учесть' if ru else 'Keep in mind'
    refs = 'Исходный код и документация' if ru else 'Source code and documentation'
    more = 'По теме' if ru else 'Related reading'
    input_link = home + '?case=' + row['case'] + '#cases'
    sections = []
    md = ['# ' + item, mdlink(BASE + home + path, 'SiliconForge · ' + TAG), page['answer']]
    for i, section in enumerate(page['sections'], 1):
        body = ''.join(('<p class="command-line">' if re.fullmatch(r'`[^`]+`', p) else '<p>') +
                       rich(p) + '</p>' for p in section['body'])
        heading = section['heading']
        sections.append(f'<section id="step-{i}"><h2>{escape(heading)}</h2>{body}</section>')
        md.extend(['## ' + heading, *section['body']])
    md.extend(['## ' + prompt, '> ' + page['prompt'], '## ' + note, page['caution'], '## ' + refs])
    src = list(source_links(row))
    code_links = ''.join(f'<li>{link(u, n)}</li>' for u, n in src)
    md.append('\n'.join('- ' + mdlink(u, n) for u, n in src))
    if row in DOCS:
        related = [GUIDES[0]] + [x for x in DOCS if x != row]
    else:
        related = [x for x in GUIDES if x['case'] in RELATED[row['case']]] + [DOCS[0]]
    related_links = ''.join(link(home + route(x), x[lang]['label']) for x in related)
    md += ['## ' + more, '\n'.join('- ' + mdlink(BASE + home + route(x), x[lang]['title']) for x in related)]
    body = f"""<article>
    <div class="lead">
      <div><h1>{escape(item)}</h1><p>{rich(page['answer'])}</p></div>
      {head_art(asset, alt)}
    </div>
    <div class="chapter">
      <aside>
        <h2>{prompt}</h2>
        <blockquote>{rich(page['prompt'])}</blockquote>
        <button class="action" type="button" hidden>{'Скопировать запрос' if ru else 'Copy request'}</button>
        <span role="status"></span>
        {link(input_link, 'Другие примеры ↗' if ru else 'More examples ↗')}
      </aside>
      <div class="prose">
        {' '.join(sections)}
        <section id="limits"><h2>{note}</h2><p>{rich(page['caution'])}</p></section>
        <section class="sources" id="sources"><h2>{refs}</h2>
        <p>{link(RELEASE, 'SiliconForge ' + TAG)} · {link(REPO, 'decoded-brain/SiliconForge')}</p>
        <ul>{code_links}</ul></section>
      </div>
    </div>
    <section class="more"><h2>{more}</h2>{related_links}</section>
  </article>"""
    save(home + path + 'index.html', document(lang, path, item, page['description'], body, row))
    save(home + path + 'index.md', '\n\n'.join(md))


def demo_page(lang):
    """Expose both outcomes in HTML and Markdown. JS only switches the view."""
    ru = lang == 'ru'
    home = local(lang)
    title = ('Интерактивное демо диагностики ПК' if ru else 'Interactive PC diagnostics demo')
    desc = ('Сравните выводы SiliconForge на шести примерах. Узнайте, как Docker, объём сетевого трафика и сведения о загрузочном диске влияют на результат.'
            if ru else 'Compare six SiliconForge examples to see how Docker, TCP sample size and missing boot drive data change a Windows PC audit. No installation required.')
    note = (f'Результаты заранее рассчитаны в SiliconForge {TAG} на учебных данных. Демо не сканирует ПК и не меняет настройки.'
            if ru else f'These results were calculated with SiliconForge {TAG} using sample data. This demo never scans your PC or changes settings.')
    next_step = 'Что уточнить' if ru else 'What to ask next'
    prompt = 'Запрос для ИИ-агента' if ru else 'Ask your AI agent'
    inspect = 'Данные и исходный код' if ru else 'Inspect data and source'
    more = 'Все семь запросов ↗' if ru else 'Explore all seven requests ↗'
    md = ['# ' + title, mdlink(BASE + home + 'demo/', 'SiliconForge · ' + TAG), desc, note]
    nav = ''.join(f'<a href="#{item["key"]}" data-demo="{item["key"]}">{escape(item[lang]["tab"])}</a>'
                  for item in DEMOS)
    body = [f"""<div class="demo">
    <div class="demo-bar">
      <h1>{DEMO_LABEL[lang]} <span>{TAG}</span></h1>
      <nav aria-label="{'Примеры' if ru else 'Examples'}">{nav}</nav>
    </div>"""]
    for item in DEMOS:
        key, page = item['key'], item[lang]
        if not len(EXAMPLES[key]) == len(page['options']) == len(page['reason']) == 2:
            sys.exit(f'Demo {key} requires a pair of examples, options and explanations in {lang}.')
        src = SOURCE + AUDIT + '#' + item['src']
        source_name = 'audit_hardware.py · ' + item['src']
        request_url = home + '?case=' + item['case'] + '#cases'
        md.extend(['## ' + page['title'], page['body'], page['question']])
        options, results = [], []
        for i, sample in enumerate(EXAMPLES[key]):
            option = page['options'][i]
            reason = page['reason'][i]
            value = sample[item['field']]
            raw = json.dumps(sample, ensure_ascii=False, indent=2)
            md.extend(['### ' + option, page['signal'] + ' · `' + value + '`', reason,
                       '```json\n' + raw + '\n```'])
            options.append(f'<button type="button" data-choice="{i}">{escape(option)}</button>')
            results.append(f"""<div data-result="{i}" id="{key}-{i+1}">
            <div class="readout">
              <b>{escape(option)}</b>
              <span>{escape(page['signal'])}</span>
              <code class="value">{escape(value)}</code>
              <p>{escape(reason)}</p>
            </div>
            <details><summary>{inspect}</summary>
              <pre>{escape(raw)}</pre>
              {link(src, source_name + ' ↗')}
            </details>
          </div>""")
        md.extend([mdlink(src, source_name), page['fixed'], '### ' + next_step, page['tip'],
                   '### ' + prompt, '> ' + page['prompt'], mdlink(BASE + request_url, more)])
        heading = escape(page['title']).replace('. ', '.<br>', 1)
        body.append(f"""    <section data-scenario="{key}" id="{key}" aria-labelledby="title-{key}">
      <div class="experiment">
        <div>
          <h2 id="title-{key}">{heading}</h2>
          <p class="situation">{rich(page['body'])}</p>
          <div class="question">
            <p id="question-{key}">{escape(page['question'])}</p>
            <div role="group" aria-labelledby="question-{key}" hidden>{''.join(options)}</div>
          </div>
          <div class="outcomes">{''.join(results)}</div>
        </div>
        <figure>
          {head_art(item['img'], '')}
          <figcaption>{note}</figcaption>
        </figure>
      </div>
      <div class="interpretation">
        <div>
          <h3>{next_step}</h3>
          <p>{rich(page['tip'])}</p>
          <p class="fixed">{rich(page['fixed'])}</p>
          {link(request_url, more)}
        </div>
        <aside>
          <h3>{prompt}</h3>
          <blockquote>{escape(page['prompt'])}</blockquote>
          <button class="action" type="button" hidden>{'Скопировать запрос' if ru else 'Copy request'}</button>
          <span role="status"></span>
        </aside>
      </div>
    </section>""")
    body.append('  </div>')
    save(home + 'demo/index.html', document(lang, 'demo/', title, desc, '\n'.join(body)))
    save(home + 'demo/index.md', '\n\n'.join(md))


def catalog(lang):
    ru = lang == 'ru'
    home = local(lang)
    title = 'Диагностика ПК с ИИ' if ru else 'PC diagnostics with AI'
    desc = ('Руководства по диагностике ПК с SiliconForge. Выберите симптом, начните с готового запроса и проверьте выводы агента по данным Windows.'
            if ru else 'SiliconForge guides for diagnosing a Windows PC with an AI agent. Pick a symptom, try a sample request and check the evidence behind the answer.')
    intro = ('Выберите симптом. В каждом руководстве есть пример запроса для SiliconForge, способ проверить выводы агента и ссылки на исходный код.'
             if ru else 'Start with a symptom. Each SiliconForge guide includes a request you can give your agent, a way to check its answer and links to the source code.')
    jump = 'Установка и настройка' if ru else 'Setup and recovery'
    alt = 'Руководство SiliconForge' if ru else 'SiliconForge reference manual'
    body = f'<div class="lead"><div><h1>{title}</h1><p>{intro}</p></div>{head_art("guides", alt)}</div>'
    md = ['# ' + title, mdlink(BASE + home + 'guides/', 'SiliconForge · ' + TAG), desc]
    for section, items in [('Разбор задач' if ru else 'Troubleshooting', GUIDES), (jump, DOCS)]:
        body += f'<section class="directory"><h2>{section}</h2><ol>'
        md.append('## ' + section)
        for entry in items:
            target = home + route(entry)
            label = entry[lang]['title']
            body += f'<li><a href="{target}"><span>{escape(label)}</span><span aria-hidden="true">↗</span></a></li>'
            md.append('- ' + mdlink(BASE + target, label))
        body += '</ol></section>'
    save(home + 'guides/index.html', document(lang, 'guides/', title, desc, body))
    save(home + 'guides/index.md', '\n\n'.join(md))


def home_page(lang):
    """Retain the hand-authored landing page. Only metadata is generated."""
    ru = lang == 'ru'
    home = local(lang)
    file = home + 'index.html'
    html = (SITE / file[1:]).read_text('utf8')
    title = unescape(re.search(r'<title>(.+?)</title>', html)[1])
    desc = unescape(re.search(r'<meta name="description" content="(.+?)">', html)[1])
    start = html.index('<link rel="canonical"')
    end = html.index('<meta property="og:type"')
    html = html[:start] + alternate(lang, '') + '\n' + html[end:]
    start = html.index('<script type="application/ld+json">')
    end = html.index('</script>', start) + len('</script>')
    html = html[:start] + graph(lang, '', title, desc) + html[end:]
    save(file, html)

    info = ('SiliconForge — открытый навык для ИИ-агентов, который помогает проверить и настроить весь ПК с Windows. Сам сайт не сканирует компьютер.'
            if ru else 'SiliconForge is an open-source AI agent skill for diagnosing and tuning a Windows PC. The website itself does not scan the computer.')
    md = ['# SiliconForge', info, mdlink(BASE + home, title), mdlink(BASE + home + 'demo/', DEMO_LABEL[lang]),
          'Windows 10 / 11 x64 · Python 3 · PowerShell 5.1 / 7+ · Codex, Claude Code, Antigravity, Cursor',
          '## Установка' if ru else '## Install',
          '```sh\nnpx skills add decoded-brain/SiliconForge\n```',
          DOCS[0][lang]['sections'][0]['body'][-1], DOCS[-1][lang]['answer'],
          '## Примеры запросов' if ru else '## Sample requests']
    for entry in GUIDES:
        href = home + route(entry)
        assert 'href="' + href + '"' in html, href
        example = re.search(r'<textarea [^>]*id="ask-' + entry['case'] + r'"[^>]*>([^<]+)</textarea>', html)
        md.extend(['### ' + mdlink(BASE + href, entry[lang]['label']), '> ' + unescape(example[1])])
    md += ['## Документация' if ru else '## Documentation',
           '\n'.join('- ' + mdlink(BASE + home + route(item), item[lang]['title']) for item in DOCS),
           mdlink(REPO, 'GitHub') + ' · ' + mdlink(RELEASE, TAG) + ' · ' + mdlink(SOURCE + 'LICENSE', 'MIT')]
    save(home + 'index.md', '\n\n'.join(md))


def agent_files(lang):
    home = local(lang)
    ru = lang == 'ru'
    other = 'en' if ru else 'ru'
    text = ['# SiliconForge', '', '> ' + FILES[home + 'index.md'].split('\n\n')[1], '',
            'Windows 10 / 11 x64 · Python 3 · PowerShell 5.1 / 7+ · ' + TAG,
            '', '## Документация' if ru else '## Documentation', '',
            '- ' + mdlink(BASE + home + 'index.md', 'Обзор и примеры' if ru else 'Overview and examples'),
            '- ' + mdlink(BASE + home + 'demo/index.md', DEMO_LABEL[lang])]
    for items in [DOCS, GUIDES]:
        if items == GUIDES:
            text += ['', '## Диагностика' if ru else '## Troubleshooting', '']
        for entry in items:
            text.append('- ' + mdlink(BASE + home + route(entry) + 'index.md', entry[lang]['title']))
    text += ['', '## Источники' if ru else '## Sources', '',
             '- ' + mdlink(REPO, 'GitHub · decoded-brain/SiliconForge'),
             '- ' + mdlink(SOURCE + 'skills/silicon-forge/SKILL.md', 'SKILL.md · ' + TAG),
             '- ' + mdlink(SOURCE + 'LICENSE', 'MIT'),
             '', '## Optional', '',
             '- ' + mdlink(BASE + home + 'llms-full.txt', 'Полный текст' if ru else 'All articles in one file'),
             '- ' + mdlink(BASE + local(other) + 'llms.txt', 'English' if ru else 'Русский')]
    save(home + 'llms.txt', '\n'.join(text))
    full = [FILES[home + 'index.md'].strip(), FILES[home + 'demo/index.md'].strip()]
    for entry in DOCS + GUIDES:
        full.append(FILES[home + route(entry) + 'index.md'].strip())
    save(home + 'llms-full.txt', '\n\n---\n\n'.join(full))


def discovery():
    items = ['', 'guides/', 'demo/'] + [route(row) for row in GUIDES + DOCS]
    xml = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">']
    marker = '# Generated Markdown links'
    headers = (SITE / '_headers').read_text('utf8').split(marker)[0].rstrip()
    extra = [marker, '', '/*.md', '  Content-Type: text/markdown; charset=utf-8']
    for path in items:
        for lang in LANGS:
            url = BASE + local(lang, path)
            xml.extend(['  <url>', f'    <loc>{url}</loc>'])
            for code in (*LANGS, 'x-default'):
                href = BASE + local(code, path)
                xml.append(f'    <xhtml:link rel="alternate" hreflang="{code}" href="{href}"/>')
            xml.append('  </url>')
            extra.extend(['', local(lang, path) + 'index.md', f'  Link: <{url}>; rel="canonical"'])
    xml.append('</urlset>')
    ET.fromstring('\n'.join(xml))
    save('/sitemap.xml', '\n'.join(xml))
    save('/_headers', headers + '\n\n' + '\n'.join(extra))


def validate():
    """Fail on orphaned pages, duplicate metadata, or missing public resources."""
    urls = [node.text for node in ET.fromstring(FILES['/sitemap.xml']).findall('{*}url/{*}loc')]
    planned = {BASE + p.removesuffix('index.html') for p in FILES if p.endswith('index.html')}
    existing = {BASE + '/' + p.relative_to(SITE).as_posix().removesuffix('index.html')
                for p in SITE.rglob('index.html')}
    if len(urls) != len(planned) or set(urls) != planned or existing - planned:
        sys.exit('Unexpected or duplicate sitemap entries. Check existing pages and article slugs.')
    for field in ('title', 'description'):
        values = []
        for url in urls:
            html = FILES[url.removeprefix(BASE) + 'index.html']
            pattern = '<title>(.+?)</title>' if field == 'title' else '<meta name="description" content="(.+?)">'
            values.append(re.search(pattern, html)[1])
        if len(set(values)) != len(values):
            sys.exit('Duplicate ' + field)
    for asset in set(ART.values()):
        if not (SITE / 'brand' / (asset + '.webp')).is_file():
            sys.exit('Missing illustration ' + asset)
    for lang in LANGS:
        root = local(lang)
        queue, reached = [root], {root}
        while queue:
            page = FILES[queue.pop() + 'index.html']
            for dest in re.findall(r'<a [^>]*href="(/[^"#?]*)"', page):
                if dest in reached or not dest.endswith('/') or (dest.startswith('/ru/') != (lang == 'ru')):
                    continue
                if BASE + dest not in planned:
                    sys.exit('Unknown internal page ' + dest)
                queue.append(dest)
                reached.add(dest)
        if len(reached) * len(LANGS) != len(urls):
            sys.exit('Missing internal links in ' + lang)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='Fail if generated files are out of date.')
    args = parser.parse_args()
    audit = (ROOT / AUDIT).read_bytes().replace(b'\r\n', b'\n')
    if (EXAMPLES['synthetic'] is not True or EXAMPLES['version'] != VERSION
            or EXAMPLES['source_sha256'] != hashlib.sha256(audit).hexdigest()):
        sys.exit('Verify the demo fixtures and source line references for this release.')
    if json.loads((ROOT / 'plugin.json').read_text('utf8'))['version'] != VERSION:
        print('A different skill version is available. Review the guide content and release links.')
    for lang in LANGS:
        home_page(lang)
        demo_page(lang)
        catalog(lang)
        for row in GUIDES + DOCS:
            article(lang, row)
        agent_files(lang)
    discovery()
    validate()
    stale = []
    for path, body in FILES.items():
        target = SITE / path.lstrip('/')
        if not target.is_file() or target.read_text('utf8') != body:
            stale.append(path)
            if not args.check:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(body, encoding='utf8', newline='\n')
    if args.check and stale:
        sys.exit('Run python tools/guides/build.py to update ' + ', '.join(stale))
    print(f'{len(FILES)} files checked, {len(stale)} updated.')


if __name__ == '__main__':
    main()

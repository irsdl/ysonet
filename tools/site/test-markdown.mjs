import test from 'node:test';
import assert from 'node:assert/strict';
import {unified} from '@astrojs/markdown-remark';
import {canonicalMarkdown} from './markdown.mjs';
const manifest = {documents: {'docs/source.md': 'source', 'docs/guide.md': 'guide'},
  assets: {'docs/logo.svg': 'assets/logo.svg'}, publicFiles: ['docs/other.md', 'docs/archived-references/README.md'],
  base: '/project/', repository: 'https://github.com/irsdl/ysonet', repositoryBranch: 'master', sourceRef: 'a'.repeat(40)};
const renderer = await unified({smartypants: false, remarkPlugins: [[canonicalMarkdown, manifest]]})
  .createRenderer({syntaxHighlight: false});
const render = text => renderer.render(text, {frontmatter: {source: 'docs/source.md'}});
test('structural links, reference definitions, HTML, queries, fragments and literal examples', async () => {
  const text = '# Title.NET\n\n[Guide][g]\n\n[g]: guide.md?q=a#heading\n\n![Logo](logo.svg)\n\n' +
    '<a href="other.md#topic">Source</a>\n\n<img src="logo.svg" alt="Logo">\n\n' +
    '`[literal](guide.md)`\n\n```xml\n<root xmlns="http://example.test/ns">[literal](guide.md)</root>\n```\n\n' +
    'https://example.com/?q=guide.md\n\n## Repeated & heading\n\n## Repeated & heading';
  const {code} = await render(text);
  assert.ok(code.includes('href="/project/guide/?q=a#heading"'));
  assert.ok(code.includes('src="/project/assets/logo.svg"'));
  assert.ok(code.includes('/blob/master/docs/other.md#topic'));
  assert.ok(code.includes('[literal](guide.md)'));
  assert.ok(code.includes('http://example.test/ns'));
  assert.ok(code.includes('https://example.com/?q=guide.md'));
  assert.ok(code.includes('id="titlenet"'));
  assert.ok(code.includes('id="repeated--heading-1"'));
  assert.ok(!code.includes('<h1'));
});
test('archive files and directories link to their public branch independent of the checkout', async () => {
  const {code} = await render('[Index](archived-references/README.md) and [folder](archived-references/)');
  assert.ok(code.includes('href="https://github.com/irsdl/ysonet/blob/master/docs/archived-references/README.md"'));
  assert.ok(code.includes('href="https://github.com/irsdl/ysonet/tree/master/docs/archived-references"'));
});
test('broken links and unapproved images fail instead of falling back to stale content', async () => {
  await assert.rejects(render('[bad](missing.md)'), /Missing or unpublished/);
  await assert.rejects(render('![bad](other.md)'), /Image must be explicitly published/);
});

test('module notes resolve canonical links, referenced citations and diagrams under a project path', async () => {
  const researchSource = 'docs/module-research/gadget/Example.md';
  const moduleManifest = {...manifest, documents: {...manifest.documents,
    [researchSource]: 'catalog/gadget/example', 'docs/module-research/plugin/Example.md': 'catalog/plugin/example'}};
  const moduleRenderer = await unified({remarkPlugins: [[canonicalMarkdown, moduleManifest]]})
    .createRenderer({syntaxHighlight: false});
  const renderModule = body => moduleRenderer.render(body, {frontmatter: {researchSource, generated: true}});
  const moduleNote = body => renderModule('## Research\n\n### How it works\n\n' +
    '1. **Stored value** A date is saved.\n2. **Displayed value** The reader displays the date.\n\n' + body);
  const {code} = await moduleNote('[Related](../plugin/Example.md)\n\n[Credit](../plugin/Example.md#project-credits)\n\n![Diagram](../../logo.svg)\n\n' +
    '[Report][paper]\n\n[paper]: https://example.org/report');
  assert.ok(code.includes('href="/project/catalog/plugin/example/#research"'));
  assert.ok(code.includes('href="/project/catalog/plugin/example/#project-credits"'));
  assert.ok(code.includes('src="/project/assets/logo.svg"'));
  assert.ok(code.includes('aria-label="Report (opens in a new tab)"'));
  assert.ok(code.includes('<figure'));
  assert.ok(code.includes('class="research-flow-arrow"'));
  assert.ok(code.includes('<strong>Stored value</strong>'));
  const illustrated = await renderModule('## Research\n\n### How it works\n\n![Two distinct keys](../../logo.svg)');
  assert.match(illustrated.code, /<figure[^>]*>[\s\S]*?<img[^>]+alt="Two distinct keys"/);
  const prose = await renderModule('## Research\n\nText only.');
  assert.ok(!prose.code.includes('<figure'));
  await assert.rejects(renderModule('## Research\n\n### How it works\n\n1. First\n2. Next'), /Expected a bold label/);
  await assert.rejects(moduleNote('[Stale](Removed.md)'), /Unknown public module note/);
});

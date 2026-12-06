import path from 'node:path';
import {parseFragment} from 'parse5';

function researchDiagram(tree, source) {
  const blocks = tree.children;
  const heading = (node, depth, title) => node?.type === 'heading' && node.depth === depth &&
    node.children.length === 1 && node.children[0].value === title;
  const research = blocks.findIndex(node => heading(node, 2, 'Research'));
  if (research < 0) return;
  const end = blocks.findIndex((node, i) => i > research && node.type === 'heading' && node.depth <= 2);
  const start = blocks.findIndex((node, i) => i > research && (end < 0 || i < end) && heading(node, 3, 'How it works'));
  if (start < 0) return;
  const diagram = blocks[start + 1];
  const illustration = diagram?.type === 'paragraph' && diagram.children.length === 1 &&
    diagram.children[0].type === 'image' && diagram.children[0].alt?.trim();
  if (!illustration) {
    if (diagram?.type !== 'list' || !diagram.ordered) return;
    if (diagram.children.length < 2) throw new Error(`Expected two or more steps in ${source}`);
    diagram.data = {hProperties: {className: 'research-flow', role: 'list'}};
    for (const [index, item] of diagram.children.entries()) {
      const [paragraph] = item.children;
      if (item.children.length !== 1 || paragraph?.type !== 'paragraph' ||
          paragraph.children[0]?.type !== 'strong' || paragraph.children.length < 2)
        throw new Error(`Expected a bold label and explanation for step ${index + 1} in ${source}`);
      if (index < diagram.children.length - 1) paragraph.children.push({type: 'html', value:
        '<svg class="research-flow-arrow" aria-hidden="true" focusable="false" viewBox="0 0 24 16"><path d="M1 8h20m-6-6 6 6-6 6" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>'});
    }
  }
  // Keep list items, links, code and image alt text as native Markdown nodes inside the figure.
  blocks[start + 1] = {type: 'blockquote', data: {hName: 'figure',
    hProperties: {className: 'research-diagram', ariaLabelledBy: 'how-it-works'}}, children: [diagram]};
}

// Work on syntax nodes: examples, fenced code and literal URLs are never rewritten.
export function canonicalMarkdown(manifest) {
  return (tree, file) => {
    const frontmatter = file.data.astro?.frontmatter;
    const note = frontmatter?.researchSource;
    const source = note || frontmatter?.source;
    if (!source || (frontmatter.generated && !note) || !(source in manifest.documents)) return;
    if (note) researchDiagram(tree, source);
    const publicFiles = new Set(manifest.publicFiles);
    function rewrite(value, image = false) {
      if (/^(?:[a-z][a-z\d+.-]*:|\/\/|#)/i.test(value)) return value;
      const parts = value.match(/^([^?#]*)(.*)$/);
      if (!parts[1]) return value;
      const target = path.posix.normalize(parts[1].startsWith('/') ? decodeURIComponent(parts[1]).slice(1)
        : path.posix.join(path.posix.dirname(source), decodeURIComponent(parts[1]))).replace(/\/$/, '');
      if (manifest.documents[target]) {
        const anchor = note && target.startsWith('docs/module-research/') && !parts[2].includes('#') ? '#research' : '';
        return manifest.base + manifest.documents[target] + '/' + parts[2] + anchor;
      }
      if (manifest.assets[target]) return manifest.base + manifest.assets[target] + parts[2];
      if (target.startsWith('docs/module-research/')) throw new Error(`Unknown public module note: ${source}: ${target}`);
      if (image) throw new Error(`Image must be explicitly published: ${source}: ${target}`);
      const file = publicFiles.has(target);
      if (!file && !manifest.publicFiles.some(p => p.startsWith(target + '/')))
        throw new Error(`Missing or unpublished repository target: ${source}: ${target}`);
      const route = file ? 'blob' : 'tree';
      return `${manifest.repository}/${route}/${manifest.repositoryBranch}/` + target.split('/').map(encodeURIComponent).join('/') + parts[2];
    }
    const text = node => node.value ?? (node.children || []).map(text).join('');
    const used = new Set();
    const citations = [];
    const definitions = new Map();
    function rewriteHtml(value) {
      const replacements = [];
      function walk(node) {
        if (['a', 'img'].includes(node.tagName)) {
          for (const attr of node.attrs || []) {
            if (!(node.tagName === 'a' && attr.name === 'href') && !(node.tagName === 'img' && attr.name === 'src')) continue;
            const location = node.sourceCodeLocation?.attrs?.[attr.name];
            if (!location) continue;
            const url = rewrite(attr.value, node.tagName === 'img').replaceAll('&', '&amp;').replaceAll('"', '&quot;');
            replacements.push({start: location.startOffset, end: location.endOffset, value: `${attr.name}="${url}"`});
          }
        }
        for (const child of node.childNodes || []) walk(child);
      }
      walk(parseFragment(value, {sourceCodeLocationInfo: true}));
      for (const r of replacements.sort((a, b) => b.start - a.start)) value = value.slice(0, r.start) + r.value + value.slice(r.end);
      return value;
    }
    function visit(node) {
      // Module templates already emit site-relative HTML. Their authored note uses Markdown.
      if (node.type === 'html' && !note) node.value = rewriteHtml(node.value);
      if (['link', 'image', 'definition'].includes(node.type)) node.url = rewrite(node.url, node.type === 'image');
      if (note && node.type === 'definition' && !definitions.has(node.identifier)) definitions.set(node.identifier, node.url);
      if (note && ['link', 'linkReference'].includes(node.type)) citations.push(node);
      if (node.type === 'heading' && !note) {
        // Preserve old public heading IDs, including punctuation and duplicate suffixes.
        const base = text(node).toLowerCase().replace(/[^\p{L}\p{N}_\-\s]/gu, '').replace(/[ \t]/g, '-');
        let id = base, n = 0;
        while (used.has(id)) id = base + '-' + (++n);
        used.add(id);
        node.data = {...node.data, hProperties: {...node.data?.hProperties, id}};
        if (node.depth === 1) {
          // Starlight supplies the visible H1. Keep the canonical title's deep link.
          node.type = 'html'; node.value = `<span id="${id}"></span>`; delete node.children;
        }
      }
      for (const child of node.children || []) visit(child);
    }
    visit(tree);
    for (const node of citations) {
      const href = node.url ?? definitions.get(node.identifier);
      if (!/^https?:\/\//i.test(href)) continue;
      node.data ??= {};
      node.data.hProperties = {...node.data.hProperties, className: 'research-citation',
        target: '_blank', rel: 'noopener noreferrer', ariaLabel: text(node) + ' (opens in a new tab)'};
    }
  };
}

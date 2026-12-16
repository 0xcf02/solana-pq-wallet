// Render docs/WHITEPAPER.md to HTML (markdown-it + KaTeX + Mermaid), then to PDF with headless Chrome.
//
//   cd scripts/whitepaper-pdf && npm ci && node build.mjs ../../docs/WHITEPAPER.md ../../docs/WHITEPAPER.pdf
//
// CHROME_PATH overrides the browser (default: Chrome on Windows). The markdown is generated from
// docs/whitepaper/WHITEPAPER.src.md by scripts/render-whitepaper.mjs; render that first.
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import MarkdownIt from 'markdown-it';
import anchor from 'markdown-it-anchor';
import katexPlugin from '@vscode/markdown-it-katex';

const here = dirname(fileURLToPath(import.meta.url));
const [src, out] = process.argv.slice(2);
const md = new MarkdownIt({ html: true, linkify: true, typographer: false });
md.use(katexPlugin.default ?? katexPlugin, { throwOnError: false });
const slug = (s) => s.trim().toLowerCase().replace(/[^\p{L}\p{N}\s-]/gu, '').replace(/\s/g, '-');
md.use(anchor, { slugify: slug });
const fence = md.renderer.rules.fence;
md.renderer.rules.fence = (tokens, idx, opts, env, self) => {
  const t = tokens[idx];
  if (t.info.trim() === 'mermaid') return `<pre class="mermaid">${md.utils.escapeHtml(t.content)}</pre>`;
  return fence(tokens, idx, opts, env, self);
};
const body = md.render(readFileSync(src, 'utf8'));
const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Solana PQ Wallet Whitepaper</title>
<link rel="stylesheet" href="node_modules/katex/dist/katex.min.css">
<style>
@page { size: A4; margin: 16mm 14mm 18mm; }
body { font-family: "Segoe UI", Arial, sans-serif; font-size: 10pt; line-height: 1.45; color: #111; }
h1 { font-size: 20pt; margin-top: 0; } h2 { font-size: 15pt; border-bottom: 1px solid #ccc; padding-bottom: 2px; margin-top: 22px; break-after: avoid; }
h3 { font-size: 12pt; break-after: avoid; } h4 { break-after: avoid; }
table { border-collapse: collapse; width: 100%; margin: 8px 0; font-size: 8.3pt; break-inside: auto; }
th, td { border: 1px solid #bbb; padding: 3px 5px; vertical-align: top; overflow-wrap: anywhere; }
th { background: #f0f0f0; } tr { break-inside: avoid; }
code { font-family: Consolas, "Courier New", monospace; font-size: 8.6pt; background: #f4f4f4; padding: 0 2px; overflow-wrap: anywhere; }
pre { background: #f6f6f6; border: 1px solid #ddd; padding: 6px 8px; white-space: pre-wrap; overflow-wrap: anywhere; font-size: 8.3pt; break-inside: avoid; }
pre code { background: none; padding: 0; }
pre.mermaid { background: none; border: none; text-align: center; }
a { color: #0b4f9c; text-decoration: none; }
blockquote { border-left: 3px solid #ccc; margin-left: 0; padding-left: 10px; color: #333; }
hr { border: none; border-top: 1px solid #ddd; }
.katex { font-size: 1.02em; }
</style></head><body>${body}
<script src="node_modules/mermaid/dist/mermaid.min.js"></script>
<script>mermaid.initialize({ startOnLoad: true, theme: 'neutral', securityLevel: 'strict' });</script>
</body></html>`;
const htmlPath = resolve(here, 'whitepaper.html');
writeFileSync(htmlPath, html);
const chrome = process.env.CHROME_PATH ?? 'C:/Program Files/Google/Chrome/Application/chrome.exe';
execFileSync(chrome, [
  '--headless=new', '--disable-gpu', '--no-pdf-header-footer', '--allow-file-access-from-files',
  `--user-data-dir=${resolve(here, 'chrome-profile')}`, '--virtual-time-budget=20000',
  `--print-to-pdf=${resolve(out)}`, pathToFileURL(htmlPath).href,
], { stdio: 'inherit' });
console.log(`wrote ${out}`);

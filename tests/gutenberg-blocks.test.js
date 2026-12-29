import test from 'node:test';
import assert from 'node:assert/strict';
import { createGovernmentTestFixtures } from './fixtures/pdf-generator.js';
import { auditPdfBuffer, reflowAuditToAccessibleHtml } from '../src/engine.js';
import { convertReflowHtmlToGutenbergBlocks } from '../src/gutenberg-blocks.js';

const fixtures = createGovernmentTestFixtures();

test('Gutenberg Blocks: converts clean single-column agenda HTML into valid WP 6.x headings, paragraphs, and unordered list blocks', () => {
    const audit = auditPdfBuffer(fixtures.untaggedSingleColumnAgenda);
    const reflow = reflowAuditToAccessibleHtml(audit, { sourceLabel: 'agenda.pdf' });
    assert.equal(reflow.eligible, true);

    const gb = convertReflowHtmlToGutenbergBlocks(reflow.html);
    assert.ok(gb.byteLength > 0);
    assert.match(gb.blocksMarkup, /<!-- wp:heading \{"level":1\} -->\n<h1 class="wp-block-heading">Board of Education Regular Meeting Agenda<\/h1>\n<!-- \/wp:heading -->/);
    assert.match(gb.blocksMarkup, /<!-- wp:heading -->\n<h2 class="wp-block-heading">Action Items for Public Vote<\/h2>\n<!-- \/wp:heading -->/);
    assert.match(gb.blocksMarkup, /<!-- wp:paragraph -->\n<p>Meeting Date: November 12, 2026 at District Hall Room 204\.<\/p>\n<!-- \/wp:paragraph -->/);
    assert.match(gb.blocksMarkup, /<!-- wp:list -->\n<ul class="wp-block-list"><!-- wp:list-item -->\n<li>Approve FY2027 elementary school library textbook procurement\.<\/li>\n<!-- \/wp:list-item -->/);
    assert.equal(gb.stats.headingBlocks, 2);
    assert.equal(gb.stats.paragraphBlocks, 1);
    assert.equal(gb.stats.listBlocks, 1);
    assert.equal(gb.stats.listItemBlocks, 3);
    assert.equal(gb.stats.totalBlocks, 4);
});

test('Gutenberg Blocks: converts 3-page syllabus ordered lists with {"ordered":true}', () => {
    const audit = auditPdfBuffer(fixtures.untaggedMultiPageSyllabus);
    const reflow = reflowAuditToAccessibleHtml(audit, { sourceLabel: 'syllabus.pdf' });
    assert.equal(reflow.eligible, true);

    const gb = convertReflowHtmlToGutenbergBlocks(reflow.html);
    assert.match(gb.blocksMarkup, /<!-- wp:list \{"ordered":true\} -->\n<ol class="wp-block-list"><!-- wp:list-item -->/);
    assert.ok(gb.blocksMarkup.includes('Week One: WCAG 2.1 Perceivable and Operable principles.'));
    assert.ok(gb.blocksMarkup.includes('Week Two: Screen reader navigation with NVDA and VoiceOver.'));
    assert.equal(gb.stats.listBlocks, 1);
    assert.equal(gb.stats.listItemBlocks, 2);
});

test('Gutenberg Blocks: neutralizes XSS and HTML comment breakout payloads', () => {
    const audit = auditPdfBuffer(fixtures.xssInjectionSingleColumn);
    const reflow = reflowAuditToAccessibleHtml(audit, { sourceLabel: 'xss.pdf' });
    assert.equal(reflow.eligible, true);

    const gb = convertReflowHtmlToGutenbergBlocks(reflow.html);
    assert.ok(!gb.blocksMarkup.includes('<script>'));
    assert.ok(!gb.blocksMarkup.includes('<img '));
    assert.ok(gb.blocksMarkup.includes('&lt;script&gt;evil()&lt;/script&gt;'));

    // 即使直接向 ./gutenberg 公共导出传入恶意脚本与 HTML5 注释闭合符（--> / --!>），也必须彻底转义拦截
    const hostileFragment = '<article><p>Hello --!> --> <!-- wp:html --><script>pwn()</script><img src=x onerror=alert(1)></p></article>';
    const directGb = convertReflowHtmlToGutenbergBlocks(hostileFragment);
    assert.ok(!directGb.blocksMarkup.includes('<!-- wp:html -->'));
    assert.ok(!directGb.blocksMarkup.includes('<script>'));
    assert.ok(!directGb.blocksMarkup.includes('<img '));
    assert.ok(!directGb.blocksMarkup.includes('--!>'));
    assert.ok(directGb.blocksMarkup.includes('&lt;script&gt;pwn()&lt;/script&gt;'));
    assert.ok(directGb.blocksMarkup.includes('--!&gt;'));
    assert.ok(directGb.blocksMarkup.includes('--&gt; &lt;!-- wp:html --&gt;'));
});

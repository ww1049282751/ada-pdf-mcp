/**
 * WCAG 2.1 Level AA 单栏数字文本语义 HTML5 重排器。
 * 原则：只对干净单栏数字文本 PDF 输出确定性语义 HTML5；
 * 复杂表格、多栏、扫描图像件、加密件或无有效文本件一律诚实标记 manual_review_required: true，绝不造假。
 */

function escapeHtml(str) {
    return String(str ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function sanitizeLangCode(rawLang) {
    if (typeof rawLang !== 'string') return 'en';
    const cleaned = rawLang.trim();
    if (/^[a-zA-Z]{2,3}(-[a-zA-Z0-9]{2,8})*$/.test(cleaned)) {
        return cleaned;
    }
    return 'en';
}

function computeMedian(values) {
    if (!values.length) return 12;
    const sorted = [...values].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
}

const BULLET_RE = /^([•●◦▪▫–—\-*])\s+(.+)$/;
const ORDERED_RE = /^(\d{1,3})[.)]\s+(.+)$/;

/**
 * 将单栏有序文本块转为 WCAG 2.1 AA 语义 HTML 片段（不跳级标题、语义列表、清晰段落）。
 * @param {Array<{ pageIndex: number, x: number, y: number, fontSize: number, text: string }>} blocks
 * @param {string} fallbackTitle
 */
function buildSemanticBodyNodes(blocks, fallbackTitle) {
    const fontSizes = blocks.map((b) => b.fontSize).filter((n) => Number.isFinite(n) && n > 0);
    const bodyFontSize = computeMedian(fontSizes);

    const h1Threshold = bodyFontSize * 1.45;
    const h2Threshold = bodyFontSize * 1.18;

    const nodes = [];
    let hasH1 = false;
    let currentHeadingLevel = 1;
    let listState = null; // null | 'ul' | 'ol'

    const closeListIfOpen = () => {
        if (listState) {
            nodes.push(`</${listState}>`);
            listState = null;
        }
    };

    const sorted = [...blocks].sort((a, b) => {
        if (a.pageIndex !== b.pageIndex) return a.pageIndex - b.pageIndex;
        if (Math.abs(b.y - a.y) > 2) return b.y - a.y; // PDF Y 轴向上，页顶值大
        return a.x - b.x;
    });

    // 合并同一页、同一行（Y 差 <= 2.5pt）的碎片文本
    const lines = [];
    for (const seg of sorted) {
        const text = String(seg.text || '').replace(/\s+/g, ' ').trim();
        if (!text) continue;
        const prev = lines[lines.length - 1];
        if (prev && prev.pageIndex === seg.pageIndex && Math.abs(prev.y - seg.y) <= 2.5) {
            prev.text = `${prev.text} ${text}`.replace(/\s+/g, ' ').trim();
            prev.fontSize = Math.max(prev.fontSize, seg.fontSize || bodyFontSize);
        } else {
            lines.push({
                pageIndex: seg.pageIndex,
                x: seg.x,
                y: seg.y,
                fontSize: seg.fontSize || bodyFontSize,
                text,
            });
        }
    }

    let headingCount = 0;
    let listItemCount = 0;
    let paragraphCount = 0;

    for (const line of lines) {
        const text = line.text;
        const bulletMatch = text.match(BULLET_RE);
        const orderedMatch = text.match(ORDERED_RE);

        if (bulletMatch) {
            if (listState === 'ol') closeListIfOpen();
            if (!listState) {
                nodes.push('<ul>');
                listState = 'ul';
            }
            nodes.push(`  <li>${escapeHtml(bulletMatch[2])}</li>`);
            listItemCount += 1;
            continue;
        }

        if (orderedMatch) {
            if (listState === 'ul') closeListIfOpen();
            if (!listState) {
                nodes.push('<ol>');
                listState = 'ol';
            }
            nodes.push(`  <li>${escapeHtml(orderedMatch[2])}</li>`);
            listItemCount += 1;
            continue;
        }

        closeListIfOpen();

        const isShortHeadingCandidate = text.length <= 140 && !/[.;]$/.test(text);
        if (isShortHeadingCandidate && line.fontSize >= h1Threshold && !hasH1) {
            nodes.push(`<h1>${escapeHtml(text)}</h1>`);
            hasH1 = true;
            currentHeadingLevel = 1;
            headingCount += 1;
        } else if (isShortHeadingCandidate && line.fontSize >= h2Threshold) {
            if (!hasH1) {
                nodes.push(`<h1>${escapeHtml(text)}</h1>`);
                hasH1 = true;
                currentHeadingLevel = 1;
            } else {
                const nextLevel = line.fontSize >= h1Threshold ? 2 : Math.min(currentHeadingLevel + 1, 3);
                const level = Math.max(2, Math.min(nextLevel, 6));
                nodes.push(`<h${level}>${escapeHtml(text)}</h${level}>`);
                currentHeadingLevel = level;
            }
            headingCount += 1;
        } else {
            nodes.push(`<p>${escapeHtml(text)}</p>`);
            paragraphCount += 1;
        }
    }

    closeListIfOpen();

    if (!hasH1) {
        nodes.unshift(`<h1>${escapeHtml(fallbackTitle)}</h1>`);
        headingCount += 1;
    }

    return {
        bodyHtml: nodes.join('\n      '),
        stats: {
            bodyFontSize: Number(bodyFontSize.toFixed(1)),
            headingCount,
            paragraphCount,
            listItemCount,
            lineCount: lines.length,
        },
    };
}

/**
 * 判断并执行 WCAG 2.1 AA 语义 HTML5 重排。
 * @param {object} auditResult 来自 auditPdfBuffer 的审计对象
 * @param {object} [options]
 */
export function reflowAuditToAccessibleHtml(auditResult, options = {}) {
    const skipReasons = [];

    if (!auditResult || auditResult.parseError) {
        skipReasons.push('pdf_parse_failed');
    } else {
        if (auditResult.isEncrypted) skipReasons.push('encrypted_pdf');
        if (auditResult.isLikelyScanned) skipReasons.push('scanned_image_pdf_no_ocr');
        if (auditResult.hasComplexTables) skipReasons.push('complex_tables_require_manual_remediation');
        if (auditResult.hasMultiColumnLayout) skipReasons.push('multi_column_layout_requires_reading_order_review');
        if (!Array.isArray(auditResult._extractedBlocks) || auditResult._extractedBlocks.length === 0) {
            skipReasons.push('no_extractable_digital_text');
        }
    }

    if (skipReasons.length > 0) {
        return {
            eligible: false,
            reflowStatus: 'skipped_manual_review_required',
            manualReviewRequired: true,
            reflowSkipReasons: skipReasons,
            html: null,
            htmlByteLength: 0,
            stats: null,
        };
    }

    const lang = sanitizeLangCode(auditResult.metadata?.language);
    const title = (auditResult.metadata?.title && auditResult.metadata.title.trim())
        || options.fallbackTitle
        || 'Accessible Document Reflow';

    const { bodyHtml, stats } = buildSemanticBodyNodes(auditResult._extractedBlocks, title);
    const sourceLabel = options.sourceLabel || 'Submitted PDF';
    const generatedAt = options.generatedAt || new Date().toISOString();

    const html = `<!DOCTYPE html>
<html lang="${escapeHtml(lang)}">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
  <title>${escapeHtml(title)}</title>
  <style>
    :root {
      color-scheme: light;
      --bg: #ffffff;
      --fg: #111827;
      --muted: #4b5563;
      --link: #0b57d0;
      --border: #d1d5db;
      --surface: #f9fafb;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 0;
      background: var(--bg);
      color: var(--fg);
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      font-size: 1.0625rem;
      line-height: 1.65;
    }
    .skip-link {
      position: absolute;
      left: -9999px;
      top: 0;
      background: var(--link);
      color: #ffffff;
      padding: 0.75rem 1rem;
      font-weight: 600;
      text-decoration: none;
    }
    .skip-link:focus {
      left: 0.75rem;
      top: 0.75rem;
      z-index: 1000;
      outline: 3px solid #111827;
      outline-offset: 2px;
    }
    a { color: var(--link); text-underline-offset: 0.18em; }
    a:focus-visible, button:focus-visible {
      outline: 3px solid var(--link);
      outline-offset: 2px;
    }
    header, main, footer {
      max-width: 72ch;
      margin: 0 auto;
      padding: 1.25rem 1.5rem;
    }
    header {
      border-bottom: 1px solid var(--border);
      background: var(--surface);
    }
    header p {
      margin: 0.25rem 0 0;
      font-size: 0.9rem;
      color: var(--muted);
    }
    h1 { font-size: 1.875rem; line-height: 1.25; margin: 0 0 1rem; }
    h2 { font-size: 1.4rem; line-height: 1.3; margin: 1.75rem 0 0.75rem; }
    h3 { font-size: 1.15rem; line-height: 1.35; margin: 1.25rem 0 0.5rem; }
    p, ul, ol { margin: 0 0 1rem; }
    li { margin-bottom: 0.35rem; }
    footer {
      border-top: 1px solid var(--border);
      font-size: 0.875rem;
      color: var(--muted);
    }
  </style>
</head>
<body>
  <a class="skip-link" href="#main-content">Skip to main content</a>
  <header role="banner">
    <p>Deterministic WCAG 2.1 AA Semantic HTML5 Draft &middot; Source: ${escapeHtml(sourceLabel)}</p>
  </header>
  <main id="main-content">
    <article>
      ${bodyHtml}
    </article>
  </main>
  <footer role="contentinfo">
    <p>Generated on ${escapeHtml(generatedAt)} by Crisplo ADA PDF Accessibility Auditor. Automated HTML reflow is a remediation draft and does not constitute legal certification of ADA Title II or WCAG 2.1 AA conformance; verify language tag, heading hierarchy, links, and any omitted visual figures before publishing.</p>
  </footer>
</body>
</html>
`;

    return {
        eligible: true,
        reflowStatus: 'completed',
        manualReviewRequired: false,
        reflowSkipReasons: [],
        html,
        htmlByteLength: Buffer.byteLength(html, 'utf8'),
        stats,
    };
}

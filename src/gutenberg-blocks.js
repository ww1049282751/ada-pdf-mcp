/**
 * 确定性、线性时间 O(N)、抗 XSS 与注释逃逸的 WCAG HTML5 -> WordPress Gutenberg 6.x 区块转换器。
 * 严格复用 html-reflow.js 生成的语义结构，输出可直接粘贴至 WordPress 代码编辑器或 wp.blocks.parse() 的标准区块标记。
 */

/**
 * 幂等转义块内原始尖括号（< / >）及全部 HTML5 注释定界符（<!-- / --> / --!>）：
 * - 来自 html-reflow.js 的已转义文本不含原始 < / >，保持 100% 幂等不变；
 * - 直接调用 ./gutenberg 公共导出时，彻底拦截原始 <script>、<img> 与 Gutenberg 注释块逃逸。
 */
function sanitizeBlockInnerHtml(innerHtml) {
    return String(innerHtml ?? '')
        .replace(/<!--/g, '&lt;!--')
        .replace(/--!>/g, '--!&gt;')
        .replace(/-->/g, '--&gt;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .trim();
}

/**
 * 从完整 HTML5 文档中线性提取 <article>...</article> 内部主体，防 ReDoS。
 * @param {string} html
 */
function extractArticleBody(html) {
    if (typeof html !== 'string' || !html.trim()) return '';
    const openIdx = html.indexOf('<article>');
    if (openIdx === -1) return html;
    const bodyStart = openIdx + '<article>'.length;
    const closeIdx = html.indexOf('</article>', bodyStart);
    if (closeIdx === -1) return html.slice(bodyStart);
    return html.slice(bodyStart, closeIdx);
}

/**
 * 线性解析列表内部的所有 <li>...</li> 项。
 * @param {string} listInner
 */
function parseListItems(listInner) {
    const items = [];
    let cursor = 0;
    while (cursor < listInner.length) {
        const openIdx = listInner.indexOf('<li>', cursor);
        if (openIdx === -1) break;
        const contentStart = openIdx + 4;
        const closeIdx = listInner.indexOf('</li>', contentStart);
        if (closeIdx === -1) break;
        const inner = sanitizeBlockInnerHtml(listInner.slice(contentStart, closeIdx));
        if (inner.length > 0) {
            items.push(inner);
        }
        cursor = closeIdx + 5;
    }
    return items;
}

function serializeHeadingBlock(level, innerHtml) {
    const safe = sanitizeBlockInnerHtml(innerHtml);
    const attrs = level === 2 ? '' : ` {"level":${level}}`;
    return [
        `<!-- wp:heading${attrs} -->`,
        `<h${level} class="wp-block-heading">${safe}</h${level}>`,
        '<!-- /wp:heading -->',
    ].join('\n');
}

function serializeParagraphBlock(innerHtml) {
    const safe = sanitizeBlockInnerHtml(innerHtml);
    return [
        '<!-- wp:paragraph -->',
        `<p>${safe}</p>`,
        '<!-- /wp:paragraph -->',
    ].join('\n');
}

function serializeListBlock(ordered, items) {
    const tag = ordered ? 'ol' : 'ul';
    const openComment = ordered ? '<!-- wp:list {"ordered":true} -->' : '<!-- wp:list -->';
    const itemMarkup = items
        .map((item) => `<!-- wp:list-item -->\n<li>${item}</li>\n<!-- /wp:list-item -->`)
        .join('\n\n');
    return [
        openComment,
        `<${tag} class="wp-block-list">${itemMarkup}</${tag}>`,
        '<!-- /wp:list -->',
    ].join('\n');
}

/**
 * 将 reflowAuditToAccessibleHtml 生成的语义 HTML5 转为 WordPress Gutenberg 6.x 区块标记。
 * @param {string} html
 */
export function convertReflowHtmlToGutenbergBlocks(html) {
    const body = extractArticleBody(html);
    const blocks = [];
    const stats = {
        totalBlocks: 0,
        headingBlocks: 0,
        paragraphBlocks: 0,
        listBlocks: 0,
        listItemBlocks: 0,
    };

    let cursor = 0;
    const len = body.length;

    while (cursor < len) {
        const tagStart = body.indexOf('<', cursor);
        if (tagStart === -1) break;

        // 标题标签 <h1>..<h6>
        if (
            body[tagStart + 1] === 'h'
            && body[tagStart + 2] >= '1'
            && body[tagStart + 2] <= '6'
            && body[tagStart + 3] === '>'
        ) {
            const level = Number(body[tagStart + 2]);
            const closeTag = `</h${level}>`;
            const closeIdx = body.indexOf(closeTag, tagStart + 4);
            if (closeIdx === -1) break;
            const inner = body.slice(tagStart + 4, closeIdx);
            if (inner.trim()) {
                blocks.push(serializeHeadingBlock(level, inner));
                stats.headingBlocks += 1;
                stats.totalBlocks += 1;
            }
            cursor = closeIdx + closeTag.length;
            continue;
        }

        // 段落标签 <p>
        if (body.startsWith('<p>', tagStart)) {
            const closeIdx = body.indexOf('</p>', tagStart + 3);
            if (closeIdx === -1) break;
            const inner = body.slice(tagStart + 3, closeIdx);
            if (inner.trim()) {
                blocks.push(serializeParagraphBlock(inner));
                stats.paragraphBlocks += 1;
                stats.totalBlocks += 1;
            }
            cursor = closeIdx + 4;
            continue;
        }

        // 列表标签 <ul> / <ol>
        if (body.startsWith('<ul>', tagStart) || body.startsWith('<ol>', tagStart)) {
            const ordered = body[tagStart + 1] === 'o';
            const closeTag = ordered ? '</ol>' : '</ul>';
            const closeIdx = body.indexOf(closeTag, tagStart + 4);
            if (closeIdx === -1) break;
            const listInner = body.slice(tagStart + 4, closeIdx);
            const items = parseListItems(listInner);
            if (items.length > 0) {
                blocks.push(serializeListBlock(ordered, items));
                stats.listBlocks += 1;
                stats.listItemBlocks += items.length;
                stats.totalBlocks += 1;
            }
            cursor = closeIdx + closeTag.length;
            continue;
        }

        cursor = tagStart + 1;
    }

    const blocksMarkup = blocks.join('\n\n');
    return {
        blocksMarkup,
        byteLength: Buffer.byteLength(blocksMarkup, 'utf8'),
        stats,
    };
}

import zlib from 'node:zlib';

const MAX_INFLATE_BYTES = 10 * 1024 * 1024;       // 单流解压上限 10 MB
const MAX_TOTAL_INFLATE_BYTES = 32 * 1024 * 1024; // 整份 PDF 累计解压预算 32 MB（防 Zip-Bomb）
const MAX_OBJSTM_BYTES = 8 * 1024 * 1024;         // ObjStm 累计解压上限 8 MB
const MAX_OBJECTS = 50_000;                       // 单 PDF 最大间接对象数上限
const MAX_LITERAL_FIELD_SCAN = 4096;              // 单元数据字面串最大扫描长度（防 ReDoS）
const MAX_TOTAL_TEXT_BLOCKS = 25_000;

export const LEGAL_DISCLAIMER = 'Automated structural inspection only. This report is an operational triage aid and does NOT constitute legal advice or legal certification of ADA Title II, Section 508, PDF/UA (ISO 14289-1), or WCAG 2.1 Level AA conformance. Structural tags alone do not guarantee valid reading order or screen-reader usability; consult qualified accessibility specialists and legal counsel for formal compliance determinations.';

/**
 * 解码 PDF 字面字符串 (...) 内的转义字符与八进制序列。
 */
function decodePdfLiteralString(raw) {
    let out = '';
    for (let i = 0; i < raw.length; i += 1) {
        const ch = raw[i];
        if (ch !== '\\') {
            out += ch;
            continue;
        }
        const next = raw[i + 1];
        if (next === undefined) break;
        if (next === 'n') { out += '\n'; i += 1; }
        else if (next === 'r') { out += '\r'; i += 1; }
        else if (next === 't') { out += '\t'; i += 1; }
        else if (next === 'b') { out += '\b'; i += 1; }
        else if (next === 'f') { out += '\f'; i += 1; }
        else if (next === '(' || next === ')' || next === '\\') { out += next; i += 1; }
        else if (next === '\r' || next === '\n') {
            if (next === '\r' && raw[i + 2] === '\n') i += 2;
            else i += 1;
        } else if (/[0-7]/.test(next)) {
            let oct = next;
            if (/[0-7]/.test(raw[i + 2] || '')) oct += raw[i + 2];
            if (/[0-7]/.test(raw[i + 3] || '')) oct += raw[i + 3];
            out += String.fromCharCode(parseInt(oct, 8));
            i += oct.length;
        } else {
            out += next;
            i += 1;
        }
    }
    return out;
}

/**
 * 解码 PDF 十六进制字符串 <...>，兼容 UTF-16BE BOM (FEFF)。
 */
function decodePdfHexString(hexRaw) {
    const clean = hexRaw.replace(/\s+/g, '');
    const padded = clean.length % 2 === 1 ? `${clean}0` : clean;
    const bytes = Buffer.from(padded, 'hex');
    if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
        const swapped = Buffer.alloc(bytes.length - 2);
        for (let i = 2; i + 1 < bytes.length; i += 2) {
            swapped[i - 2] = bytes[i + 1];
            swapped[i - 1] = bytes[i];
        }
        return swapped.toString('utf16le');
    }
    return bytes.toString('latin1');
}

/**
 * 从指定 '(' 位置线性读取平衡嵌套括号的 PDF 字面字符串（含最大扫描长度防 ReDoS）。
 */
function readBalancedPdfLiteral(src, openIdx, maxScanLen = MAX_LITERAL_FIELD_SCAN) {
    if (src[openIdx] !== '(') return null;
    const limit = Math.min(src.length, openIdx + maxScanLen);
    let depth = 0;
    let escaped = false;
    for (let i = openIdx; i < limit; i += 1) {
        const ch = src[i];
        if (escaped) {
            escaped = false;
            continue;
        }
        if (ch === '\\') {
            escaped = true;
            continue;
        }
        if (ch === '(') {
            depth += 1;
        } else if (ch === ')') {
            depth -= 1;
            if (depth === 0) {
                return { raw: src.slice(openIdx + 1, i), endIdx: i };
            }
        }
    }
    return null;
}

/**
 * 从限定字典文本中线性提取指定键对应的 PDF 字符串值（O(N) 零回溯）。
 */
function extractPdfStringField(dictText, keyName) {
    if (!dictText) return null;
    const token = `/${keyName}`;
    let pos = 0;
    while (pos < dictText.length) {
        const idx = dictText.indexOf(token, pos);
        if (idx === -1) return null;

        let cursor = idx + token.length;
        // 确保键名完整边界（避免 /TitleFoo 误匹配 /Title）
        const nextChar = dictText[cursor];
        if (nextChar && /[A-Za-z0-9_.-]/.test(nextChar)) {
            pos = cursor;
            continue;
        }
        while (cursor < dictText.length && /\s/.test(dictText[cursor])) cursor += 1;

        const openChar = dictText[cursor];
        if (openChar === '(') {
            const lit = readBalancedPdfLiteral(dictText, cursor, MAX_LITERAL_FIELD_SCAN);
            if (lit) {
                return decodePdfLiteralString(lit.raw).replace(/\u0000/g, '').trim();
            }
            // 未找到闭合括号，直接跳过当前位置避免 O(N^2) 回扫
            pos = cursor + 1;
            continue;
        }
        if (openChar === '<' && dictText[cursor + 1] !== '<') {
            const closeIdx = dictText.indexOf('>', cursor + 1);
            if (closeIdx !== -1 && (closeIdx - cursor) <= MAX_LITERAL_FIELD_SCAN) {
                const hexBody = dictText.slice(cursor + 1, closeIdx);
                if (/^[0-9A-Fa-f\s]+$/.test(hexBody)) {
                    return decodePdfHexString(hexBody).replace(/\u0000/g, '').trim();
                }
            }
            pos = cursor + 1;
            continue;
        }
        pos = cursor;
    }
    return null;
}

/**
 * 线性提取 XMP 中 <dc:title>...<rdf:li>...</rdf:li>...</dc:title>（严格限定窗口防 ReDoS）。
 */
function extractXmpDcTitle(text) {
    const lower = text.toLowerCase();
    const startIdx = lower.indexOf('<dc:title');
    if (startIdx === -1) return null;
    const endIdx = lower.indexOf('</dc:title>', startIdx);
    if (endIdx === -1 || (endIdx - startIdx) > 4096) return null;
    const snippet = text.slice(startIdx, endIdx);
    const liStart = snippet.toLowerCase().indexOf('<rdf:li');
    if (liStart === -1) return null;
    const liTagClose = snippet.indexOf('>', liStart);
    if (liTagClose === -1) return null;
    const liEnd = snippet.toLowerCase().indexOf('</rdf:li>', liTagClose + 1);
    if (liEnd === -1) return null;
    const val = snippet.slice(liTagClose + 1, liEnd).trim();
    return val || null;
}

/**
 * 解析 PDF 日期格式 D:YYYYMMDD... 或 ISO 日期为 YYYY-MM-DD。
 */
export function parsePdfDateToIso(rawDate) {
    if (!rawDate || typeof rawDate !== 'string') return null;
    const s = rawDate.trim();
    const pdfMatch = s.match(/^D:(\d{4})(\d{2})?(\d{2})?/);
    if (pdfMatch) {
        const y = pdfMatch[1];
        const m = pdfMatch[2] || '01';
        const d = pdfMatch[3] || '01';
        return `${y}-${m}-${d}`;
    }
    const isoMatch = s.match(/^(\d{4})-(\d{2})-(\d{2})/);
    if (isoMatch) {
        return `${isoMatch[1]}-${isoMatch[2]}-${isoMatch[3]}`;
    }
    const parsedMs = Date.parse(s);
    if (Number.isFinite(parsedMs)) {
        return new Date(parsedMs).toISOString().slice(0, 10);
    }
    return null;
}

/**
 * 安全解压流数据（整份 PDF 共享剩余解压预算，彻底防御 Zip-Bomb 内存溢出）。
 * @returns {{ buffer: Buffer | null, budgetExceeded: boolean }}
 */
function decodeStreamBuffer(dictText, rawStream, budgetState) {
    if (!rawStream || rawStream.length === 0) return { buffer: Buffer.alloc(0), budgetExceeded: false };
    if (budgetState.remaining <= 0) return { buffer: null, budgetExceeded: true };

    const hasFlate = /\/Filter\s*(?:\[[^\]]*\/FlateDecode[^\]]*\]|\/FlateDecode)/.test(dictText);
    const hasDctOrJpx = /\/Filter\s*(?:\[[^\]]*\/(?:DCTDecode|JPXDecode|JBIG2Decode|CCITTFaxDecode)[^\]]*\]|\/(?:DCTDecode|JPXDecode|JBIG2Decode|CCITTFaxDecode))/.test(dictText);
    const hasAsciiHex = /\/Filter\s*\/ASCIIHexDecode/.test(dictText);

    if (hasDctOrJpx) return { buffer: null, budgetExceeded: false };

    const allowedLen = Math.min(MAX_INFLATE_BYTES, budgetState.remaining);

    try {
        if (hasFlate) {
            const inflated = zlib.inflateSync(rawStream, { maxOutputLength: allowedLen });
            budgetState.remaining -= inflated.length;
            return { buffer: inflated, budgetExceeded: false };
        }
        if (hasAsciiHex) {
            if (Math.ceil(rawStream.length / 2) > allowedLen) {
                return { buffer: null, budgetExceeded: true };
            }
            const hex = rawStream.toString('latin1').replace(/[^0-9A-Fa-f]/g, '');
            const padded = hex.length % 2 === 1 ? `${hex}0` : hex;
            const decoded = Buffer.from(padded, 'hex');
            if (decoded.length > allowedLen) return { buffer: null, budgetExceeded: true };
            budgetState.remaining -= decoded.length;
            return { buffer: decoded, budgetExceeded: false };
        }
        if (!/\/Filter\b/.test(dictText)) {
            if (rawStream.length > allowedLen) {
                return { buffer: null, budgetExceeded: true };
            }
            budgetState.remaining -= rawStream.length;
            return { buffer: rawStream, budgetExceeded: false };
        }
    } catch (err) {
        if (err && (err.code === 'ERR_BUFFER_TOO_LARGE' || /cannot create a Buffer larger|maxOutputLength/i.test(err.message || ''))) {
            return { buffer: null, budgetExceeded: true };
        }
        return { buffer: null, budgetExceeded: false };
    }
    return { buffer: null, budgetExceeded: false };
}

/**
 * 扫描 PDF 二进制 Buffer 中的所有间接对象（含对象总数上限防 DoS）。
 */
function parseIndirectObjects(buffer, latin1) {
    const objects = new Map();
    const objHeaderRe = /(?:^|[\r\n\s])(\d+)\s+(\d+)\s+obj(?=[\s<\[\(\/])/g;
    let limitExceeded = false;

    let match;
    while ((match = objHeaderRe.exec(latin1)) !== null) {
        if (objects.size >= MAX_OBJECTS) {
            limitExceeded = true;
            break;
        }
        const objNum = Number(match[1]);
        const bodyStart = match.index + match[0].length;
        const endObjIdx = latin1.indexOf('endobj', bodyStart);
        if (endObjIdx === -1) break;

        const streamMarkerIdx = latin1.indexOf('stream', bodyStart);
        let dictText;
        let streamBuffer = null;

        if (streamMarkerIdx !== -1 && streamMarkerIdx < endObjIdx) {
            let dataStart = streamMarkerIdx + 6;
            const after = latin1[dataStart];
            const isValidStreamKeyword = (after === '\n' || (after === '\r' && latin1[dataStart + 1] === '\n') || after === '\r');

            if (isValidStreamKeyword) {
                if (after === '\r' && latin1[dataStart + 1] === '\n') dataStart += 2;
                else dataStart += 1;

                const endStreamIdx = latin1.lastIndexOf('endstream', endObjIdx);
                if (endStreamIdx > dataStart) {
                    let dataEnd = endStreamIdx;
                    while (dataEnd > dataStart && (buffer[dataEnd - 1] === 0x0a || buffer[dataEnd - 1] === 0x0d)) {
                        dataEnd -= 1;
                    }
                    dictText = latin1.slice(bodyStart, streamMarkerIdx);
                    streamBuffer = buffer.subarray(dataStart, dataEnd);
                } else {
                    dictText = latin1.slice(bodyStart, endObjIdx);
                }
            } else {
                dictText = latin1.slice(bodyStart, endObjIdx);
            }
        } else {
            dictText = latin1.slice(bodyStart, endObjIdx);
        }

        objects.set(objNum, { objNum, dictText, streamBuffer });
        objHeaderRe.lastIndex = endObjIdx + 6;
    }

    return { objects, limitExceeded };
}

function isTokenBoundary(ch) {
    return ch === undefined || /[\s\[\]\(\)<>\/%]/.test(ch);
}

/**
 * 线性提取内容流中的所有 BT ... ET 区块（O(N)，无回溯 ReDoS 风险）。
 */
function extractBtEtSections(content) {
    const sections = [];
    let pos = 0;
    while (pos < content.length) {
        const btIdx = content.indexOf('BT', pos);
        if (btIdx === -1) break;
        if (!isTokenBoundary(content[btIdx - 1]) || !isTokenBoundary(content[btIdx + 2])) {
            pos = btIdx + 2;
            continue;
        }
        let searchEt = btIdx + 2;
        let etIdx = -1;
        while (searchEt < content.length) {
            const candidate = content.indexOf('ET', searchEt);
            if (candidate === -1) break;
            if (isTokenBoundary(content[candidate - 1]) && isTokenBoundary(content[candidate + 2])) {
                etIdx = candidate;
                break;
            }
            searchEt = candidate + 2;
        }
        if (etIdx === -1) break; // 无闭合 ET 直接终止，杜绝 O(N^2)
        sections.push(content.slice(btIdx + 2, etIdx));
        pos = etIdx + 2;
    }
    return sections;
}

/**
 * 解析单个 PDF 内容流（文本块、坐标、字号、矢量表格线与图像绘制）。
 */
function parseContentStream(content, pageIndex) {
    const blocks = [];
    let horizontalLines = 0;
    let verticalLines = 0;
    let rectCount = 0;
    let doImageCalls = 0;

    // 1. 统计矢量矩形与水平/垂直线（表格网格强信号）
    const rectRe = /(-?\d+(?:\.\d+)?)\s+(-?\d+(?:\.\d+)?)\s+(-?\d+(?:\.\d+)?)\s+(-?\d+(?:\.\d+)?)\s+re\b/g;
    let rMatch;
    while ((rMatch = rectRe.exec(content)) !== null) {
        const w = Math.abs(Number(rMatch[3]));
        const h = Math.abs(Number(rMatch[4]));
        if (w > 10 && h > 8 && w < 580 && h < 200) {
            rectCount += 1;
        } else if (w >= 40 && h <= 3) {
            horizontalLines += 1;
        } else if (h >= 20 && w <= 3) {
            verticalLines += 1;
        }
    }

    const lineRe = /(-?\d+(?:\.\d+)?)\s+(-?\d+(?:\.\d+)?)\s+m\s+(-?\d+(?:\.\d+)?)\s+(-?\d+(?:\.\d+)?)\s+l\b/g;
    let lMatch;
    while ((lMatch = lineRe.exec(content)) !== null) {
        const x1 = Number(lMatch[1]);
        const y1 = Number(lMatch[2]);
        const x2 = Number(lMatch[3]);
        const y2 = Number(lMatch[4]);
        if (Math.abs(y1 - y2) <= 1.5 && Math.abs(x2 - x1) >= 40) horizontalLines += 1;
        else if (Math.abs(x1 - x2) <= 1.5 && Math.abs(y2 - y1) >= 20) verticalLines += 1;
    }

    const doMatches = content.match(/\/[A-Za-z0-9_.-]+\s+Do\b/g);
    if (doMatches) doImageCalls = doMatches.length;

    // 2. 线性遍历 BT ... ET 文本块
    const btSections = extractBtEtSections(content);
    for (const body of btSections) {
        let fontSize = 12;
        let x = 72;
        let y = 720;
        let leading = 14;

        const operands = [];
        let i = 0;
        while (i < body.length) {
            const ch = body[i];
            if (/\s/.test(ch)) {
                i += 1;
                continue;
            }
            if (ch === '%') {
                const nl = body.indexOf('\n', i);
                i = nl === -1 ? body.length : nl + 1;
                continue;
            }
            if (ch === '(') {
                const lit = readBalancedPdfLiteral(body, i, 32_768);
                if (!lit) break;
                operands.push({ type: 'str', value: decodePdfLiteralString(lit.raw) });
                i = lit.endIdx + 1;
                continue;
            }
            if (ch === '<' && body[i + 1] !== '<') {
                const closeIdx = body.indexOf('>', i + 1);
                if (closeIdx === -1) break;
                operands.push({ type: 'str', value: decodePdfHexString(body.slice(i + 1, closeIdx)) });
                i = closeIdx + 1;
                continue;
            }
            if (ch === '[') {
                const arrItems = [];
                i += 1;
                while (i < body.length && body[i] !== ']') {
                    if (/\s/.test(body[i])) {
                        i += 1;
                    } else if (body[i] === '(') {
                        const lit = readBalancedPdfLiteral(body, i, 32_768);
                        if (!lit) break;
                        arrItems.push({ type: 'str', value: decodePdfLiteralString(lit.raw) });
                        i = lit.endIdx + 1;
                    } else if (body[i] === '<' && body[i + 1] !== '<') {
                        const closeIdx = body.indexOf('>', i + 1);
                        if (closeIdx === -1) break;
                        arrItems.push({ type: 'str', value: decodePdfHexString(body.slice(i + 1, closeIdx)) });
                        i = closeIdx + 1;
                    } else {
                        let end = i;
                        while (end < body.length && !/[\s\[\]\(\)<>]/.test(body[end])) end += 1;
                        const tokStr = body.slice(i, end);
                        const num = Number(tokStr);
                        if (Number.isFinite(num)) arrItems.push({ type: 'num', value: num });
                        i = end === i ? i + 1 : end;
                    }
                }
                if (body[i] === ']') i += 1;
                operands.push({ type: 'arr', value: arrItems });
                continue;
            }
            if (ch === '/') {
                let end = i + 1;
                while (end < body.length && !/[\s\[\]\(\)<>\/]/.test(body[end])) end += 1;
                operands.push({ type: 'name', value: body.slice(i, end) });
                i = end;
                continue;
            }

            let end = i;
            while (end < body.length && !/[\s\[\]\(\)<>\/]/.test(body[end])) end += 1;
            const token = body.slice(i, end);
            i = end === i ? i + 1 : end;

            if (/^[+-]?(?:\d+\.?\d*|\.\d+)$/.test(token)) {
                operands.push({ type: 'num', value: Number(token) });
                continue;
            }

            if (token === 'Tf' && operands.length >= 2) {
                const szOp = operands[operands.length - 1];
                if (szOp.type === 'num' && Math.abs(szOp.value) > 0 && Math.abs(szOp.value) < 200) {
                    fontSize = Math.abs(szOp.value);
                }
            } else if (token === 'Tm' && operands.length >= 6) {
                const nums = operands.slice(-6).map((o) => o.value);
                if (nums.every((n) => Number.isFinite(n))) {
                    const a = Math.abs(nums[0]);
                    const d = Math.abs(nums[3]);
                    if (a > 1 && d > 1 && fontSize === 1) fontSize = Math.max(a, d);
                    x = nums[4];
                    y = nums[5];
                }
            } else if ((token === 'Td' || token === 'TD') && operands.length >= 2) {
                const tx = operands[operands.length - 2].value;
                const ty = operands[operands.length - 1].value;
                if (Number.isFinite(tx) && Number.isFinite(ty)) {
                    x += tx;
                    y += ty;
                    if (token === 'TD') leading = -ty;
                }
            } else if (token === 'TL' && operands.length >= 1) {
                const val = operands[operands.length - 1].value;
                if (Number.isFinite(val)) leading = val;
            } else if (token === 'T*') {
                y -= leading;
            } else if ((token === 'Tj' || token === "'" || token === '"') && operands.length >= 1) {
                if (token === "'" || token === '"') y -= leading;
                const strOp = operands[operands.length - 1];
                if (strOp?.type === 'str') {
                    const clean = strOp.value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '').trim();
                    if (clean && blocks.length < MAX_TOTAL_TEXT_BLOCKS) {
                        blocks.push({ pageIndex, x, y, fontSize, text: clean });
                    }
                }
            } else if (token === 'TJ' && operands.length >= 1) {
                const arrOp = operands[operands.length - 1];
                if (arrOp?.type === 'arr') {
                    let joined = '';
                    for (const part of arrOp.value) {
                        if (part.type === 'str') joined += part.value;
                        else if (part.type === 'num' && part.value <= -180) joined += ' ';
                    }
                    const clean = joined.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '').trim();
                    if (clean && blocks.length < MAX_TOTAL_TEXT_BLOCKS) {
                        blocks.push({ pageIndex, x, y, fontSize, text: clean });
                    }
                }
            }

            operands.length = 0;
        }
    }

    return { blocks, horizontalLines, verticalLines, rectCount, doImageCalls };
}

/**
 * 基于文本块坐标与矢量线特征，O(N) 确定性检测多栏与复杂表格。
 */
function analyzeLayoutComplexity(blocks, vectorStats) {
    const byPage = new Map();
    for (const b of blocks) {
        if (!byPage.has(b.pageIndex)) byPage.set(b.pageIndex, []);
        byPage.get(b.pageIndex).push(b);
    }

    let tabularRowCount = 0;
    let multiColRowCount = 0;

    for (const pageBlocks of byPage.values()) {
        // 按 Y 降序、X 升序排序后，只需与上一个行桶比较，复杂度 O(N)
        const sorted = [...pageBlocks].sort((a, b) => b.y - a.y || a.x - b.x);
        const rows = [];
        for (const blk of sorted) {
            const last = rows[rows.length - 1];
            if (last && Math.abs(last.y - blk.y) <= 4) {
                last.items.push(blk);
            } else {
                rows.push({ y: blk.y, items: [blk] });
            }
        }

        for (const row of rows) {
            const cols = [...row.items].sort((a, b) => a.x - b.x);
            const distinctCols = [];
            for (const item of cols) {
                const prev = distinctCols[distinctCols.length - 1];
                if (!prev || (item.x - prev.x) >= 28) {
                    distinctCols.push({ x: item.x, text: item.text });
                } else {
                    prev.text = `${prev.text} ${item.text}`;
                }
            }

            if (distinctCols.length >= 3) {
                tabularRowCount += 1;
            } else if (distinctCols.length === 2) {
                const gap = distinctCols[1].x - distinctCols[0].x;
                const leftLen = distinctCols[0].text.length;
                const rightLen = distinctCols[1].text.length;
                if (gap >= 180 && leftLen >= 18 && rightLen >= 18) {
                    multiColRowCount += 1;
                }
            }
        }
    }

    const hasVectorTableGrid = (vectorStats.horizontalLines >= 4 && vectorStats.verticalLines >= 3)
        || vectorStats.rectCount >= 6;
    const hasComplexTables = tabularRowCount >= 3 || (hasVectorTableGrid && blocks.length >= 6);
    const hasMultiColumnLayout = !hasComplexTables && multiColRowCount >= 3;

    return {
        hasComplexTables,
        hasMultiColumnLayout,
        tabularRowCount,
        multiColRowCount,
        hasVectorTableGrid,
    };
}

/**
 * 计算 ADA Title II 人工修复外包成本参考区间（$5–$25/page）。
 */
function estimateRemediationCosts({ pageCount, triageBucket, structuralChecksPassed, isComplex }) {
    const pages = Math.max(1, pageCount);

    let perPageMin = 5;
    let perPageMax = 12;

    if (triageBucket === 'manual_remediation_required' || isComplex) {
        perPageMin = 15;
        perPageMax = 25;
    } else if (triageBucket === 'action_required_digital' && structuralChecksPassed) {
        perPageMin = 5;
        perPageMax = 8;
    } else if (triageBucket === 'likely_exempt_candidate') {
        perPageMin = isComplex ? 15 : 5;
        perPageMax = isComplex ? 25 : 15;
    }

    const min = pages * perPageMin;
    const max = pages * perPageMax;

    if (triageBucket === 'likely_exempt_candidate') {
        return {
            estimatedRemediationCostUsd: {
                min: 0,
                max: 0,
                perPageMin: 0,
                perPageMax: 0,
                currency: 'USD',
                formatted: '$0 (if archive exemption confirmed)',
            },
            potentialArchiveSavingsUsd: {
                min,
                max,
                perPageMin,
                perPageMax,
                currency: 'USD',
                formatted: `$${min}–$${max}`,
            },
        };
    }

    return {
        estimatedRemediationCostUsd: {
            min,
            max,
            perPageMin,
            perPageMax,
            currency: 'USD',
            formatted: `$${min}–$${max}`,
        },
        potentialArchiveSavingsUsd: null,
    };
}

/**
 * 线性提取 pageObj.dictText 中的 /Contents 引用对象编号数组（防 ReDoS）。
 */
function extractPageContentRefs(dictText) {
    const refs = [];
    const idx = dictText.indexOf('/Contents');
    if (idx === -1) return refs;
    let cursor = idx + 9;
    while (cursor < dictText.length && /\s/.test(dictText[cursor])) cursor += 1;

    if (dictText[cursor] === '[') {
        const closeIdx = dictText.indexOf(']', cursor + 1);
        if (closeIdx === -1 || (closeIdx - cursor) > 8192) return refs;
        const inner = dictText.slice(cursor + 1, closeIdx);
        const refRe = /(\d+)\s+\d+\s+R/g;
        let rm;
        while ((rm = refRe.exec(inner)) !== null) {
            refs.push(Number(rm[1]));
        }
        return refs;
    }

    const tail = dictText.slice(cursor, cursor + 32);
    const singleMatch = tail.match(/^(\d+)\s+\d+\s+R/);
    if (singleMatch) refs.push(Number(singleMatch[1]));
    return refs;
}

/**
 * 确定性审计单份 PDF Buffer。
 * @param {Buffer} buffer
 * @param {object} [context]
 */
export function auditPdfBuffer(buffer, context = {}) {
    const startMs = performance.now();
    const {
        archiveCutoffDate = '2027-04-26',
        entityPopulationTier = 'large_50k_plus',
        lastModifiedHint = null,
        referencedOnActivePage = null,
        isArchivedHint = false,
    } = context;

    if (!Buffer.isBuffer(buffer) || buffer.length < 16) {
        return {
            parseError: 'CORRUPTED_OR_TRUNCATED_PDF',
            parseErrorMessage: 'PDF buffer is empty or shorter than minimum valid header length.',
        };
    }

    const headerProbe = buffer.subarray(0, Math.min(buffer.length, 1024)).toString('latin1');
    const versionMatch = headerProbe.match(/%PDF-(\d+\.\d+)/);
    if (!versionMatch) {
        return {
            parseError: 'INVALID_PDF_HEADER',
            parseErrorMessage: 'Missing valid %PDF-x.y header.',
        };
    }
    const pdfVersion = versionMatch[1];

    const latin1 = buffer.toString('latin1');
    const { objects, limitExceeded } = parseIndirectObjects(buffer, latin1);
    if (limitExceeded) {
        return {
            parseError: 'PDF_COMPLEXITY_LIMIT_EXCEEDED',
            parseErrorMessage: `PDF exceeds maximum object complexity cap (${MAX_OBJECTS} objects).`,
        };
    }

    const hasEof = latin1.includes('%%EOF');
    const hasRootRef = /\/Root\s+\d+\s+\d+\s+R/.test(latin1) || /\/Type\s*\/Catalog\b/.test(latin1);
    const hasTrailerOrXref = /\bxref\b|\/Type\s*\/XRef\b|\btrailer\b/.test(latin1);

    if (objects.size === 0 || (!hasRootRef && !hasEof) || (!hasEof && !hasTrailerOrXref)) {
        return {
            parseError: 'CORRUPTED_OR_TRUNCATED_PDF',
            parseErrorMessage: 'PDF structure is truncated or missing required object/trailer markers (%%EOF / Catalog).',
        };
    }

    const inflateBudget = { remaining: MAX_TOTAL_INFLATE_BYTES };
    const objStmBudget = { remaining: MAX_OBJSTM_BYTES };

    // 解压 /Type /ObjStm（受独立 8 MB 与整份 32 MB 双重预算约束，防 Zip-Bomb）
    const objStmTexts = [];
    for (const obj of objects.values()) {
        if (/\/Type\s*\/ObjStm\b/.test(obj.dictText) && obj.streamBuffer) {
            const effectiveBudget = { remaining: Math.min(inflateBudget.remaining, objStmBudget.remaining) };
            const { buffer: decoded, budgetExceeded } = decodeStreamBuffer(obj.dictText, obj.streamBuffer, effectiveBudget);
            if (budgetExceeded) {
                return {
                    parseError: 'PDF_COMPLEXITY_LIMIT_EXCEEDED',
                    parseErrorMessage: 'PDF compressed object streams exceeded safety decompression budget (potential zip-bomb).',
                };
            }
            if (decoded) {
                inflateBudget.remaining -= decoded.length;
                objStmBudget.remaining -= decoded.length;
                objStmTexts.push(decoded.toString('latin1'));
            }
        }
    }

    // 定位 Trailer / XRef 字典文本，精确检测 /Encrypt 与 /Root /Info 引用
    const trailerChunks = [];
    const lastTrailerIdx = latin1.lastIndexOf('trailer');
    if (lastTrailerIdx !== -1) {
        trailerChunks.push(latin1.slice(lastTrailerIdx, Math.min(latin1.length, lastTrailerIdx + 4096)));
    }
    for (const obj of objects.values()) {
        if (/\/Type\s*\/XRef\b/.test(obj.dictText)) {
            trailerChunks.push(obj.dictText);
        }
    }
    const trailerText = trailerChunks.join('\n');

    // 1. 加密检测（限定在 Trailer / XRef 字典中，避免正文注释误判）
    const isEncrypted = /\/Encrypt\s+(?:\d+\s+\d+\s+R|<<)/.test(trailerText);

    // 定位 Catalog 与 Info 字典
    const rootRefMatch = trailerText.match(/\/Root\s+(\d+)\s+\d+\s+R/);
    const infoRefMatch = trailerText.match(/\/Info\s+(\d+)\s+\d+\s+R/);

    let catalogDict = rootRefMatch ? objects.get(Number(rootRefMatch[1]))?.dictText || '' : '';
    if (!catalogDict) {
        for (const obj of objects.values()) {
            if (/\/Type\s*\/Catalog\b/.test(obj.dictText)) {
                catalogDict = obj.dictText;
                break;
            }
        }
    }
    // 兼容存放在 ObjStm 中的 Catalog
    const objStmJoined = objStmTexts.join('\n');
    if (!catalogDict && /\/Type\s*\/Catalog\b/.test(objStmJoined)) {
        catalogDict = objStmJoined;
    }

    let infoDict = infoRefMatch ? objects.get(Number(infoRefMatch[1]))?.dictText || '' : '';
    if (!infoDict && objStmJoined) {
        infoDict = objStmJoined;
    }

    // 若 MarkInfo 为间接引用，一并纳入 Catalog 判定上下文
    let markInfoDict = catalogDict;
    const markInfoRefMatch = catalogDict.match(/\/MarkInfo\s+(\d+)\s+\d+\s+R/);
    if (markInfoRefMatch) {
        const markObj = objects.get(Number(markInfoRefMatch[1]));
        if (markObj) markInfoDict += `\n${markObj.dictText}`;
    }

    // 定位 XMP 元数据流
    let xmpText = '';
    const metaRefMatch = catalogDict.match(/\/Metadata\s+(\d+)\s+\d+\s+R/);
    if (metaRefMatch) {
        const metaObj = objects.get(Number(metaRefMatch[1]));
        if (metaObj?.streamBuffer) {
            const { buffer: decodedMeta } = decodeStreamBuffer(metaObj.dictText, metaObj.streamBuffer, inflateBudget);
            if (decodedMeta) xmpText = decodedMeta.toString('utf8');
        }
    }

    // 2. ISO 14289-1 / PDF/UA 核心结构信号（限定至 Catalog / MarkInfo / Info / XMP）
    const hasStructTreeRoot = /\/StructTreeRoot\s+(?:\d+\s+\d+\s+R|<<)/.test(catalogDict);
    const hasMarkInfo = /\/MarkInfo\s*(?:\d+\s+\d+\s+R|<<)/.test(catalogDict);
    const isMarkedTrue = /\/Marked\s+true\b/i.test(markInfoDict);

    const language = extractPdfStringField(catalogDict, 'Lang');
    const hasLang = Boolean(language && language.trim().length >= 2);

    let title = extractPdfStringField(infoDict, 'Title') || extractPdfStringField(catalogDict, 'Title');
    if (!title && xmpText) {
        title = extractXmpDcTitle(xmpText);
    }
    const hasTitle = Boolean(title && title.trim().length > 0);
    const displayDocTitle = /\/DisplayDocTitle\s+true\b/i.test(catalogDict);
    const declaresPdfUa = /pdfuaid:part\s*>\s*1\s*</i.test(xmpText)
        || /pdfuaid:part\s*=\s*["']1["']/i.test(xmpText);

    const creationDate = parsePdfDateToIso(extractPdfStringField(infoDict, 'CreationDate'));
    const modDate = parsePdfDateToIso(extractPdfStringField(infoDict, 'ModDate'));
    const effectiveLastModified = parsePdfDateToIso(lastModifiedHint) || modDate || creationDate;

    // 3. 页数统计（严格排除 /Type /Pages）
    const pageObjects = [];
    let imageObjectCount = 0;

    for (const obj of objects.values()) {
        if (/\/Type\s*\/Page(?![sA-Za-z0-9_])/.test(obj.dictText)) {
            pageObjects.push(obj);
        }
        if (/\/Subtype\s*\/Image\b/.test(obj.dictText)) {
            imageObjectCount += 1;
        }
    }

    let pageCount = pageObjects.length;
    if (pageCount === 0) {
        for (const obj of objects.values()) {
            if (/\/Type\s*\/Pages\b/.test(obj.dictText)) {
                const countMatch = obj.dictText.match(/\/Count\s+(\d+)/);
                if (countMatch) {
                    pageCount = Math.max(pageCount, Number(countMatch[1]));
                }
            }
        }
    }
    if (pageCount === 0 && !isEncrypted) {
        return {
            parseError: 'CORRUPTED_OR_TRUNCATED_PDF',
            parseErrorMessage: 'PDF contains zero recognizable /Page objects.',
        };
    }
    pageCount = Math.max(1, pageCount);

    // 4. 内容流提取（仅非加密 PDF，全流共享整份 PDF 32 MB 解压预算）
    const extractedBlocks = [];
    const vectorStats = { horizontalLines: 0, verticalLines: 0, rectCount: 0, doImageCalls: 0 };

    if (!isEncrypted) {
        const visitedStreamObjNums = new Set();

        for (let pageIdx = 0; pageIdx < pageObjects.length; pageIdx += 1) {
            const contentRefs = extractPageContentRefs(pageObjects[pageIdx].dictText);
            for (const objNum of contentRefs) {
                if (visitedStreamObjNums.has(objNum)) continue;
                const streamObj = objects.get(objNum);
                if (!streamObj || !streamObj.streamBuffer) continue;
                if (/\/Subtype\s*\/Image\b|\/Type\s*\/XRef\b|\/Type\s*\/ObjStm\b|\/Type\s*\/Metadata\b/.test(streamObj.dictText)) {
                    continue;
                }
                visitedStreamObjNums.add(objNum);
                const { buffer: decoded, budgetExceeded } = decodeStreamBuffer(streamObj.dictText, streamObj.streamBuffer, inflateBudget);
                if (budgetExceeded) {
                    return {
                        parseError: 'PDF_COMPLEXITY_LIMIT_EXCEEDED',
                        parseErrorMessage: 'PDF content streams exceeded safety decompression budget (potential zip-bomb).',
                    };
                }
                if (!decoded || decoded.length === 0) continue;

                const parsed = parseContentStream(decoded.toString('latin1'), pageIdx);
                for (const b of parsed.blocks) {
                    if (extractedBlocks.length < MAX_TOTAL_TEXT_BLOCKS) {
                        extractedBlocks.push(b);
                    }
                }
                vectorStats.horizontalLines += parsed.horizontalLines;
                vectorStats.verticalLines += parsed.verticalLines;
                vectorStats.rectCount += parsed.rectCount;
                vectorStats.doImageCalls += parsed.doImageCalls;
            }
        }
    }

    const totalTextChars = extractedBlocks.reduce((acc, b) => acc + b.text.length, 0);
    const effectiveImageCount = Math.max(imageObjectCount, vectorStats.doImageCalls);
    const charsPerPage = totalTextChars / pageCount;
    const isLikelyScanned = !isEncrypted && (
        (totalTextChars < 30 && effectiveImageCount > 0)
        || (charsPerPage < 15 && effectiveImageCount >= pageCount)
    );

    const textToImageRatio = effectiveImageCount === 0
        ? (totalTextChars > 0 ? Number(totalTextChars.toFixed(1)) : 0)
        : Number((totalTextChars / (effectiveImageCount * 500)).toFixed(3));

    const layout = isEncrypted || isLikelyScanned
        ? { hasComplexTables: false, hasMultiColumnLayout: false, tabularRowCount: 0, multiColRowCount: 0, hasVectorTableGrid: false }
        : analyzeLayoutComplexity(extractedBlocks, vectorStats);

    // 5. ISO 14289-1 核心结构缺陷列表
    const structuralIssues = [];
    if (isEncrypted) structuralIssues.push('PDF is encrypted; automated tagging inspection and HTML reflow cannot access protected content streams.');
    if (!hasStructTreeRoot) structuralIssues.push('Missing /StructTreeRoot (untagged PDF; screen readers lack logical reading structure).');
    if (!hasMarkInfo || !isMarkedTrue) structuralIssues.push('Missing /MarkInfo << /Marked true >> declaration required by PDF/UA (ISO 14289-1).');
    if (!hasLang) structuralIssues.push('Missing document /Lang attribute (WCAG 2.1 SC 3.1.1 Language of Page).');
    if (!hasTitle) structuralIssues.push('Missing document /Title metadata (WCAG 2.1 SC 2.4.2 Page Titled).');
    if (isLikelyScanned) structuralIssues.push('Document appears to be a scanned image PDF with no usable digital text layer (OCR + human remediation required).');
    if (layout.hasComplexTables) structuralIssues.push('Complex multi-column/grid tables detected; automated reflow risks breaking row/column header associations.');
    if (layout.hasMultiColumnLayout) structuralIssues.push('Multi-column layout detected; manual reading-order verification is required.');

    const structuralChecksPassed = !isEncrypted
        && !isLikelyScanned
        && hasStructTreeRoot
        && hasMarkInfo
        && isMarkedTrue
        && hasLang
        && hasTitle;

    // 6. ADA Title II 三桶确定性分诊（严格遵守修改日期约束：有明确晚于截止日日期时不得误标豁免）
    const isBeforeCutoff = Boolean(effectiveLastModified && archiveCutoffDate && effectiveLastModified < archiveCutoffDate);
    const meetsDateCondition = effectiveLastModified ? isBeforeCutoff : Boolean(isArchivedHint);
    const isArchiveExemptCandidate = Boolean(
        (isArchivedHint || referencedOnActivePage === false)
        && meetsDateCondition,
    );

    const isComplexManual = isEncrypted
        || isLikelyScanned
        || layout.hasComplexTables
        || layout.hasMultiColumnLayout
        || pageCount > 200
        || totalTextChars === 0;

    let triageBucket;
    let triageReason;
    let manualReviewRequired;

    if (isArchiveExemptCandidate) {
        triageBucket = 'likely_exempt_candidate';
        const dateNote = effectiveLastModified
            ? `pre-dates the ${archiveCutoffDate} ADA Title II cutoff (last modified ${effectiveLastModified})`
            : `is flagged archived with no post-cutoff modification date relative to ${archiveCutoffDate}`;
        triageReason = `Document ${dateNote} and is marked unreferenced/archived. Verify all four DOJ archived-content exemption criteria (28 CFR § 35.201) with records/legal counsel before skipping remediation.`;
        manualReviewRequired = true;
    } else if (isComplexManual) {
        triageBucket = 'manual_remediation_required';
        const reasons = [];
        if (isEncrypted) reasons.push('encrypted');
        if (isLikelyScanned) reasons.push('scanned image-only');
        if (layout.hasComplexTables) reasons.push('complex tables');
        if (layout.hasMultiColumnLayout) reasons.push('multi-column layout');
        if (pageCount > 200) reasons.push(`high page count (${pageCount} pages)`);
        if (!isEncrypted && !isLikelyScanned && totalTextChars === 0) reasons.push('no extractable digital text');
        triageReason = `Active PDF requires specialist manual remediation due to: ${reasons.join(', ')}. Automated HTML reflow is disabled to prevent broken reading order or false compliance claims.`;
        manualReviewRequired = true;
    } else {
        triageBucket = 'action_required_digital';
        const postCutoffArchiveNote = (isArchivedHint && effectiveLastModified && !isBeforeCutoff)
            ? ` Note: although marked archived, its last modified date (${effectiveLastModified}) is on or after cutoff ${archiveCutoffDate}, so it cannot be triaged as a pre-cutoff archive exemption candidate.`
            : '';
        triageReason = (structuralChecksPassed
            ? 'Clean single-column digital PDF passes baseline ISO 14289-1 structural tag checks. Still perform manual screen-reader spot check for reading order, alt text, and color contrast, or publish as accessible WCAG 2.1 AA HTML5.'
            : 'Clean single-column digital-text PDF is missing PDF/UA structural accessibility tags. Strong candidate for fast WCAG 2.1 AA HTML5 reflow or lightweight PDF tagging remediation.') + postCutoffArchiveNote;
        manualReviewRequired = false;
    }

    const { estimatedRemediationCostUsd, potentialArchiveSavingsUsd } = estimateRemediationCosts({
        pageCount,
        triageBucket,
        structuralChecksPassed,
        isComplex: isComplexManual,
    });

    const remediationActions = [];
    if (triageBucket === 'likely_exempt_candidate') {
        remediationActions.push('Confirm the PDF is kept strictly for reference/research/recordkeeping, stored in a dedicated archive area, and unmodified since archiving.');
        remediationActions.push('Document exemption rationale in your ADA Title II transition log to avoid unnecessary $5–$25/page vendor remediation fees.');
    } else if (triageBucket === 'action_required_digital') {
        if (!structuralChecksPassed) {
            remediationActions.push('Enable reflowToHtml=true to generate a clean WCAG 2.1 AA semantic HTML5 draft ($0.40/doc) and publish as a web page instead of maintaining a PDF.');
        } else {
            remediationActions.push('Run a human screen-reader (NVDA/JAWS/VoiceOver) spot check to verify reading order, meaningful link text, and image alt descriptions.');
        }
    } else {
        remediationActions.push('Route to certified PDF/UA remediation specialist or rebuild from original authoring source (Word/InDesign).');
        if (isLikelyScanned) remediationActions.push('Perform verified OCR and manual semantic tagging; never rely on unreviewed auto-OCR for legal compliance.');
        if (layout.hasComplexTables) remediationActions.push('Manually define TH/TD scope, headers/id associations, and logical reading order in Adobe Acrobat Pro or PAC/axesPDF.');
    }

    const complianceDeadline = entityPopulationTier === 'small_under_50k' ? '2028-04-26' : '2027-04-26';

    return {
        parseError: null,
        pdfVersion,
        pageCount,
        triageBucket,
        triageReason,
        complianceDeadlineReference: complianceDeadline,
        structuralChecksPassed,
        manualReviewRequired,
        isEncrypted,
        isLikelyScanned,
        hasComplexTables: layout.hasComplexTables,
        hasMultiColumnLayout: layout.hasMultiColumnLayout,
        iso14289Signals: {
            hasStructTreeRoot,
            hasMarkInfo,
            isMarkedTrue,
            hasLang,
            language: language || null,
            hasTitle,
            title: title || null,
            displayDocTitle,
            declaresPdfUa,
        },
        metadata: {
            title: title || null,
            language: language || null,
            creationDate,
            modDate,
            effectiveLastModified,
        },
        contentProfile: {
            pageCount,
            totalTextChars,
            charsPerPage: Number(charsPerPage.toFixed(1)),
            imageCount: effectiveImageCount,
            textToImageRatio,
            tabularRowCount: layout.tabularRowCount,
            multiColRowCount: layout.multiColRowCount,
            vectorHorizontalLines: vectorStats.horizontalLines,
            vectorVerticalLines: vectorStats.verticalLines,
            vectorRectangles: vectorStats.rectCount,
        },
        structuralIssues,
        estimatedRemediationCostUsd,
        estimatedRemediationCostRangeUsd: estimatedRemediationCostUsd.formatted,
        potentialArchiveSavingsUsd,
        remediationActions,
        auditDurationMs: Number((performance.now() - startMs).toFixed(2)),
        disclaimer: LEGAL_DISCLAIMER,
        _extractedBlocks: extractedBlocks,
    };
}

import zlib from 'node:zlib';

function escapePdfText(str) {
    return String(str)
        .replace(/\\/g, '\\\\')
        .replace(/\(/g, '\\(')
        .replace(/\)/g, '\\)');
}

/**
 * 程序化构建带精确 xref 偏移表的真实合法 PDF Buffer（支持 FlateDecode 压缩流、多页、结构标记、加密字典、图像 XObject）。
 * @param {object} spec
 */
export function buildSyntheticPdf(spec = {}) {
    const {
        version = '1.7',
        title = null,
        titleHexUtf16 = false,
        lang = null,
        tagged = false,
        markedTrue = false,
        displayDocTitle = false,
        pdfUaXmp = false,
        creationDate = 'D:20260210120000Z',
        modDate = 'D:20260210120000Z',
        encrypted = false,
        compressStreams = true,
        pages = [
            {
                ops: [
                    'BT',
                    '/F1 18 Tf',
                    '72 720 Td',
                    '(Default Municipal Document) Tj',
                    '/F1 11 Tf',
                    '0 -28 Td',
                    '(This is a clean single-column digital text paragraph.) Tj',
                    'ET',
                ].join('\n'),
                hasImage: false,
            },
        ],
    } = spec;

    const objects = [];
    const addObj = (dictStr, streamBuf = null) => {
        const id = objects.length + 1;
        objects.push({ id, dictStr, streamBuf });
        return id;
    };

    // 预留 Catalog (1) 和 Pages (2) 和 Font (3)
    const catalogId = addObj('');
    const pagesId = addObj('');
    const fontId = addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>');

    let structTreeId = null;
    if (tagged) {
        structTreeId = addObj('<< /Type /StructTreeRoot /K [] >>');
    }

    let xmpId = null;
    if (pdfUaXmp) {
        const xmpXml = `<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description xmlns:pdfuaid="http://www.aiim.org/pdfua/ns/id/" xmlns:dc="http://purl.org/dc/elements/1.1/"><pdfuaid:part>1</pdfuaid:part><dc:title><rdf:Alt><rdf:li xml:lang="x-default">${title || 'Accessible Policy'}</rdf:li></rdf:Alt></dc:title></rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>`;
        const xmpBuf = Buffer.from(xmpXml, 'utf8');
        xmpId = addObj(`<< /Type /Metadata /Subtype /XML /Length ${xmpBuf.length} >>`, xmpBuf);
    }

    const pageIds = [];
    for (const page of pages) {
        let imgId = null;
        if (page.hasImage) {
            // 伪造一个极小图像 XObject 流（满足 PDF 结构）
            const imgData = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0xff, 0xd9]);
            imgId = addObj(
                `<< /Type /XObject /Subtype /Image /Width 1650 /Height 2200 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${imgData.length} >>`,
                imgData,
            );
        }

        const rawOps = Buffer.from(page.ops || '', 'latin1');
        const streamBuf = compressStreams ? zlib.deflateSync(rawOps) : rawOps;
        const filterPart = compressStreams ? '/Filter /FlateDecode ' : '';
        const contentId = addObj(`<< ${filterPart}/Length ${streamBuf.length} >>`, streamBuf);

        const xobjPart = imgId ? ` /XObject << /Im1 ${imgId} 0 R >>` : '';
        const pageId = addObj(
            `<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 ${fontId} 0 R >>${xobjPart} >> /Contents ${contentId} 0 R >>`,
        );
        pageIds.push(pageId);
    }

    // 填充 Pages
    objects[pagesId - 1].dictStr = `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pageIds.length} >>`;

    // 填充 Catalog
    const catalogParts = [`/Type /Catalog`, `/Pages ${pagesId} 0 R`];
    if (structTreeId) catalogParts.push(`/StructTreeRoot ${structTreeId} 0 R`);
    if (markedTrue) catalogParts.push('/MarkInfo << /Marked true >>');
    if (lang) catalogParts.push(`/Lang (${escapePdfText(lang)})`);
    if (displayDocTitle) catalogParts.push('/ViewerPreferences << /DisplayDocTitle true >>');
    if (xmpId) catalogParts.push(`/Metadata ${xmpId} 0 R`);
    objects[catalogId - 1].dictStr = `<< ${catalogParts.join(' ')} >>`;

    // Info 字典
    let infoId = null;
    const infoParts = [];
    if (title) {
        if (titleHexUtf16) {
            const le = Buffer.from(title, 'utf16le');
            const be = Buffer.alloc(le.length);
            for (let i = 0; i + 1 < le.length; i += 2) {
                be[i] = le[i + 1];
                be[i + 1] = le[i];
            }
            infoParts.push(`/Title <FEFF${be.toString('hex').toUpperCase()}>`);
        } else {
            infoParts.push(`/Title (${escapePdfText(title)})`);
        }
    }
    if (creationDate) infoParts.push(`/CreationDate (${escapePdfText(creationDate)})`);
    if (modDate) infoParts.push(`/ModDate (${escapePdfText(modDate)})`);
    if (infoParts.length > 0) {
        infoId = addObj(`<< ${infoParts.join(' ')} >>`);
    }

    // 可选加密字典
    let encryptId = null;
    if (encrypted) {
        encryptId = addObj('<< /Filter /Standard /V 2 /R 3 /Length 128 /P -4 /O <00112233445566778899AABBCCDDEEFF> /U <FFEEDDCCBBAA99887766554433221100> >>');
    }

    // 拼装完整二进制 PDF + xref
    const chunks = [];
    let offset = 0;
    const pushBuf = (b) => {
        chunks.push(b);
        offset += b.length;
    };
    const pushStr = (s) => pushBuf(Buffer.from(s, 'latin1'));

    pushStr(`%PDF-${version}\n%\xE2\xE3\xCF\xD3\n`);

    const offsets = [0];
    for (const obj of objects) {
        offsets.push(offset);
        pushStr(`${obj.id} 0 obj\n${obj.dictStr}\n`);
        if (obj.streamBuf !== null) {
            pushStr('stream\n');
            pushBuf(obj.streamBuf);
            pushStr('\nendstream\n');
        }
        pushStr('endobj\n');
    }

    const xrefOffset = offset;
    pushStr(`xref\n0 ${objects.length + 1}\n`);
    pushStr('0000000000 65535 f \n');
    for (let i = 1; i <= objects.length; i += 1) {
        pushStr(`${String(offsets[i]).padStart(10, '0')} 00000 n \n`);
    }

    const trailerParts = [`/Size ${objects.length + 1}`, `/Root ${catalogId} 0 R`];
    if (infoId) trailerParts.push(`/Info ${infoId} 0 R`);
    if (encryptId) trailerParts.push(`/Encrypt ${encryptId} 0 R`);

    pushStr(`trailer\n<< ${trailerParts.join(' ')} >>\nstartxref\n${xrefOffset}\n%%EOF\n`);

    return Buffer.concat(chunks);
}

/**
 * 12 份仿真政府/高校 PDF 测试套件工厂。
 */
export function createGovernmentTestFixtures() {
    // 1. 合规结构标记单栏市政政策
    const taggedCompliantPolicy = buildSyntheticPdf({
        title: 'City of Oakridge Public Records Access Policy',
        lang: 'en-US',
        tagged: true,
        markedTrue: true,
        displayDocTitle: true,
        pdfUaXmp: true,
        modDate: 'D:20260915090000Z',
        pages: [
            {
                ops: [
                    'BT',
                    '/F1 20 Tf 1 0 0 1 72 720 Tm (Public Records Access Policy) Tj',
                    '/F1 12 Tf 1 0 0 1 72 685 Tm (Effective September 2026, all digital public notices follow WCAG 2.1 AA.) Tj',
                    '/F1 15 Tf 1 0 0 1 72 645 Tm (How to Submit a Request) Tj',
                    '/F1 12 Tf 1 0 0 1 72 620 Tm (1. Complete the online public records intake form.) Tj',
                    '1 0 0 1 72 600 Tm (2. Receive confirmation within five business days.) Tj',
                    'ET',
                ].join('\n'),
            },
        ],
    });

    // 2. 无标记单栏学区会议议程（最佳 HTML5 重排目标）
    const untaggedSingleColumnAgenda = buildSyntheticPdf({
        title: null,
        lang: null,
        tagged: false,
        markedTrue: false,
        modDate: 'D:20261101100000Z',
        pages: [
            {
                ops: [
                    'BT',
                    '/F1 22 Tf 1 0 0 1 72 730 Tm (Board of Education Regular Meeting Agenda) Tj',
                    '/F1 12 Tf 1 0 0 1 72 695 Tm (Meeting Date: November 12, 2026 at District Hall Room 204.) Tj',
                    '/F1 16 Tf 1 0 0 1 72 655 Tm (Action Items for Public Vote) Tj',
                    '/F1 12 Tf 1 0 0 1 72 630 Tm (- Approve FY2027 elementary school library textbook procurement.) Tj',
                    '1 0 0 1 72 610 Tm (- Adopt updated district web accessibility transition roadmap.) Tj',
                    '1 0 0 1 72 590 Tm (- Authorize campus bus fleet safety inspection contract renewal.) Tj',
                    'ET',
                ].join('\n'),
            },
        ],
    });

    // 3. 3 页无标记公立大学课程大纲
    const untaggedMultiPageSyllabus = buildSyntheticPdf({
        title: 'CS 201 Introduction to Accessible Computing Syllabus',
        lang: 'en-US',
        tagged: false,
        markedTrue: false,
        modDate: 'D:20260820083000Z',
        pages: [
            {
                ops: [
                    'BT',
                    '/F1 20 Tf 1 0 0 1 72 720 Tm (CS 201 Accessible Computing Syllabus) Tj',
                    '/F1 12 Tf 1 0 0 1 72 690 Tm (Instructor: Prof. Elena Vance, Department of Computer Science.) Tj',
                    '/F1 12 Tf 1 0 0 1 72 665 Tm (This course covers semantic HTML5, ARIA landmarks, and keyboard focus management.) Tj',
                    'ET',
                ].join('\n'),
            },
            {
                ops: [
                    'BT',
                    '/F1 16 Tf 1 0 0 1 72 720 Tm (Weekly Reading Schedule) Tj',
                    '/F1 12 Tf 1 0 0 1 72 690 Tm (1. Week One: WCAG 2.1 Perceivable and Operable principles.) Tj',
                    '1 0 0 1 72 670 Tm (2. Week Two: Screen reader navigation with NVDA and VoiceOver.) Tj',
                    'ET',
                ].join('\n'),
            },
            {
                ops: [
                    'BT',
                    '/F1 16 Tf 1 0 0 1 72 720 Tm (Grading Breakdown) Tj',
                    '/F1 12 Tf 1 0 0 1 72 690 Tm (Assignments account for 60 percent and final accessibility audit accounts for 40 percent.) Tj',
                    'ET',
                ].join('\n'),
            },
        ],
    });

    // 4. 复杂市政财务表格 PDF（矢量网格 + 4 列数据 → manual_remediation_required）
    const complexBudgetTable = buildSyntheticPdf({
        title: 'FY2027 Municipal Capital Budget Table',
        lang: 'en-US',
        tagged: false,
        markedTrue: false,
        modDate: 'D:20261010140000Z',
        pages: [
            {
                ops: [
                    '72 660 468 24 re S',
                    '72 636 468 24 re S',
                    '72 612 468 24 re S',
                    '72 588 468 24 re S',
                    '72 564 468 24 re S',
                    '72 540 468 24 re S',
                    '72 684 m 540 684 l S',
                    '72 660 m 540 660 l S',
                    '72 636 m 540 636 l S',
                    '72 612 m 540 612 l S',
                    '180 540 m 180 684 l S',
                    '300 540 m 300 684 l S',
                    '420 540 m 420 684 l S',
                    'BT',
                    '/F1 11 Tf',
                    '1 0 0 1 78 668 Tm (Department) Tj 1 0 0 1 190 668 Tm (FY2025) Tj 1 0 0 1 310 668 Tm (FY2026) Tj 1 0 0 1 430 668 Tm (FY2027) Tj',
                    '1 0 0 1 78 644 Tm (Public Works) Tj 1 0 0 1 190 644 Tm ($4,200,000) Tj 1 0 0 1 310 644 Tm ($4,450,000) Tj 1 0 0 1 430 644 Tm ($4,890,000) Tj',
                    '1 0 0 1 78 620 Tm (Parks & Rec) Tj 1 0 0 1 190 620 Tm ($1,850,000) Tj 1 0 0 1 310 620 Tm ($1,920,000) Tj 1 0 0 1 430 620 Tm ($2,100,000) Tj',
                    '1 0 0 1 78 596 Tm (Transit Ops) Tj 1 0 0 1 190 596 Tm ($6,100,000) Tj 1 0 0 1 310 596 Tm ($6,400,000) Tj 1 0 0 1 430 596 Tm ($6,950,000) Tj',
                    '1 0 0 1 78 572 Tm (IT & ADA) Tj 1 0 0 1 190 572 Tm ($950,000) Tj 1 0 0 1 310 572 Tm ($1,180,000) Tj 1 0 0 1 430 572 Tm ($1,640,000) Tj',
                    'ET',
                ].join('\n'),
            },
        ],
    });

    // 5. 多栏排版校园新闻简报（双栏文本坐标显著分离 → manual_remediation_required）
    const multiColumnNewsletter = buildSyntheticPdf({
        title: 'State University Fall Campus Newsletter',
        lang: 'en-US',
        tagged: false,
        markedTrue: false,
        modDate: 'D:20260928110000Z',
        pages: [
            {
                ops: [
                    'BT',
                    '/F1 18 Tf 1 0 0 1 72 740 Tm (Campus Accessibility Quarterly) Tj',
                    '/F1 11 Tf',
                    '1 0 0 1 54 690 Tm (Left column article discusses new student library study rooms.) Tj',
                    '1 0 0 1 320 690 Tm (Right column sidebar highlights upcoming spring registration dates.) Tj',
                    '1 0 0 1 54 670 Tm (Facilities completed elevator tactile braille upgrades in October.) Tj',
                    '1 0 0 1 320 670 Tm (Financial aid priority filing deadline falls on March fifteenth.) Tj',
                    '1 0 0 1 54 650 Tm (Faculty workshops on accessible course packets begin next Tuesday.) Tj',
                    '1 0 0 1 320 650 Tm (Shuttle bus evening route adds two extra stops near North Hall.) Tj',
                    '1 0 0 1 54 630 Tm (Students may request alternate media formats via Disability Services.) Tj',
                    '1 0 0 1 320 630 Tm (Campus health clinic extends flu vaccination walk-in hours Friday.) Tj',
                    'ET',
                ].join('\n'),
            },
        ],
    });

    // 6. 纯扫描图像市政条例（2 页纯图像 XObject，无文本 → isLikelyScanned + manual_remediation_required）
    const scannedOrdinance = buildSyntheticPdf({
        title: null,
        lang: null,
        tagged: false,
        markedTrue: false,
        modDate: 'D:20260601090000Z',
        pages: [
            { ops: 'q 612 0 0 792 0 0 cm /Im1 Do Q', hasImage: true },
            { ops: 'q 612 0 0 792 0 0 cm /Im1 Do Q', hasImage: true },
        ],
    });

    // 7. 加密人事表（/Encrypt → isEncrypted + manual_remediation_required）
    const encryptedHrForm = buildSyntheticPdf({
        title: 'Confidential Municipal HR Benefits Election Form',
        lang: 'en-US',
        tagged: false,
        markedTrue: false,
        encrypted: true,
        modDate: 'D:20260715160000Z',
        pages: [
            {
                ops: 'BT /F1 12 Tf 72 720 Td (Encrypted stream placeholder) Tj ET',
            },
        ],
    });

    // 8. 2021 年归档历史市政会议纪要（配合 referencedOnActivePage: false → likely_exempt_candidate）
    const archivedHistoricalMinutes = buildSyntheticPdf({
        title: 'City Council Minutes May 2021 Archive',
        lang: null,
        tagged: false,
        markedTrue: false,
        creationDate: 'D:20210514120000Z',
        modDate: 'D:20210514120000Z',
        pages: [
            {
                ops: [
                    'BT',
                    '/F1 16 Tf 1 0 0 1 72 720 Tm (City Council Minutes May 14 2021) Tj',
                    '/F1 11 Tf 1 0 0 1 72 690 Tm (Historical record retained exclusively in the municipal archive vault.) Tj',
                    'ET',
                ].join('\n'),
            },
        ],
    });

    // 9. XSS 注入测试单栏 PDF
    const xssInjectionSingleColumn = buildSyntheticPdf({
        title: 'Notice <script>alert("xss")</script> & Safety',
        lang: 'en-US',
        tagged: false,
        pages: [
            {
                ops: [
                    'BT',
                    '/F1 18 Tf 1 0 0 1 72 720 Tm (<img src=x onerror=alert(1)> Public Safety Notice) Tj',
                    '/F1 12 Tf 1 0 0 1 72 685 Tm (Water main flush scheduled for <script>evil()</script> & Zone B.) Tj',
                    'ET',
                ].join('\n'),
            },
        ],
    });

    // 10. UTF-16BE 十六进制标题与西班牙语语言标签
    const utf16TitleAndLangPdf = buildSyntheticPdf({
        title: 'Aviso Publico de Servicios 2026',
        titleHexUtf16: true,
        lang: 'es-US',
        tagged: true,
        markedTrue: true,
        modDate: 'D:20261110120000Z',
        pages: [
            {
                ops: [
                    'BT',
                    '/F1 18 Tf 1 0 0 1 72 720 Tm (Aviso Publico de Servicios Municipales) Tj',
                    '/F1 12 Tf 1 0 0 1 72 685 Tm (Informacion comunitaria disponible en formato HTML accesible.) Tj',
                    'ET',
                ].join('\n'),
            },
        ],
    });

    // 11. 截断损坏 PDF
    const truncatedCorruptedPdf = Buffer.from('%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R', 'latin1');

    // 12. 伪装成 PDF 的 HTML 文档
    const nonPdfHtmlDisguise = Buffer.from('<!DOCTYPE html><html><body><h1>404 Not Found</h1></body></html>', 'utf8');

    return {
        taggedCompliantPolicy,
        untaggedSingleColumnAgenda,
        untaggedMultiPageSyllabus,
        complexBudgetTable,
        multiColumnNewsletter,
        scannedOrdinance,
        encryptedHrForm,
        archivedHistoricalMinutes,
        xssInjectionSingleColumn,
        utf16TitleAndLangPdf,
        truncatedCorruptedPdf,
        nonPdfHtmlDisguise,
    };
}

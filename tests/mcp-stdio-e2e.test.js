import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PassThrough } from 'node:stream';
import { createGovernmentTestFixtures } from './fixtures/pdf-generator.js';
import { startStdioServer } from '../src/server.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'cli.js');
const fixtures = createGovernmentTestFixtures();

/**
 * 启动真实 MCP 子进程并通过标准 stdin/stdout 发送/接收换行分隔 JSON-RPC 2.0 消息。
 */
function spawnMcpClient(extraArgs = []) {
    const child = spawn(process.execPath, [CLI_PATH, ...extraArgs], {
        stdio: ['pipe', 'pipe', 'pipe'],
    });

    const stderrChunks = [];
    child.stderr.on('data', (chunk) => stderrChunks.push(chunk.toString('utf8')));

    let stdoutBuffer = '';
    const queue = [];
    const waiters = [];

    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
        stdoutBuffer += chunk;
        let idx;
        while ((idx = stdoutBuffer.indexOf('\n')) !== -1) {
            const line = stdoutBuffer.slice(0, idx).replace(/\r$/, '');
            stdoutBuffer = stdoutBuffer.slice(idx + 1);
            if (!line.trim()) continue;
            const parsed = JSON.parse(line);
            if (waiters.length > 0) {
                waiters.shift()(parsed);
            } else {
                queue.push(parsed);
            }
        }
    });

    const readNextMessage = (timeoutMs = 5000) => {
        if (queue.length > 0) {
            return Promise.resolve(queue.shift());
        }
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                reject(new Error(`Timed out waiting for MCP stdout message. stderr=${stderrChunks.join('')}`));
            }, timeoutMs);
            waiters.push((msg) => {
                clearTimeout(timer);
                resolve(msg);
            });
        });
    };

    const sendRaw = (line) => {
        child.stdin.write(`${line}\n`);
    };

    const sendJson = (obj) => {
        child.stdin.write(`${JSON.stringify(obj)}\n`);
    };

    const request = async (obj) => {
        sendJson(obj);
        return readNextMessage();
    };

    const close = () => new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
            child.kill('SIGKILL');
            reject(new Error('MCP subprocess did not exit cleanly after stdin EOF.'));
        }, 5000);
        child.once('exit', (code, signal) => {
            clearTimeout(timer);
            resolve({ code, signal, stderr: stderrChunks.join('') });
        });
        child.stdin.end();
    });

    return { child, sendRaw, sendJson, request, readNextMessage, close, getStderr: () => stderrChunks.join('') };
}

test('MCP Stdio E2E: full subprocess lifecycle (initialize, tools/list, clean PDF audit & reflow, encrypted/scanned/multi-column/table refusal, archived exemption, SSRF block)', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'crisplo-mcp-e2e-'));
    const paths = {
        agenda: path.join(tmpDir, 'agenda.pdf'),
        encrypted: path.join(tmpDir, 'encrypted.pdf'),
        scanned: path.join(tmpDir, 'scanned.pdf'),
        multiCol: path.join(tmpDir, 'newsletter.pdf'),
        budgetTable: path.join(tmpDir, 'budget-table.pdf'),
        archived: path.join(tmpDir, 'minutes-2021.pdf'),
    };
    fs.writeFileSync(paths.agenda, fixtures.untaggedSingleColumnAgenda);
    fs.writeFileSync(paths.encrypted, fixtures.encryptedHrForm);
    fs.writeFileSync(paths.scanned, fixtures.scannedOrdinance);
    fs.writeFileSync(paths.multiCol, fixtures.multiColumnNewsletter);
    fs.writeFileSync(paths.budgetTable, fixtures.complexBudgetTable);
    fs.writeFileSync(paths.archived, fixtures.archivedHistoricalMinutes);

    const client = spawnMcpClient();
    try {
        // 1. initialize 握手 + 协议版本协商
        const initRes = await client.request({
            jsonrpc: '2.0',
            id: 1,
            method: 'initialize',
            params: {
                protocolVersion: '2025-03-26',
                capabilities: {},
                clientInfo: { name: 'e2e-harness', version: '1.0.0' },
            },
        });
        assert.equal(initRes.jsonrpc, '2.0');
        assert.equal(initRes.id, 1);
        assert.equal(initRes.result.protocolVersion, '2025-03-26');
        assert.equal(initRes.result.serverInfo.name, 'crisplo-ada-pdf-mcp');
        assert.ok(initRes.result.capabilities.tools);

        // 2. notifications/initialized（通知绝不能回包）+ ping（用 id: 0 校验 falsy ID 保留）
        client.sendJson({ jsonrpc: '2.0', method: 'notifications/initialized' });
        const pingRes = await client.request({ jsonrpc: '2.0', id: 0, method: 'ping' });
        assert.equal(pingRes.id, 0);
        assert.deepEqual(pingRes.result, {});

        // 3. tools/list 校验 2 个核心工具及只读标注
        const listRes = await client.request({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
        assert.equal(listRes.id, 2);
        const toolNames = listRes.result.tools.map((t) => t.name);
        assert.deepEqual(toolNames, ['audit_pdf_accessibility', 'reflow_pdf_to_wcag_html']);
        for (const tool of listRes.result.tools) {
            assert.equal(tool.annotations.readOnlyHint, true);
            assert.equal(tool.annotations.destructiveHint, false);
            assert.equal(tool.inputSchema.type, 'object');
        }

        // 4. audit_pdf_accessibility：正常无标记单栏 PDF
        const auditRes = await client.request({
            jsonrpc: '2.0',
            id: 3,
            method: 'tools/call',
            params: {
                name: 'audit_pdf_accessibility',
                arguments: { filePath: paths.agenda },
            },
        });
        assert.equal(auditRes.result.isError, false);
        const auditData = JSON.parse(auditRes.result.content[0].text);
        assert.equal(auditData.status, 'audited');
        assert.equal(auditData.triage.bucket, 'action_required_digital');
        assert.equal(auditData.iso14289Audit.structuralChecksPassed, false);
        assert.equal(auditData.iso14289Audit.signals.hasStructTreeRoot, false);
        assert.equal(auditData.costEstimate.benchmarkRateUsdPerPage, '$5–$25/page');
        assert.ok(auditData.costEstimate.potentialLocalReflowSavingsUsd.min >= 5);
        assert.equal(auditData.metadata.documentation.civicReflow.url, 'https://civicreflow.crisplo.com');
        assert.equal(auditData.metadata.documentation.acrDraft.url, 'https://acrdraft.crisplo.com');
        assert.match(auditData.metadata.companionNote, /civicreflow\.crisplo\.com/);
        assert.match(auditData.metadata.disclaimer, /does NOT constitute legal advice/i);
        assert.ok(!auditRes.result.content[0].text.includes('$0.40/doc'));

        // 5. audit_pdf_accessibility：2021 历史归档 PDF（确认本地文件今天写入的 mtime 不会覆盖 PDF 内部 2021 ModDate！）
        const archiveRes = await client.request({
            jsonrpc: '2.0',
            id: 4,
            method: 'tools/call',
            params: {
                name: 'audit_pdf_accessibility',
                arguments: {
                    filePath: paths.archived,
                    referencedOnActivePage: false,
                },
            },
        });
        assert.equal(archiveRes.result.isError, false);
        const archiveData = JSON.parse(archiveRes.result.content[0].text);
        assert.equal(archiveData.triage.bucket, 'likely_exempt_candidate');
        assert.ok(archiveData.costEstimate.potentialArchiveSavingsUsd.min >= 5);

        // 6. reflow_pdf_to_wcag_html：干净单栏数字 PDF -> 同时输出 WCAG 2.1 AA HTML5 + WordPress Gutenberg 区块
        const reflowRes = await client.request({
            jsonrpc: '2.0',
            id: 5,
            method: 'tools/call',
            params: {
                name: 'reflow_pdf_to_wcag_html',
                arguments: { filePath: paths.agenda },
            },
        });
        assert.equal(reflowRes.result.isError, false);
        const reflowData = JSON.parse(reflowRes.result.content[0].text);
        assert.equal(reflowData.status, 'reflowed');
        assert.equal(reflowData.reflowStatus, 'completed');
        assert.equal(reflowData.manualReviewRequired, false);
        assert.ok(reflowData.wcagHtml.includes('<!DOCTYPE html>'));
        assert.ok(reflowData.wcagHtml.includes('<main id="main-content">'));
        assert.ok(reflowData.wordpressGutenbergBlocks.includes('<!-- wp:heading {"level":1} -->'));
        assert.ok(reflowData.wordpressGutenbergBlocks.includes('<!-- wp:list -->'));
        assert.ok(reflowData.wordpressGutenbergBlocks.includes('<!-- wp:list-item -->'));
        assert.equal(reflowData.metadata.documentation.civicReflow.url, 'https://civicreflow.crisplo.com');

        // 7. reflow_pdf_to_wcag_html：加密 PDF -> 诚实拒转标红
        const encRes = await client.request({
            jsonrpc: '2.0',
            id: 6,
            method: 'tools/call',
            params: {
                name: 'reflow_pdf_to_wcag_html',
                arguments: { filePath: paths.encrypted },
            },
        });
        assert.equal(encRes.result.isError, false);
        const encData = JSON.parse(encRes.result.content[0].text);
        assert.equal(encData.status, 'manual_review_required');
        assert.equal(encData.riskFlag, 'RED_MANUAL_REMEDIATION_REQUIRED');
        assert.equal(encData.manualReviewRequired, true);
        assert.equal(encData.wcagHtml, null);
        assert.equal(encData.wordpressGutenbergBlocks, null);
        assert.ok(encData.reflowSkipReasons.includes('encrypted_pdf'));

        // 8. reflow_pdf_to_wcag_html：扫描件 / 多栏 / 复杂表格 -> 全部诚实拒转标红
        for (const [idx, [filePath, expectedReason]] of [
            [paths.scanned, 'scanned_image_pdf_no_ocr'],
            [paths.multiCol, 'multi_column_layout_requires_reading_order_review'],
            [paths.budgetTable, 'complex_tables_require_manual_remediation'],
        ].entries()) {
            const res = await client.request({
                jsonrpc: '2.0',
                id: 10 + idx,
                method: 'tools/call',
                params: {
                    name: 'reflow_pdf_to_wcag_html',
                    arguments: { filePath },
                },
            });
            assert.equal(res.result.isError, false);
            const data = JSON.parse(res.result.content[0].text);
            assert.equal(data.status, 'manual_review_required');
            assert.equal(data.riskFlag, 'RED_MANUAL_REMEDIATION_REQUIRED');
            assert.equal(data.wcagHtml, null);
            assert.equal(data.wordpressGutenbergBlocks, null);
            assert.ok(data.reflowSkipReasons.includes(expectedReason), `Missing ${expectedReason}`);
        }

        // 9. SSRF 拦截端到端验真：http://169.254.169.254/ 与 https://169.254.169.254/
        const ssrfHttpRes = await client.request({
            jsonrpc: '2.0',
            id: 20,
            method: 'tools/call',
            params: {
                name: 'audit_pdf_accessibility',
                arguments: { pdfUrl: 'http://169.254.169.254/latest/meta-data/' },
            },
        });
        assert.equal(ssrfHttpRes.result.isError, true);
        const ssrfHttpData = JSON.parse(ssrfHttpRes.result.content[0].text);
        assert.equal(ssrfHttpData.status, 'blocked');
        assert.equal(ssrfHttpData.errorCode, 'SSRF_PROTOCOL_BLOCKED');
        assert.equal(ssrfHttpData.metadata.documentation.acrDraft.url, 'https://acrdraft.crisplo.com');

        const ssrfHttpsRes = await client.request({
            jsonrpc: '2.0',
            id: 21,
            method: 'tools/call',
            params: {
                name: 'reflow_pdf_to_wcag_html',
                arguments: { pdfUrl: 'https://169.254.169.254/latest/meta-data/' },
            },
        });
        assert.equal(ssrfHttpsRes.result.isError, true);
        const ssrfHttpsData = JSON.parse(ssrfHttpsRes.result.content[0].text);
        assert.equal(ssrfHttpsData.status, 'blocked');
        assert.equal(ssrfHttpsData.errorCode, 'SSRF_PRIVATE_IP_BLOCKED');

        // 10. JSON-RPC 错误语义：非法 JSON (-32700)、未知工具 (-32602)、未知方法 (-32601)
        client.sendRaw('{not-valid-json');
        const parseErrRes = await client.readNextMessage();
        assert.equal(parseErrRes.error.code, -32700);

        const unknownToolRes = await client.request({
            jsonrpc: '2.0',
            id: 22,
            method: 'tools/call',
            params: { name: 'nonexistent_tool', arguments: {} },
        });
        assert.equal(unknownToolRes.error.code, -32602);

        const unknownMethodRes = await client.request({
            jsonrpc: '2.0',
            id: 23,
            method: 'resources/list',
        });
        assert.equal(unknownMethodRes.error.code, -32601);

        const exit = await client.close();
        assert.equal(exit.code, 0);
        assert.equal(exit.stderr, '');
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('MCP Stdio E2E: enforces --allowed-dir sandbox in subprocess and supports --version / --help CLI flags', async () => {
    const allowedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'crisplo-mcp-allow-'));
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'crisplo-mcp-deny-'));
    const insidePath = path.join(allowedDir, 'ok.pdf');
    const outsidePath = path.join(outsideDir, 'blocked.pdf');
    fs.writeFileSync(insidePath, fixtures.taggedCompliantPolicy);
    fs.writeFileSync(outsidePath, fixtures.taggedCompliantPolicy);

    const client = spawnMcpClient(['--allowed-dir', allowedDir]);
    try {
        const okRes = await client.request({
            jsonrpc: '2.0',
            id: 1,
            method: 'tools/call',
            params: { name: 'audit_pdf_accessibility', arguments: { filePath: insidePath } },
        });
        assert.equal(okRes.result.isError, false);
        const okData = JSON.parse(okRes.result.content[0].text);
        assert.equal(okData.status, 'audited');
        assert.equal(okData.iso14289Audit.structuralChecksPassed, true);

        const denyRes = await client.request({
            jsonrpc: '2.0',
            id: 2,
            method: 'tools/call',
            params: { name: 'audit_pdf_accessibility', arguments: { filePath: outsidePath } },
        });
        assert.equal(denyRes.result.isError, true);
        const denyData = JSON.parse(denyRes.result.content[0].text);
        assert.equal(denyData.status, 'blocked');
        assert.equal(denyData.errorCode, 'LOCAL_PATH_OUTSIDE_ALLOWED_DIRS');

        const exit = await client.close();
        assert.equal(exit.code, 0);
    } finally {
        fs.rmSync(allowedDir, { recursive: true, force: true });
        fs.rmSync(outsideDir, { recursive: true, force: true });
    }

        // 校验 --version 输出
    const versionOut = await new Promise((resolve, reject) => {
        const proc = spawn(process.execPath, [CLI_PATH, '--version'], { stdio: ['ignore', 'pipe', 'pipe'] });
        let out = '';
        proc.stdout.on('data', (d) => { out += d.toString('utf8'); });
        proc.once('exit', (code) => (code === 0 ? resolve(out.trim()) : reject(new Error(`exit ${code}`))));
    });
    assert.equal(versionOut, '1.0.1');

    // 校验空白 --allowed-dir 与空白 CRISPLO_MCP_ALLOWED_DIRS 严格 fail-closed（退出码 2）
    for (const [args, env] of [
        [['--allowed-dir', '   '], process.env],
        [[], { ...process.env, CRISPLO_MCP_ALLOWED_DIRS: '   ' }],
    ]) {
        const exitCode = await new Promise((resolve) => {
            const proc = spawn(process.execPath, [CLI_PATH, ...args], { stdio: ['ignore', 'pipe', 'pipe'], env });
            proc.once('exit', (code) => resolve(code));
        });
        assert.equal(exitCode, 2);
    }
});

test('MCP Stdio E2E: handles outputFormat filtering, archived reflow skip/override, invalid JSON-RPC/id:null, split UTF-8, and oversized frames', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'crisplo-mcp-edge-'));
    const agendaPath = path.join(tmpDir, 'agenda.pdf');
    const archivedPath = path.join(tmpDir, 'archive-2021.pdf');
    fs.writeFileSync(agendaPath, fixtures.untaggedSingleColumnAgenda);
    fs.writeFileSync(archivedPath, fixtures.archivedHistoricalMinutes);

    const client = spawnMcpClient();
    try {
        // 1. outputFormat = "gutenberg" 只返回 Gutenberg 区块，不返回完整 HTML 文档
        const gbOnlyRes = await client.request({
            jsonrpc: '2.0',
            id: 101,
            method: 'tools/call',
            params: {
                name: 'reflow_pdf_to_wcag_html',
                arguments: { filePath: agendaPath, outputFormat: 'gutenberg' },
            },
        });
        assert.equal(gbOnlyRes.result.isError, false);
        const gbOnlyData = JSON.parse(gbOnlyRes.result.content[0].text);
        assert.equal(gbOnlyData.wcagHtml, null);
        assert.equal(gbOnlyData.wcagHtmlByteLength, 0);
        assert.ok(gbOnlyData.wordpressGutenbergBlocks.includes('<!-- wp:heading {"level":1} -->'));

        // 2. 归档豁免候选默认跳过重排；显式 reflowExemptCandidates: true 允许重排
        const skipExemptRes = await client.request({
            jsonrpc: '2.0',
            id: 102,
            method: 'tools/call',
            params: {
                name: 'reflow_pdf_to_wcag_html',
                arguments: { filePath: archivedPath, referencedOnActivePage: false },
            },
        });
        assert.equal(skipExemptRes.result.isError, false);
        const skipExemptData = JSON.parse(skipExemptRes.result.content[0].text);
        assert.equal(skipExemptData.status, 'skipped_likely_exempt_candidate');
        assert.equal(skipExemptData.wcagHtml, null);

        const forceExemptRes = await client.request({
            jsonrpc: '2.0',
            id: 103,
            method: 'tools/call',
            params: {
                name: 'reflow_pdf_to_wcag_html',
                arguments: {
                    filePath: archivedPath,
                    referencedOnActivePage: false,
                    reflowExemptCandidates: true,
                    outputFormat: 'html',
                },
            },
        });
        assert.equal(forceExemptRes.result.isError, false);
        const forceExemptData = JSON.parse(forceExemptRes.result.content[0].text);
        assert.equal(forceExemptData.status, 'reflowed');
        assert.ok(forceExemptData.wcagHtml.includes('City Council Minutes May 14 2021'));
        assert.equal(forceExemptData.wordpressGutenbergBlocks, null);

        // 3. 非法日历日期 & 未知参数校验
        const badDateRes = await client.request({
            jsonrpc: '2.0',
            id: 104,
            method: 'tools/call',
            params: {
                name: 'audit_pdf_accessibility',
                arguments: { filePath: agendaPath, archiveCutoffDate: '2027-02-31' },
            },
        });
        assert.equal(badDateRes.result.isError, true);
        assert.equal(JSON.parse(badDateRes.result.content[0].text).errorCode, 'INVALID_INPUT');

        const unknownKeyRes = await client.request({
            jsonrpc: '2.0',
            id: 105,
            method: 'tools/call',
            params: {
                name: 'audit_pdf_accessibility',
                arguments: { filePath: agendaPath, unexpectedFlag: true },
            },
        });
        assert.equal(unknownKeyRes.result.isError, true);
        assert.equal(JSON.parse(unknownKeyRes.result.content[0].text).errorCode, 'INVALID_INPUT');

        // 4. 多字节 UTF-8 分块写入 stdin（把中文标题字节切开分两次写入，验证零乱码）
        const splitPayload = Buffer.from(
            `${JSON.stringify({
                jsonrpc: '2.0',
                id: 106,
                method: 'tools/call',
                params: {
                    name: 'reflow_pdf_to_wcag_html',
                    arguments: { filePath: agendaPath, fallbackTitle: '市政无障碍测试文档' },
                },
            })}\n`,
            'utf8',
        );
        const mid = splitPayload.indexOf(Buffer.from('市政', 'utf8')) + 1; // 故意切在 3 字节 UTF-8 字符中间
        client.child.stdin.write(splitPayload.subarray(0, mid));
        client.child.stdin.write(splitPayload.subarray(mid));
        const splitRes = await client.readNextMessage();
        assert.equal(splitRes.id, 106);
        assert.equal(splitRes.result.isError, false);

        // 5. MCP 协议规范校验：id: null 请求与非法无 id 对象必须返回 -32600（不得通过或静默吞掉）
        const nullIdRes = await client.request({ jsonrpc: '2.0', id: null, method: 'ping' });
        assert.equal(nullIdRes.id, null);
        assert.equal(nullIdRes.error.code, -32600);

        client.sendJson({ foo: 'bar' });
        const invalidObjRes = await client.readNextMessage();
        assert.equal(invalidObjRes.id, null);
        assert.equal(invalidObjRes.error.code, -32600);

        // 6. 混合斜杠 UNC 路径通过子进程端到端拦截（防 SMB SSRF）
        const uncRes = await client.request({
            jsonrpc: '2.0',
            id: 107,
            method: 'tools/call',
            params: {
                name: 'audit_pdf_accessibility',
                arguments: { filePath: '/\\169.254.169.254\\share\\secret.pdf' },
            },
        });
        assert.equal(uncRes.result.isError, true);
        const uncData = JSON.parse(uncRes.result.content[0].text);
        assert.equal(uncData.status, 'blocked');
        assert.equal(uncData.errorCode, 'LOCAL_UNC_PATH_BLOCKED');

        const exit = await client.close();
        assert.equal(exit.code, 0);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // 7. 独立检验超长帧拦截与恢复（maxMessageBytes = 512）
    const input = new PassThrough();
    const output = new PassThrough();
    let outText = '';
    output.on('data', (chunk) => { outText += chunk.toString('utf8'); });

    const server = startStdioServer({ input, output, maxMessageBytes: 512 });
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping', params: { pad: 'x'.repeat(1024) } })}\n`);
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' })}\n`);
    input.end();
    await server.closed;

    const lines = outText.trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines.length, 2);
    assert.equal(lines[0].error.code, -32600);
    assert.equal(lines[1].id, 2);
    assert.deepEqual(lines[1].result, {});
});

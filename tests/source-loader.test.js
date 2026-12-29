import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createGovernmentTestFixtures } from './fixtures/pdf-generator.js';
import { SourceLoadError, loadLocalPdfFile, loadPdfSource } from '../src/source-loader.js';

const fixtures = createGovernmentTestFixtures();

function createTempDir() {
    return fs.mkdtempSync(path.join(os.tmpdir(), 'crisplo-mcp-loader-'));
}

test('Source Loader: reads valid local PDF and rejects missing/directory/non-PDF/oversized files without leaking secrets', async () => {
    const dir = createTempDir();
    try {
        const pdfPath = path.join(dir, 'agenda.pdf');
        fs.writeFileSync(pdfPath, fixtures.untaggedSingleColumnAgenda);

        const loaded = await loadPdfSource({ filePath: pdfPath });
        assert.equal(loaded.sourceType, 'local_file');
        assert.equal(loaded.source, 'agenda.pdf');
        assert.equal(loaded.byteLength, fixtures.untaggedSingleColumnAgenda.length);

        // 1. 伪装成 PDF 的 .env 秘密文件：必须因 %PDF- 魔数失败，且报错中绝对不能泄露文件内容
        const fakeSecretPath = path.join(dir, 'secret.env');
        fs.writeFileSync(fakeSecretPath, 'TOP_SECRET_API_KEY=sk_live_never_leak_me_12345\n', 'utf8');
        await assert.rejects(
            () => loadLocalPdfFile(fakeSecretPath),
            (err) => {
                assert.ok(err instanceof SourceLoadError);
                assert.equal(err.code, 'LOCAL_INVALID_PDF_MAGIC');
                assert.ok(!err.message.includes('TOP_SECRET_API_KEY'));
                assert.ok(!err.message.includes('sk_live_never_leak_me_12345'));
                return true;
            },
        );

        // 2. 传入目录路径：必须拒绝非普通文件
        await assert.rejects(
            () => loadLocalPdfFile(dir),
            (err) => err instanceof SourceLoadError && err.code === 'LOCAL_FILE_NOT_REGULAR',
        );

        // 3. 不存在文件
        await assert.rejects(
            () => loadLocalPdfFile(path.join(dir, 'does-not-exist.pdf')),
            (err) => err instanceof SourceLoadError && err.code === 'LOCAL_FILE_NOT_FOUND',
        );

        // 4. 超过体积上限（构造 > 1024 字节的合法 PDF 以触发 1024 B 上限拦截）
        const oversizedPdfPath = path.join(dir, 'oversized.pdf');
        const paddingComment = Buffer.from(`\n% ${'A'.repeat(2048)}\n`, 'latin1');
        fs.writeFileSync(oversizedPdfPath, Buffer.concat([fixtures.untaggedSingleColumnAgenda, paddingComment]));
        await assert.rejects(
            () => loadLocalPdfFile(oversizedPdfPath, { maxFileSizeBytes: 1024 }),
            (err) => err instanceof SourceLoadError && err.code === 'LOCAL_SIZE_LIMIT_EXCEEDED',
        );
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('Source Loader: enforces --allowed-dir sandbox, blocks UNC SMB paths, and enforces filePath XOR pdfUrl', async () => {
    const allowedDir = createTempDir();
    const outsideDir = createTempDir();
    try {
        const insidePdf = path.join(allowedDir, 'inside.pdf');
        const outsidePdf = path.join(outsideDir, 'outside.pdf');
        fs.writeFileSync(insidePdf, fixtures.taggedCompliantPolicy);
        fs.writeFileSync(outsidePdf, fixtures.taggedCompliantPolicy);

        const ok = await loadPdfSource({ filePath: insidePdf }, { allowedDirs: [allowedDir] });
        assert.equal(ok.source, 'inside.pdf');

        await assert.rejects(
            () => loadPdfSource({ filePath: outsidePdf }, { allowedDirs: [allowedDir] }),
            (err) => err instanceof SourceLoadError && err.code === 'LOCAL_PATH_OUTSIDE_ALLOWED_DIRS' && err.status === 'blocked',
        );

        // Windows UNC / SMB SSRF 防御（覆盖 \\, //, /\, \/ 全部斜杠组合，防止绕过 --allowed-dir 触发出站 SMB）
        for (const uncPath of [
            '\\\\169.254.169.254\\share\\doc.pdf',
            '//evil.example/share/doc.pdf',
            '/\\169.254.169.254\\share\\doc.pdf',
            '\\/evil.example/share/doc.pdf',
        ]) {
            await assert.rejects(
                () => loadLocalPdfFile(uncPath, { allowedDirs: [allowedDir] }),
                (err) => err instanceof SourceLoadError && err.code === 'LOCAL_UNC_PATH_BLOCKED' && err.status === 'blocked',
                `Expected UNC block for ${uncPath}`,
            );
        }

        // 沙盒存在性 Oracle 防御：沙盒外不存在文件也必须返回 LOCAL_PATH_OUTSIDE_ALLOWED_DIRS，绝不泄露 ENOENT
        await assert.rejects(
            () => loadPdfSource(
                { filePath: path.join(outsideDir, 'nonexistent-secret.pdf') },
                { allowedDirs: [allowedDir] },
            ),
            (err) => err instanceof SourceLoadError && err.code === 'LOCAL_PATH_OUTSIDE_ALLOWED_DIRS' && err.status === 'blocked',
        );

        // Windows 保留设备名中间段 & 空格变体拦截
        if (process.platform === 'win32') {
            for (const devPath of [
                'C:\\tmp\\NUL\\a.pdf',
                'C:\\tmp\\CON .pdf',
                'C:\\tmp\\CONIN$\\a.pdf',
                'C:\\tmp\\COM0\\a.pdf',
            ]) {
                await assert.rejects(
                    () => loadLocalPdfFile(devPath),
                    (err) => err instanceof SourceLoadError && err.code === 'LOCAL_FILE_NOT_REGULAR' && err.status === 'blocked',
                    `Expected device name block for ${devPath}`,
                );
            }
        }

        // 空字节注入防御
        await assert.rejects(
            () => loadLocalPdfFile(`${insidePdf}\0.txt`),
            (err) => err instanceof SourceLoadError && err.code === 'LOCAL_PATH_BLOCKED',
        );

        // NaN 参数回退安全默认值而非绕过大小检查
        const loadedWithNaNLimit = await loadLocalPdfFile(insidePdf, { maxFileSizeBytes: 'not-a-number' });
        assert.equal(loadedWithNaNLimit.source, 'inside.pdf');

        // filePath 与 pdfUrl 互斥
        await assert.rejects(
            () => loadPdfSource({ filePath: insidePdf, pdfUrl: 'https://example.gov/a.pdf' }),
            (err) => err instanceof SourceLoadError && err.code === 'INVALID_INPUT',
        );
        await assert.rejects(
            () => loadPdfSource({}),
            (err) => err instanceof SourceLoadError && err.code === 'INVALID_INPUT',
        );
    } finally {
        fs.rmSync(allowedDir, { recursive: true, force: true });
        fs.rmSync(outsideDir, { recursive: true, force: true });
    }
});

test('Source Loader: blocks SSRF URLs (metadata IP, loopback, HTTP, file://) and supports verified HTTPS fetcher', async () => {
    const blockedCases = [
        ['http://169.254.169.254/latest/meta-data/', 'SSRF_PROTOCOL_BLOCKED'],
        ['https://169.254.169.254/latest/meta-data/', 'SSRF_PRIVATE_IP_BLOCKED'],
        ['https://127.0.0.1/secret.pdf', 'SSRF_PRIVATE_IP_BLOCKED'],
        ['https://localhost/secret.pdf', 'SSRF_HOSTNAME_BLOCKED'],
        ['https://[::1]/secret.pdf', 'SSRF_PRIVATE_IP_BLOCKED'],
        ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED'],
    ];

    for (const [url, expectedCode] of blockedCases) {
        await assert.rejects(
            () => loadPdfSource({ pdfUrl: url }),
            (err) => {
                assert.ok(err instanceof SourceLoadError, `Expected SourceLoadError for ${url}`);
                assert.equal(err.code, expectedCode, `Unexpected code for ${url}: ${err.code}`);
                assert.equal(err.status, 'blocked');
                return true;
            },
        );
    }

    // 注入确定性 fetcher 校验公开 HTTPS 加载路径且强锁本地测试开关为 false
    let capturedOpts = null;
    const loaded = await loadPdfSource(
        { pdfUrl: 'https://example.gov/docs/policy.pdf' },
        {
            fetcher: async (url, opts) => {
                capturedOpts = opts;
                return {
                    buffer: fixtures.taggedCompliantPolicy,
                    finalUrl: url,
                    byteLength: fixtures.taggedCompliantPolicy.length,
                    redirectCount: 0,
                    fetchDurationMs: 12.5,
                    lastModifiedHeader: null,
                };
            },
        },
    );
    assert.equal(loaded.sourceType, 'https_url');
    assert.equal(loaded.finalUrl, 'https://example.gov/docs/policy.pdf');
    assert.equal(capturedOpts.allowHttpForLocalTest, false);
    assert.equal(capturedOpts.allowPrivateIpForLocalTest, false);
});

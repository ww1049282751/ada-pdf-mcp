import fs from 'node:fs';
import path from 'node:path';
import {
    DEFAULT_MAX_FILE_SIZE_BYTES,
    DEFAULT_REQUEST_TIMEOUT_MS,
    HARD_MAX_FILE_SIZE_BYTES,
    SsrfBlockedError,
    assertPdfMagicHeader,
    fetchPdfSafely,
} from './engine.js';

const READ_CHUNK_BYTES = 64 * 1024;
const MAGIC_PROBE_WINDOW_BYTES = 1024;
// 拦截所有斜杠组合的 UNC/扩展设备前缀（\\, //, /\, \/），防止 Windows SMB/WebDAV 出站 SSRF
const WINDOWS_UNC_OR_DEVICE_RE = /^[/\\]{2}/;
// 拦截全部 Windows 保留设备名（含空格变体、COM0/LPT0、CONIN$/CONOUT$/CLOCK$）
const WINDOWS_RESERVED_SEGMENT_RE = /^(con|prn|aux|nul|com[0-9]|lpt[0-9]|conin\$|conout\$|clock\$)(\s*\.|\s*$)/i;

export class SourceLoadError extends Error {
    /**
     * @param {string} code
     * @param {'blocked' | 'failed'} status
     * @param {string} message
     * @param {Record<string, unknown>} [details]
     */
    constructor(code, status, message, details = {}) {
        super(message);
        this.name = 'SourceLoadError';
        this.code = code;
        this.status = status;
        this.details = details;
    }
}

function clampFiniteInt(raw, fallback, min, max) {
    const num = Number(raw);
    if (!Number.isFinite(num)) return fallback;
    return Math.min(Math.max(min, Math.trunc(num)), max);
}

/**
 * 校验目标规范化路径是否严格位于允许目录之内（防 .. 越权与符号链接逃逸）。
 * @param {string} candidatePath
 * @param {string} allowedDir
 */
function isPathInsideDir(candidatePath, allowedDir) {
    const rel = path.relative(allowedDir, candidatePath);
    if (rel === '') return true;
    if (rel === '..' || rel.startsWith(`..${path.sep}`) || rel.startsWith('../')) {
        return false;
    }
    return !path.isAbsolute(rel);
}

/**
 * 拦截高危本地路径格式（空字节、全斜杠组合 UNC/设备路径、任意中间段保留设备名、NTFS ADS）。
 * @param {string} rawPath
 */
function assertSafeLocalPathSyntax(rawPath) {
    if (typeof rawPath !== 'string' || !rawPath.trim()) {
        throw new SourceLoadError('INVALID_INPUT', 'failed', 'filePath must be a non-empty string.');
    }
    if (rawPath.includes('\0')) {
        throw new SourceLoadError('LOCAL_PATH_BLOCKED', 'blocked', 'Local filePath contains illegal null byte.');
    }
    const trimmed = rawPath.trim();
    if (WINDOWS_UNC_OR_DEVICE_RE.test(trimmed)) {
        throw new SourceLoadError(
            'LOCAL_UNC_PATH_BLOCKED',
            'blocked',
            'Network UNC and extended device paths (\\\\, //, /\\, \\/) are blocked to prevent outbound SMB/NTLM SSRF.',
        );
    }
    if (process.platform === 'win32') {
        const withoutDrive = trimmed.replace(/^[a-zA-Z]:/, '');
        if (withoutDrive.includes(':')) {
            throw new SourceLoadError(
                'LOCAL_PATH_BLOCKED',
                'blocked',
                'NTFS alternate data streams or unexpected colon characters in filePath are blocked.',
            );
        }
        const segments = withoutDrive.split(/[/\\]+/).filter(Boolean);
        for (const seg of segments) {
            if (WINDOWS_RESERVED_SEGMENT_RE.test(seg)) {
                throw new SourceLoadError(
                    'LOCAL_FILE_NOT_REGULAR',
                    'blocked',
                    'Windows reserved device name segment in filePath is blocked.',
                );
            }
        }
    }
}

/**
 * 将 allowedDirs 解析为 { lexical, real } 双视图，用于 realpath 前的词法预检（防存在性 Oracle）与 realpath 后真路径终检。
 */
async function resolveAllowedRoots(rawAllowedDirs) {
    const roots = [];
    for (const rawDir of rawAllowedDirs) {
        if (typeof rawDir !== 'string' || !rawDir.trim()) {
            throw new SourceLoadError(
                'INVALID_ALLOWED_DIR_CONFIG',
                'blocked',
                'Invalid empty directory in --allowed-dir configuration (fail-closed).',
            );
        }
        const lexical = path.resolve(rawDir.trim());
        let real = null;
        try {
            real = await fs.promises.realpath(lexical);
        } catch {
            // 目录尚不存在时仅保留词法路径，最终 realpath 校验将保持 fail-closed
        }
        roots.push({ lexical, real });
    }
    return roots;
}

/**
 * 安全读取本地 PDF 文件：
 * 语法拦截 -> resolve 后二次 UNC 拦截 -> 沙盒词法预检（防存在性 Oracle）-> realpath 消解符号链接 ->
 * 沙盒真路径终检 -> stat -> POSIX O_NOFOLLOW|O_NONBLOCK open -> fstat dev/ino 防 TOCTOU ->
 * 首 1024B 提前魔数拦截 + 有界流式读取。
 * @param {string} rawFilePath
 * @param {object} [options]
 */
export async function loadLocalPdfFile(rawFilePath, options = {}) {
    const startMs = performance.now();
    const maxFileSizeBytes = clampFiniteInt(
        options.maxFileSizeBytes,
        DEFAULT_MAX_FILE_SIZE_BYTES,
        1024,
        HARD_MAX_FILE_SIZE_BYTES,
    );
    const hasSandbox = Array.isArray(options.allowedDirs) && options.allowedDirs.length > 0;
    const allowedRoots = hasSandbox ? await resolveAllowedRoots(options.allowedDirs) : [];

    assertSafeLocalPathSyntax(rawFilePath);
    const resolvedInput = path.resolve(rawFilePath.trim());

    // 二次 UNC 检查（必须在任何 filesystem syscall 之前，防 /\server\share 或 cwd 拼接生成 UNC）
    if (WINDOWS_UNC_OR_DEVICE_RE.test(resolvedInput)) {
        throw new SourceLoadError(
            'LOCAL_UNC_PATH_BLOCKED',
            'blocked',
            'Resolved filePath points to a blocked network UNC or device path.',
        );
    }

    // 配置沙盒时先做词法边界预检，避免在 realpath/stat 阶段暴露沙盒外文件是否存在（消除存在性 Oracle）
    if (hasSandbox) {
        const lexicallyPermitted = allowedRoots.some(
            (root) => isPathInsideDir(resolvedInput, root.lexical)
                || (root.real && isPathInsideDir(resolvedInput, root.real)),
        );
        if (!lexicallyPermitted) {
            throw new SourceLoadError(
                'LOCAL_PATH_OUTSIDE_ALLOWED_DIRS',
                'blocked',
                'Local filePath lies outside the configured --allowed-dir roots.',
            );
        }
    }

    const safeDisplayName = path.basename(resolvedInput) || 'document.pdf';

    let realTarget;
    try {
        realTarget = await fs.promises.realpath(resolvedInput);
    } catch (err) {
        if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
            throw new SourceLoadError('LOCAL_FILE_NOT_FOUND', 'failed', `Local PDF file not found: ${safeDisplayName}`);
        }
        if (err && (err.code === 'EACCES' || err.code === 'EPERM')) {
            throw new SourceLoadError('LOCAL_FILE_PERMISSION_DENIED', 'blocked', `Permission denied accessing local file: ${safeDisplayName}`);
        }
        throw new SourceLoadError('LOCAL_FILE_READ_ERROR', 'failed', `Unable to resolve local file (${err?.code || 'IO_ERROR'}).`);
    }

    if (WINDOWS_UNC_OR_DEVICE_RE.test(realTarget)) {
        throw new SourceLoadError(
            'LOCAL_UNC_PATH_BLOCKED',
            'blocked',
            'Resolved symlink target points to a blocked network UNC or device path.',
        );
    }

    if (hasSandbox) {
        const realPermitted = allowedRoots.some((root) => root.real && isPathInsideDir(realTarget, root.real));
        if (!realPermitted) {
            throw new SourceLoadError(
                'LOCAL_PATH_OUTSIDE_ALLOWED_DIRS',
                'blocked',
                'Local filePath resolves outside the configured --allowed-dir roots.',
            );
        }
    }

    let preStat;
    try {
        preStat = await fs.promises.stat(realTarget);
    } catch (err) {
        throw new SourceLoadError('LOCAL_FILE_READ_ERROR', 'failed', `Failed to inspect local file (${err?.code || 'IO_ERROR'}).`);
    }

    if (!preStat.isFile()) {
        throw new SourceLoadError(
            'LOCAL_FILE_NOT_REGULAR',
            'failed',
            'Target path is not a regular file (directories, FIFOs, sockets, and device nodes are rejected).',
        );
    }
    if (preStat.size < 5) {
        throw new SourceLoadError(
            'LOCAL_INVALID_PDF_MAGIC',
            'failed',
            'Local file is empty or too short to be a valid PDF.',
        );
    }
    if (preStat.size > maxFileSizeBytes) {
        throw new SourceLoadError(
            'LOCAL_SIZE_LIMIT_EXCEEDED',
            'failed',
            `Local PDF size (${preStat.size} bytes) exceeds limit (${maxFileSizeBytes} bytes).`,
            { byteLength: preStat.size, maxFileSizeBytes },
        );
    }

    let openFlags = fs.constants.O_RDONLY;
    if (process.platform !== 'win32') {
        if (typeof fs.constants.O_NOFOLLOW === 'number') openFlags |= fs.constants.O_NOFOLLOW;
        if (typeof fs.constants.O_NONBLOCK === 'number') openFlags |= fs.constants.O_NONBLOCK;
    }

    let fileHandle;
    try {
        fileHandle = await fs.promises.open(realTarget, openFlags);
        const fdStat = await fileHandle.stat();
        if (!fdStat.isFile()) {
            throw new SourceLoadError(
                'LOCAL_FILE_NOT_REGULAR',
                'failed',
                'Opened file descriptor is not a regular file.',
            );
        }
        // 防 TOCTOU 替换：校验打开后的 fd 与 preStat 指向同一底层文件实体
        if (preStat.ino !== 0 && fdStat.ino !== 0 && (fdStat.dev !== preStat.dev || fdStat.ino !== preStat.ino)) {
            throw new SourceLoadError(
                'LOCAL_FILE_TOCTOU_CHANGED',
                'blocked',
                'Local file changed concurrently during open; aborted for safety.',
            );
        }
        if (fdStat.size > maxFileSizeBytes) {
            throw new SourceLoadError(
                'LOCAL_SIZE_LIMIT_EXCEEDED',
                'failed',
                `Local PDF size (${fdStat.size} bytes) exceeds limit (${maxFileSizeBytes} bytes).`,
                { byteLength: fdStat.size, maxFileSizeBytes },
            );
        }

        const chunks = [];
        let totalRead = 0;
        let magicChecked = false;
        const probeBuf = Buffer.allocUnsafe(Math.min(READ_CHUNK_BYTES, maxFileSizeBytes + 1));

        while (true) {
            const remainingCap = (maxFileSizeBytes + 1) - totalRead;
            const toRead = Math.min(probeBuf.length, remainingCap);
            const { bytesRead } = await fileHandle.read(probeBuf, 0, toRead, null);
            if (bytesRead === 0) break;

            totalRead += bytesRead;
            if (totalRead > maxFileSizeBytes) {
                throw new SourceLoadError(
                    'LOCAL_SIZE_LIMIT_EXCEEDED',
                    'failed',
                    `Local PDF grew beyond max size limit (${maxFileSizeBytes} bytes) during read.`,
                    { maxFileSizeBytes },
                );
            }
            chunks.push(Buffer.from(probeBuf.subarray(0, bytesRead)));

            // 首 1024 B 到达时立即前置检验 %PDF- 魔数，避免把 50 MB 伪装非 PDF 文件整块读入内存
            if (!magicChecked && totalRead >= MAGIC_PROBE_WINDOW_BYTES) {
                magicChecked = true;
                const head = Buffer.concat(chunks, totalRead).subarray(0, MAGIC_PROBE_WINDOW_BYTES);
                if (head.indexOf('%PDF-') === -1) {
                    throw new SourceLoadError(
                        'LOCAL_INVALID_PDF_MAGIC',
                        'failed',
                        'Local file failed %PDF- magic header verification.',
                    );
                }
            }
        }

        const buffer = Buffer.concat(chunks, totalRead);
        if (!magicChecked) {
            try {
                assertPdfMagicHeader(buffer);
            } catch {
                // 严禁把非 PDF 文件内容（如 .env / 密钥文件）回显进报错信息
                throw new SourceLoadError(
                    'LOCAL_INVALID_PDF_MAGIC',
                    'failed',
                    'Local file failed %PDF- magic header verification.',
                );
            }
        }

        return {
            buffer,
            sourceType: 'local_file',
            source: path.basename(realTarget),
            finalUrl: null,
            byteLength: buffer.length,
            redirectCount: 0,
            fetchDurationMs: Number((performance.now() - startMs).toFixed(2)),
            lastModifiedHeader: null,
        };
    } catch (err) {
        if (err instanceof SourceLoadError) throw err;
        if (err && (err.code === 'ELOOP' || err.code === 'EMLINK')) {
            throw new SourceLoadError(
                'LOCAL_FILE_TOCTOU_CHANGED',
                'blocked',
                'Symlink encountered unexpectedly while opening verified file path.',
            );
        }
        throw new SourceLoadError('LOCAL_FILE_READ_ERROR', 'failed', `Failed reading local PDF (${err?.code || 'IO_ERROR'}).`);
    } finally {
        if (fileHandle) {
            await fileHandle.close().catch(() => {});
        }
    }
}

/**
 * 统一加载入口：严格支持 filePath（本地文件）或 pdfUrl（SSRF 校验后的公开 HTTPS URL）二选一。
 * @param {{ filePath?: string, pdfUrl?: string, maxFileSizeBytes?: number, requestTimeoutMs?: number }} params
 * @param {{ allowedDirs?: string[], fetcher?: typeof fetchPdfSafely }} [options]
 */
export async function loadPdfSource(params, options = {}) {
    const hasFilePath = typeof params?.filePath === 'string' && params.filePath.trim().length > 0;
    const hasPdfUrl = typeof params?.pdfUrl === 'string' && params.pdfUrl.trim().length > 0;

    if (!hasFilePath && !hasPdfUrl) {
        throw new SourceLoadError(
            'INVALID_INPUT',
            'failed',
            'Provide exactly one PDF source: either "filePath" (local PDF path) or "pdfUrl" (public HTTPS URL).',
        );
    }
    if (hasFilePath && hasPdfUrl) {
        throw new SourceLoadError(
            'INVALID_INPUT',
            'failed',
            'Provide either "filePath" or "pdfUrl", not both in the same request.',
        );
    }

    const maxFileSizeBytes = clampFiniteInt(
        params.maxFileSizeBytes,
        DEFAULT_MAX_FILE_SIZE_BYTES,
        1024,
        HARD_MAX_FILE_SIZE_BYTES,
    );
    const requestTimeoutMs = clampFiniteInt(
        params.requestTimeoutMs,
        DEFAULT_REQUEST_TIMEOUT_MS,
        2000,
        60_000,
    );

    if (hasFilePath) {
        return loadLocalPdfFile(params.filePath, {
            maxFileSizeBytes,
            allowedDirs: options.allowedDirs,
        });
    }

    const fetcher = options.fetcher || fetchPdfSafely;
    try {
        const fetched = await fetcher(params.pdfUrl.trim(), {
            maxFileSizeBytes,
            requestTimeoutMs,
            allowHttpForLocalTest: false,
            allowPrivateIpForLocalTest: false,
            allowedLocalHosts: [],
            userAgent: 'Crisplo-ADA-PDF-MCP/1.0 (+https://civicreflow.crisplo.com; zero-crawl explicit URL audit)',
        });
        return {
            buffer: fetched.buffer,
            sourceType: 'https_url',
            source: params.pdfUrl.trim(),
            finalUrl: fetched.finalUrl,
            byteLength: fetched.byteLength,
            redirectCount: fetched.redirectCount ?? 0,
            fetchDurationMs: fetched.fetchDurationMs ?? 0,
            lastModifiedHeader: fetched.lastModifiedHeader || null,
        };
    } catch (err) {
        if (err instanceof SourceLoadError) throw err;
        if (err instanceof SsrfBlockedError) {
            const isBlocked = err.code.startsWith('SSRF_')
                && !['SSRF_HTTP_ERROR', 'SSRF_REQUEST_TIMEOUT'].includes(err.code);
            // 剥离 DNS 解析得到的内部私网 IP，避免成为内网拓扑侦察面
            const sanitizedDetails = err.details ? { ...err.details } : {};
            delete sanitizedDetails.ip;
            const sanitizedMessage = err.code === 'SSRF_PRIVATE_IP_BLOCKED'
                ? 'Blocked request targeting or resolving to a non-public IP address.'
                : err.message;
            throw new SourceLoadError(
                err.code,
                isBlocked ? 'blocked' : 'failed',
                sanitizedMessage,
                sanitizedDetails,
            );
        }
        throw new SourceLoadError(
            'URL_FETCH_ERROR',
            'failed',
            `Failed to fetch PDF URL (${err?.code || 'NETWORK_ERROR'}).`,
        );
    }
}

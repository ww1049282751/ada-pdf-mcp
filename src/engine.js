import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const VENDOR_DIR = path.resolve(__dirname, '..', 'vendor');
const MONOREPO_ACTOR_SRC_DIR = path.resolve(
    __dirname,
    '..',
    '..',
    'actors',
    'ada-pdf-accessibility-auditor',
    'src',
);

const CORE_FILES = ['ssrf-guard.js', 'pdf-auditor.js', 'html-reflow.js'];

function resolveEngineDir() {
    if (CORE_FILES.every((file) => fs.existsSync(path.join(VENDOR_DIR, file)))) {
        return VENDOR_DIR;
    }
    if (CORE_FILES.every((file) => fs.existsSync(path.join(MONOREPO_ACTOR_SRC_DIR, file)))) {
        return MONOREPO_ACTOR_SRC_DIR;
    }
    throw new Error(
        'Unable to locate Crisplo deterministic PDF engine modules (ssrf-guard.js, pdf-auditor.js, html-reflow.js).',
    );
}

const engineDir = resolveEngineDir();

const [ssrfGuard, pdfAuditor, htmlReflow] = await Promise.all([
    import(pathToFileURL(path.join(engineDir, 'ssrf-guard.js')).href),
    import(pathToFileURL(path.join(engineDir, 'pdf-auditor.js')).href),
    import(pathToFileURL(path.join(engineDir, 'html-reflow.js')).href),
]);

export const {
    DEFAULT_MAX_FILE_SIZE_BYTES,
    HARD_MAX_FILE_SIZE_BYTES,
    DEFAULT_REQUEST_TIMEOUT_MS,
    SsrfBlockedError,
    assertPdfMagicHeader,
    fetchPdfSafely,
} = ssrfGuard;

export const {
    LEGAL_DISCLAIMER,
    auditPdfBuffer,
} = pdfAuditor;

export const {
    reflowAuditToAccessibleHtml,
} = htmlReflow;

export const ENGINE_SOURCE_MODE = engineDir === VENDOR_DIR ? 'bundled_vendor' : 'monorepo_actor_source';

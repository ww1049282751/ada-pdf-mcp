import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const MCP_ROOT = path.resolve(__dirname, '..');
const VENDOR_DIR = path.join(MCP_ROOT, 'vendor');
const SOURCE_DIR = path.resolve(MCP_ROOT, '..', 'actors', 'ada-pdf-accessibility-auditor', 'src');

const CORE_FILES = ['ssrf-guard.js', 'pdf-auditor.js', 'html-reflow.js'];
const action = process.argv[2] || 'copy';

const hasMonorepoSources = CORE_FILES.every((file) => fs.existsSync(path.join(SOURCE_DIR, file)));
const hasBundledVendor = CORE_FILES.every((file) => fs.existsSync(path.join(VENDOR_DIR, file)));

if (action === 'copy') {
    if (hasMonorepoSources) {
        fs.mkdirSync(VENDOR_DIR, { recursive: true });
        for (const file of CORE_FILES) {
            const src = path.join(SOURCE_DIR, file);
            const dst = path.join(VENDOR_DIR, file);
            fs.copyFileSync(src, dst);
        }
    } else if (!hasBundledVendor) {
        throw new Error(`Missing core engine files in both ${SOURCE_DIR} and ${VENDOR_DIR}`);
    }
} else if (action === 'clean') {
    // 仅在 monorepo 开发态清理临时同步的 vendor/；独立公开仓必须保留随仓发布的 vendor/
    if (hasMonorepoSources) {
        fs.rmSync(VENDOR_DIR, { recursive: true, force: true });
    }
} else {
    throw new Error(`Unsupported sync-vendor action: ${action}`);
}

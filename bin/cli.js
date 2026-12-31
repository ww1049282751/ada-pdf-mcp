#!/usr/bin/env node
import path from 'node:path';
import { startStdioServer } from '../src/server.js';
import { SERVER_NAME, SERVER_VERSION } from '../src/tools.js';

function printHelp() {
    process.stdout.write(
        `${SERVER_NAME} v${SERVER_VERSION}\n\n`
        + 'Zero-cost, zero-upload local MCP server (stdio JSON-RPC 2.0) for:\n'
        + '  1. audit_pdf_accessibility   — ISO 14289-1 PDF/UA audit, ADA Title II 3-bucket triage & $5-$25/page cost bill\n'
        + '  2. reflow_pdf_to_wcag_html   — Single-column WCAG 2.1 AA HTML5 & WordPress Gutenberg block reflow\n\n'
        + 'Usage:\n'
        + '  npx -y github:ww1049282751/ada-pdf-mcp [--allowed-dir <dir> ...]\n\n'
        + 'Options:\n'
        + '  --allowed-dir <dir>   Optional sandbox root(s) restricting local filePath reads (repeatable)\n'
        + '  -v, --version         Print server version and exit\n'
        + '  -h, --help            Print this help message and exit\n\n'
        + 'Environment:\n'
        + '  CRISPLO_MCP_ALLOWED_DIRS   Optional path-delimited list of allowed local directories\n\n'
        + 'Free Web & Pro Batch Companions (100% browser-local, zero upload):\n'
        + '  CivicReflow (Free triage + Pro WordPress batch plugin): https://civicreflow.crisplo.com\n'
        + '  ACRDraft    (Free 50-criteria WCAG ACR demo + Pro):     https://acrdraft.crisplo.com\n',
    );
}

function parseCliArgs(argv) {
    const allowedDirs = [];
    const envDirs = process.env.CRISPLO_MCP_ALLOWED_DIRS;
    if (envDirs !== undefined) {
        const parsedEnvDirs = envDirs
            .split(path.delimiter)
            .map((entry) => entry.trim())
            .filter(Boolean);
        // 若显式设置了 CRISPLO_MCP_ALLOWED_DIRS 却仅含空白字符，拒绝静默降级为无沙盒（fail-closed）
        if (envDirs.length > 0 && parsedEnvDirs.length === 0) {
            process.stderr.write(`[${SERVER_NAME}] CRISPLO_MCP_ALLOWED_DIRS is set but contains no valid directory paths.\n`);
            process.exit(2);
        }
        allowedDirs.push(...parsedEnvDirs);
    }

    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === '-h' || arg === '--help') {
            return { mode: 'help', allowedDirs };
        }
        if (arg === '-v' || arg === '--version') {
            return { mode: 'version', allowedDirs };
        }
        if (arg === '--allowed-dir') {
            const next = argv[i + 1];
            if (!next || !next.trim() || next.trim().startsWith('-')) {
                process.stderr.write(`[${SERVER_NAME}] Missing or blank directory value after --allowed-dir\n`);
                process.exit(2);
            }
            allowedDirs.push(next.trim());
            i += 1;
            continue;
        }
        if (arg.startsWith('--allowed-dir=')) {
            const val = arg.slice('--allowed-dir='.length).trim();
            if (!val) {
                process.stderr.write(`[${SERVER_NAME}] Empty or blank directory value in --allowed-dir=\n`);
                process.exit(2);
            }
            allowedDirs.push(val);
            continue;
        }
        process.stderr.write(`[${SERVER_NAME}] Unknown argument: ${arg}\n`);
        process.exit(2);
    }

    return { mode: 'serve', allowedDirs };
}

const parsed = parseCliArgs(process.argv.slice(2));

if (parsed.mode === 'help') {
    printHelp();
    process.exitCode = 0;
} else if (parsed.mode === 'version') {
    process.stdout.write(`${SERVER_VERSION}\n`);
    process.exitCode = 0;
} else {
    const server = startStdioServer({
        allowedDirs: parsed.allowedDirs,
    });

    server.closed.then(() => {
        // 等待 stdout 管道自然排空退出，避免 process.exit(0) 截断大体积响应
        process.exitCode = 0;
    });
}

import {
    DEFAULT_MAX_FILE_SIZE_BYTES,
    DEFAULT_REQUEST_TIMEOUT_MS,
    ENGINE_SOURCE_MODE,
    auditPdfBuffer,
    reflowAuditToAccessibleHtml,
} from './engine.js';
import { convertReflowHtmlToGutenbergBlocks } from './gutenberg-blocks.js';
import { SourceLoadError, loadPdfSource } from './source-loader.js';

export const SERVER_NAME = 'crisplo-ada-pdf-mcp';
export const SERVER_VERSION = '1.0.1';

export const MCP_LEGAL_DISCLAIMER =
    'Informational automated structural inspection and remediation drafting aid only. '
    + 'Does NOT constitute legal advice or guarantee/certify ADA Title II, Section 508, PDF/UA (ISO 14289-1), or WCAG 2.1 Level AA compliance. '
    + 'Automated PDF structural checks and HTML/Gutenberg drafts do not verify visual alt-text meaning, reading order, or legal archive exemptions; '
    + 'always complete human assistive-technology review and consult qualified specialists or legal counsel before making compliance claims.';

export const CRISPLO_METADATA = Object.freeze({
    server: SERVER_NAME,
    version: SERVER_VERSION,
    engineMode: ENGINE_SOURCE_MODE,
    executionMode: 'local_zero_cost_deterministic',
    externalPaidApiCalls: 0,
    disclaimer: MCP_LEGAL_DISCLAIMER,
    companionNote: 'Need a free browser-local PDF triage UI or Pro WordPress/agency batch remediation without CLI setup? See CivicReflow (https://civicreflow.crisplo.com) and ACRDraft (https://acrdraft.crisplo.com).',
    documentation: {
        civicReflow: {
            name: 'CivicReflow',
            url: 'https://civicreflow.crisplo.com',
            summary: 'Zero-upload browser-local PDF triage workbench & WordPress WCAG 2.1 AA reflow plugin.',
        },
        acrDraft: {
            name: 'ACRDraft',
            url: 'https://acrdraft.crisplo.com',
            summary: 'Local browser extension for authenticated WCAG 2.1 ACR (.docx) & OpenACR VPAT drafting.',
        },
    },
});

const SHARED_INPUT_PROPERTIES = {
    filePath: {
        type: 'string',
        description: 'Absolute or relative local filesystem path to a PDF file (mutually exclusive with pdfUrl).',
    },
    pdfUrl: {
        type: 'string',
        description: 'Explicit public HTTPS URL of a PDF file (mutually exclusive with filePath). Protected by strict SSRF guard (HTTPS-only, port 443, DNS pinning, private/metadata IP blocklist, redirect re-validation).',
    },
    entityPopulationTier: {
        type: 'string',
        enum: ['large_50k_plus', 'small_under_50k'],
        default: 'large_50k_plus',
        description: 'DOJ ADA Title II public entity population tier determining default cutoff date: large_50k_plus (2027-04-26) or small_under_50k (2028-04-26).',
    },
    archiveCutoffDate: {
        type: 'string',
        pattern: '^\\d{4}-\\d{2}-\\d{2}$',
        description: 'Optional YYYY-MM-DD override for archive exemption cutoff evaluation.',
    },
    isArchived: {
        type: 'boolean',
        default: false,
        description: 'Set true if the PDF is stored exclusively in an archived section (combined with modification date for likely_exempt_candidate triage).',
    },
    referencedOnActivePage: {
        type: 'boolean',
        description: 'Whether the PDF is linked from active public pages. Set false for unreferenced archive candidates.',
    },
    lastModified: {
        type: 'string',
        description: 'Optional last-modified date hint (ISO 8601 or HTTP date) used when PDF internal ModDate is absent.',
    },
    maxFileSizeMb: {
        type: 'number',
        minimum: 1,
        maximum: 50,
        default: 25,
        description: 'Maximum allowed PDF file size in MB (default 25, hard cap 50).',
    },
    requestTimeoutMs: {
        type: 'integer',
        minimum: 2000,
        maximum: 60000,
        default: 15000,
        description: 'Total network timeout in ms when fetching pdfUrl (default 15000, cap 60000).',
    },
};

export const TOOL_DEFINITIONS = Object.freeze([
    {
        name: 'audit_pdf_accessibility',
        description:
            'Deterministically audits a local PDF file or SSRF-verified public HTTPS PDF URL for ISO 14289-1 (PDF/UA) structural tags, '
            + 'DOJ ADA Title II three-bucket triage (likely_exempt_candidate / action_required_digital / manual_remediation_required), '
            + 'and $5-$25/page manual vendor remediation cost & savings estimates. Runs locally with zero external paid APIs. '
            + 'Informational triage aid only—does not certify legal ADA/WCAG compliance.',
        inputSchema: {
            type: 'object',
            additionalProperties: false,
            properties: {
                ...SHARED_INPUT_PROPERTIES,
            },
        },
        annotations: {
            title: 'Audit PDF Accessibility (ISO 14289-1 & ADA Title II Triage)',
            readOnlyHint: true,
            destructiveHint: false,
            idempotentHint: true,
            openWorldHint: true,
        },
    },
    {
        name: 'reflow_pdf_to_wcag_html',
        description:
            'Deterministically reflows a clean, single-column digital-text PDF (local file or SSRF-verified public HTTPS URL) '
            + 'into WCAG 2.1 AA semantic HTML5 and WordPress Gutenberg 6.x block markup. '
            + 'Honestly refuses and flags scanned image-only, encrypted, multi-column, or complex-table PDFs as manual_review_required '
            + '(zero fake OCR, zero fabricated reading order). Output is a remediation draft, not legal compliance certification.',
        inputSchema: {
            type: 'object',
            additionalProperties: false,
            properties: {
                ...SHARED_INPUT_PROPERTIES,
                outputFormat: {
                    type: 'string',
                    enum: ['both', 'html', 'gutenberg'],
                    default: 'both',
                    description: 'Draft output format: "both" (default: standalone WCAG 2.1 AA HTML5 + WordPress Gutenberg blocks), "html", or "gutenberg".',
                },
                fallbackTitle: {
                    type: 'string',
                    description: 'Optional fallback H1/document title used when PDF metadata lacks /Title.',
                },
                reflowExemptCandidates: {
                    type: 'boolean',
                    default: false,
                    description: 'When false (default), PDFs triaged as likely_exempt_candidate are skipped with an archive-exemption notice. Set true to force reflow.',
                },
            },
        },
        annotations: {
            title: 'Reflow Clean Single-Column PDF to WCAG 2.1 AA HTML5 & WordPress Gutenberg',
            readOnlyHint: true,
            destructiveHint: false,
            idempotentHint: true,
            openWorldHint: true,
        },
    },
]);

const SHARED_KEYS = new Set(Object.keys(SHARED_INPUT_PROPERTIES));
const REFLOW_EXTRA_KEYS = new Set(['outputFormat', 'fallbackTitle', 'reflowExemptCandidates']);

const TRIAGE_LABELS = Object.freeze({
    likely_exempt_candidate: 'Archive Exemption Candidate (Verify 28 CFR § 35.201 First)',
    action_required_digital: 'Clean Single-Column Digital PDF (Fast HTML5/Gutenberg Reflow Candidate)',
    manual_remediation_required: 'RED FLAG: Manual Specialist Remediation Required',
});

function isValidIsoCalendarDate(dateStr) {
    if (typeof dateStr !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) return false;
    const [y, m, d] = dateStr.split('-').map(Number);
    const dt = new Date(Date.UTC(y, m - 1, d));
    return dt.getUTCFullYear() === y && (dt.getUTCMonth() + 1) === m && dt.getUTCDate() === d;
}

/**
 * 严格校验 MCP 工具入参，返回归一化后的参数对象或抛出 SourceLoadError(INVALID_INPUT)。
 * @param {string} toolName
 * @param {unknown} rawArgs
 */
export function validateAndNormalizeArgs(toolName, rawArgs) {
    if (!rawArgs || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) {
        throw new SourceLoadError('INVALID_INPUT', 'failed', 'Tool arguments must be a JSON object.');
    }

    const allowedKeys = toolName === 'reflow_pdf_to_wcag_html'
        ? new Set([...SHARED_KEYS, ...REFLOW_EXTRA_KEYS])
        : SHARED_KEYS;

    const unknownKeys = Object.keys(rawArgs).filter((k) => !allowedKeys.has(k));
    if (unknownKeys.length > 0) {
        throw new SourceLoadError(
            'INVALID_INPUT',
            'failed',
            `Unknown argument(s) for ${toolName}: ${unknownKeys.join(', ')}`,
        );
    }

    if (rawArgs.filePath !== undefined && typeof rawArgs.filePath !== 'string') {
        throw new SourceLoadError('INVALID_INPUT', 'failed', '"filePath" must be a string.');
    }
    if (rawArgs.pdfUrl !== undefined && typeof rawArgs.pdfUrl !== 'string') {
        throw new SourceLoadError('INVALID_INPUT', 'failed', '"pdfUrl" must be a string.');
    }

    let entityPopulationTier = 'large_50k_plus';
    if (rawArgs.entityPopulationTier !== undefined) {
        if (!['large_50k_plus', 'small_under_50k'].includes(rawArgs.entityPopulationTier)) {
            throw new SourceLoadError(
                'INVALID_INPUT',
                'failed',
                '"entityPopulationTier" must be "large_50k_plus" or "small_under_50k".',
            );
        }
        entityPopulationTier = rawArgs.entityPopulationTier;
    }

    const defaultCutoff = entityPopulationTier === 'small_under_50k' ? '2028-04-26' : '2027-04-26';
    let archiveCutoffDate = defaultCutoff;
    if (rawArgs.archiveCutoffDate !== undefined) {
        if (typeof rawArgs.archiveCutoffDate !== 'string' || !isValidIsoCalendarDate(rawArgs.archiveCutoffDate.trim())) {
            throw new SourceLoadError(
                'INVALID_INPUT',
                'failed',
                '"archiveCutoffDate" must be a valid calendar date in YYYY-MM-DD format.',
            );
        }
        archiveCutoffDate = rawArgs.archiveCutoffDate.trim();
    }

    if (rawArgs.isArchived !== undefined && typeof rawArgs.isArchived !== 'boolean') {
        throw new SourceLoadError('INVALID_INPUT', 'failed', '"isArchived" must be a boolean.');
    }
    if (rawArgs.referencedOnActivePage !== undefined && typeof rawArgs.referencedOnActivePage !== 'boolean') {
        throw new SourceLoadError('INVALID_INPUT', 'failed', '"referencedOnActivePage" must be a boolean.');
    }
    if (rawArgs.lastModified !== undefined) {
        if (typeof rawArgs.lastModified !== 'string' || rawArgs.lastModified.length > 128) {
            throw new SourceLoadError('INVALID_INPUT', 'failed', '"lastModified" must be a string (<= 128 chars).');
        }
    }

    let maxFileSizeBytes = DEFAULT_MAX_FILE_SIZE_BYTES;
    if (rawArgs.maxFileSizeMb !== undefined) {
        if (typeof rawArgs.maxFileSizeMb !== 'number' || !Number.isFinite(rawArgs.maxFileSizeMb) || rawArgs.maxFileSizeMb < 1 || rawArgs.maxFileSizeMb > 50) {
            throw new SourceLoadError('INVALID_INPUT', 'failed', '"maxFileSizeMb" must be a finite number between 1 and 50.');
        }
        maxFileSizeBytes = Math.round(rawArgs.maxFileSizeMb * 1024 * 1024);
    }

    let requestTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS;
    if (rawArgs.requestTimeoutMs !== undefined) {
        if (typeof rawArgs.requestTimeoutMs !== 'number' || !Number.isInteger(rawArgs.requestTimeoutMs) || rawArgs.requestTimeoutMs < 2000 || rawArgs.requestTimeoutMs > 60000) {
            throw new SourceLoadError('INVALID_INPUT', 'failed', '"requestTimeoutMs" must be an integer between 2000 and 60000.');
        }
        requestTimeoutMs = rawArgs.requestTimeoutMs;
    }

    const normalized = {
        filePath: rawArgs.filePath,
        pdfUrl: rawArgs.pdfUrl,
        entityPopulationTier,
        archiveCutoffDate,
        isArchived: Boolean(rawArgs.isArchived),
        referencedOnActivePage: rawArgs.referencedOnActivePage ?? null,
        lastModified: rawArgs.lastModified?.trim() || null,
        maxFileSizeBytes,
        requestTimeoutMs,
    };

    if (toolName === 'reflow_pdf_to_wcag_html') {
        let outputFormat = 'both';
        if (rawArgs.outputFormat !== undefined) {
            if (!['both', 'html', 'gutenberg'].includes(rawArgs.outputFormat)) {
                throw new SourceLoadError('INVALID_INPUT', 'failed', '"outputFormat" must be "both", "html", or "gutenberg".');
            }
            outputFormat = rawArgs.outputFormat;
        }
        if (rawArgs.fallbackTitle !== undefined) {
            if (typeof rawArgs.fallbackTitle !== 'string' || rawArgs.fallbackTitle.length > 256) {
                throw new SourceLoadError('INVALID_INPUT', 'failed', '"fallbackTitle" must be a string (<= 256 chars).');
            }
        }
        if (rawArgs.reflowExemptCandidates !== undefined && typeof rawArgs.reflowExemptCandidates !== 'boolean') {
            throw new SourceLoadError('INVALID_INPUT', 'failed', '"reflowExemptCandidates" must be a boolean.');
        }
        normalized.outputFormat = outputFormat;
        normalized.fallbackTitle = rawArgs.fallbackTitle?.trim() || null;
        normalized.reflowExemptCandidates = Boolean(rawArgs.reflowExemptCandidates);
    }

    return normalized;
}

/**
 * 将核心引擎的修复建议适配为本地零费用 MCP 上下文（不出现 Apify $0.40 扣费措辞）。
 */
function buildLocalRemediationActions(audit) {
    if (audit.triageBucket === 'likely_exempt_candidate') {
        return [
            'Verify all four DOJ archived-content exemption criteria (28 CFR § 35.201): kept strictly for reference/research/recordkeeping, stored in a dedicated archive area, and unmodified since archiving.',
            `Document the archive-exemption rationale in your ADA Title II transition log to potentially avoid ${audit.potentialArchiveSavingsUsd?.formatted || '$5–$25/page'} in unnecessary manual vendor PDF remediation fees.`,
        ];
    }

    if (audit.triageBucket === 'action_required_digital') {
        if (!audit.structuralChecksPassed) {
            return [
                'Run reflow_pdf_to_wcag_html locally ($0, zero-upload) to generate a WCAG 2.1 AA semantic HTML5 and WordPress Gutenberg block draft, then publish as an accessible web page after human spot-check.',
                'For batch WordPress PDF triage and browser-local conversion across dozens of municipal PDFs, see CivicReflow (https://civicreflow.crisplo.com).',
            ];
        }
        return [
            'Perform a human assistive-technology spot check (NVDA/JAWS/VoiceOver) to confirm logical reading order, meaningful link text, and image alt descriptions.',
            'Optionally run reflow_pdf_to_wcag_html if you prefer publishing a responsive WCAG 2.1 AA HTML5/WordPress page alongside or instead of the PDF.',
        ];
    }

    const actions = [
        'Route this PDF to a qualified PDF/UA remediation specialist or rebuild from the original authoring file (Word/InDesign). Automated HTML reflow is disabled to avoid broken reading order or false compliance claims.',
    ];
    if (audit.isEncrypted) {
        actions.push('Obtain an unencrypted master copy from the document owner before attempting tagging inspection or accessibility remediation.');
    }
    if (audit.isLikelyScanned) {
        actions.push('Run verified OCR with human proofing and manual semantic tagging; never treat unreviewed auto-OCR as ADA/WCAG compliant.');
    }
    if (audit.hasComplexTables) {
        actions.push('Manually define TH/TD scope, headers/id associations, and reading order in Adobe Acrobat Pro or PAC/axesPDF.');
    }
    if (audit.hasMultiColumnLayout) {
        actions.push('Verify multi-column article reading flow manually so screen readers do not read across columns line-by-line.');
    }
    return actions;
}

function buildCostBillSummary(audit) {
    const cost = audit.estimatedRemediationCostUsd;
    const archiveSavings = audit.potentialArchiveSavingsUsd;

    let potentialLocalReflowSavingsUsd = null;
    let savingsBillSummary;

    if (audit.triageBucket === 'likely_exempt_candidate' && archiveSavings) {
        savingsBillSummary = `Estimated ${archiveSavings.formatted} in manual PDF vendor fees ($${archiveSavings.perPageMin}–$${archiveSavings.perPageMax}/page × ${audit.pageCount} page(s)) potentially avoided if 28 CFR § 35.201 archive exemption is confirmed by records/legal counsel.`;
    } else if (audit.triageBucket === 'action_required_digital' && !audit.structuralChecksPassed) {
        potentialLocalReflowSavingsUsd = {
            min: cost.min,
            max: cost.max,
            perPageMin: cost.perPageMin,
            perPageMax: cost.perPageMax,
            currency: 'USD',
            formatted: cost.formatted,
            note: 'Estimated manual PDF vendor fee potentially avoided by converting this clean single-column PDF into WCAG 2.1 AA HTML5/Gutenberg locally + human spot-check.',
        };
        savingsBillSummary = `Estimated ${cost.formatted} manual vendor remediation cost ($${cost.perPageMin}–$${cost.perPageMax}/page × ${audit.pageCount} page(s)) potentially avoidable via local WCAG 2.1 AA HTML5/WordPress reflow + human spot-check.`;
    } else if (audit.triageBucket === 'action_required_digital') {
        savingsBillSummary = `Baseline ISO 14289-1 tags detected; estimated ${cost.formatted} ($${cost.perPageMin}–$${cost.perPageMax}/page × ${audit.pageCount} page(s)) if lightweight specialist spot-remediation is commissioned.`;
    } else {
        savingsBillSummary = `Complex/manual PDF: budget ${cost.formatted} ($${cost.perPageMin}–$${cost.perPageMax}/page × ${audit.pageCount} page(s)) for qualified specialist remediation; auto-reflow refused to prevent defective output.`;
    }

    return {
        benchmarkRateUsdPerPage: '$5–$25/page',
        pageCount: audit.pageCount,
        estimatedManualVendorCostUsd: cost,
        estimatedManualVendorCostFormatted: audit.estimatedRemediationCostRangeUsd,
        potentialArchiveSavingsUsd: archiveSavings,
        potentialLocalReflowSavingsUsd,
        savingsBillSummary,
    };
}

function formatToolResponse(payload, isError = false) {
    return {
        content: [
            {
                type: 'text',
                text: JSON.stringify(payload, null, 2),
            },
        ],
        isError,
    };
}

function buildErrorPayload({ status, errorCode, errorMessage, source = null, details = undefined }) {
    return {
        status,
        errorCode,
        errorMessage,
        ...(source ? { source } : {}),
        ...(details && Object.keys(details).length > 0 ? { details } : {}),
        manualReviewRequired: true,
        metadata: CRISPLO_METADATA,
    };
}

function formatSourceSummary(loaded) {
    return {
        sourceType: loaded.sourceType,
        source: loaded.source,
        finalUrl: loaded.finalUrl,
        byteLength: loaded.byteLength,
        redirectCount: loaded.redirectCount,
        fetchDurationMs: loaded.fetchDurationMs,
    };
}

function buildRefusalExplanation(skipReasons) {
    const map = {
        encrypted_pdf: 'PDF is encrypted (/Encrypt dictionary present), blocking automated content extraction.',
        scanned_image_pdf_no_ocr: 'PDF appears to be a scanned image without a usable digital text layer (fake auto-OCR is prohibited).',
        complex_tables_require_manual_remediation: 'Complex tabular grids detected; automated reflow risks breaking TH/TD header associations.',
        multi_column_layout_requires_reading_order_review: 'Multi-column layout detected; automated reflow risks interleaving columns out of reading order.',
        no_extractable_digital_text: 'No extractable digital text blocks were found in page content streams.',
        pdf_parse_failed: 'PDF could not be parsed cleanly.',
    };
    return skipReasons.map((r) => map[r] || r).join(' ');
}

/**
 * 执行指定 MCP 工具调用。
 * @param {string} toolName
 * @param {unknown} rawArgs
 * @param {{ allowedDirs?: string[], fetcher?: Function }} [runtimeOptions]
 */
export async function executeToolCall(toolName, rawArgs, runtimeOptions = {}) {
    if (toolName !== 'audit_pdf_accessibility' && toolName !== 'reflow_pdf_to_wcag_html') {
        throw new Error(`UNKNOWN_TOOL:${toolName}`);
    }

    let args;
    try {
        args = validateAndNormalizeArgs(toolName, rawArgs);
    } catch (err) {
        return formatToolResponse(
            buildErrorPayload({
                status: 'failed',
                errorCode: err instanceof SourceLoadError ? err.code : 'INVALID_INPUT',
                errorMessage: err.message,
            }),
            true,
        );
    }

    let loaded;
    try {
        loaded = await loadPdfSource(args, runtimeOptions);
    } catch (err) {
        const isLoadErr = err instanceof SourceLoadError;
        return formatToolResponse(
            buildErrorPayload({
                status: isLoadErr ? err.status : 'failed',
                errorCode: isLoadErr ? err.code : 'SOURCE_LOAD_ERROR',
                errorMessage: err.message || 'Failed to load PDF source.',
                source: args.pdfUrl ? { sourceType: 'https_url', source: args.pdfUrl.trim() } : null,
                details: isLoadErr ? err.details : undefined,
            }),
            true,
        );
    }

    const effectiveLastModifiedHint = args.lastModified || loaded.lastModifiedHeader || null;
    const audit = auditPdfBuffer(loaded.buffer, {
        archiveCutoffDate: args.archiveCutoffDate,
        entityPopulationTier: args.entityPopulationTier,
        lastModifiedHint: effectiveLastModifiedHint,
        referencedOnActivePage: args.referencedOnActivePage,
        isArchivedHint: args.isArchived,
    });

    if (audit.parseError) {
        return formatToolResponse(
            buildErrorPayload({
                status: 'failed',
                errorCode: audit.parseError,
                errorMessage: audit.parseErrorMessage,
                source: formatSourceSummary(loaded),
            }),
            true,
        );
    }

    const triageSummary = {
        bucket: audit.triageBucket,
        label: TRIAGE_LABELS[audit.triageBucket] || audit.triageBucket,
        reason: audit.triageReason,
        manualReviewRequired: audit.manualReviewRequired,
        complianceDeadlineReference: audit.complianceDeadlineReference,
        archiveCutoffDate: args.archiveCutoffDate,
    };

    const costEstimate = buildCostBillSummary(audit);
    const remediationActions = buildLocalRemediationActions(audit);

    if (toolName === 'audit_pdf_accessibility') {
        const payload = {
            status: 'audited',
            source: formatSourceSummary(loaded),
            triage: triageSummary,
            iso14289Audit: {
                pdfVersion: audit.pdfVersion,
                pageCount: audit.pageCount,
                structuralChecksPassed: audit.structuralChecksPassed,
                signals: audit.iso14289Signals,
                structuralIssues: audit.structuralIssues,
                isEncrypted: audit.isEncrypted,
                isLikelyScanned: audit.isLikelyScanned,
                hasComplexTables: audit.hasComplexTables,
                hasMultiColumnLayout: audit.hasMultiColumnLayout,
                contentProfile: audit.contentProfile,
                documentMetadata: audit.metadata,
            },
            costEstimate,
            remediationActions,
            auditDurationMs: audit.auditDurationMs,
            metadata: CRISPLO_METADATA,
        };
        return formatToolResponse(payload, false);
    }

    // reflow_pdf_to_wcag_html
    if (audit.triageBucket === 'likely_exempt_candidate' && !args.reflowExemptCandidates) {
        const payload = {
            status: 'skipped_likely_exempt_candidate',
            reflowStatus: 'skipped_likely_exempt_candidate',
            manualReviewRequired: true,
            reflowSkipReasons: ['likely_exempt_archive_candidate_skipped_by_default'],
            note: 'Document triaged as likely_exempt_candidate (pre-cutoff archived record). Verify 28 CFR § 35.201 archive exemption first to avoid unnecessary remediation, or pass reflowExemptCandidates: true to generate a draft anyway.',
            source: formatSourceSummary(loaded),
            triage: triageSummary,
            wcagHtml: null,
            wcagHtmlByteLength: 0,
            wordpressGutenbergBlocks: null,
            wordpressGutenbergByteLength: 0,
            costEstimate,
            remediationActions,
            metadata: CRISPLO_METADATA,
        };
        return formatToolResponse(payload, false);
    }

    const reflow = reflowAuditToAccessibleHtml(audit, {
        sourceLabel: loaded.source,
        fallbackTitle: args.fallbackTitle || loaded.source,
    });

    if (!reflow.eligible || !reflow.html) {
        const payload = {
            status: 'manual_review_required',
            riskFlag: 'RED_MANUAL_REMEDIATION_REQUIRED',
            reflowStatus: reflow.reflowStatus,
            manualReviewRequired: true,
            reflowSkipReasons: reflow.reflowSkipReasons,
            refusalExplanation: buildRefusalExplanation(reflow.reflowSkipReasons),
            source: formatSourceSummary(loaded),
            triage: triageSummary,
            iso14289Summary: {
                pageCount: audit.pageCount,
                isEncrypted: audit.isEncrypted,
                isLikelyScanned: audit.isLikelyScanned,
                hasComplexTables: audit.hasComplexTables,
                hasMultiColumnLayout: audit.hasMultiColumnLayout,
                structuralIssues: audit.structuralIssues,
            },
            wcagHtml: null,
            wcagHtmlByteLength: 0,
            wordpressGutenbergBlocks: null,
            wordpressGutenbergByteLength: 0,
            costEstimate,
            remediationActions,
            metadata: CRISPLO_METADATA,
        };
        return formatToolResponse(payload, false);
    }

    const gutenberg = convertReflowHtmlToGutenbergBlocks(reflow.html);
    const includeHtml = args.outputFormat === 'both' || args.outputFormat === 'html';
    const includeGutenberg = args.outputFormat === 'both' || args.outputFormat === 'gutenberg';

    const payload = {
        status: 'reflowed',
        reflowStatus: 'completed',
        manualReviewRequired: false,
        reflowSkipReasons: [],
        outputFormat: args.outputFormat,
        source: formatSourceSummary(loaded),
        triage: triageSummary,
        wcagHtml: includeHtml ? reflow.html : null,
        wcagHtmlByteLength: includeHtml ? reflow.htmlByteLength : 0,
        wordpressGutenbergBlocks: includeGutenberg ? gutenberg.blocksMarkup : null,
        wordpressGutenbergByteLength: includeGutenberg ? gutenberg.byteLength : 0,
        stats: {
            html: reflow.stats,
            gutenberg: gutenberg.stats,
        },
        costEstimate,
        remediationActions,
        metadata: CRISPLO_METADATA,
    };
    return formatToolResponse(payload, false);
}

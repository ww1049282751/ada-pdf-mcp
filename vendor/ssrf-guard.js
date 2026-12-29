import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

export const DEFAULT_MAX_FILE_SIZE_BYTES = 25 * 1024 * 1024;
export const HARD_MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024;
export const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;
export const DEFAULT_MAX_REDIRECTS = 5;
const MAGIC_PROBE_WINDOW_BYTES = 1024;

const BLOCKED_HOSTNAMES = new Set([
    'localhost',
    'localhost.localdomain',
    'ip6-localhost',
    'ip6-loopback',
    'metadata',
    'metadata.google.internal',
    'metadata.goog',
    'instance-data',
    'instance-data.ec2.internal',
]);

const BLOCKED_HOSTNAME_SUFFIXES = [
    '.localhost',
    '.local',
    '.internal',
    '.home.arpa',
    '.arpa',
];

const ALLOWED_PDF_CONTENT_TYPES = new Set([
    'application/pdf',
    'application/x-pdf',
    'application/acrobat',
    'applications/vnd.pdf',
    'text/pdf',
    'application/octet-stream',
    'binary/octet-stream',
    '',
]);

export class SsrfBlockedError extends Error {
    /**
     * @param {string} code
     * @param {string} message
     * @param {Record<string, unknown>} [details]
     */
    constructor(code, message, details = {}) {
        super(message);
        this.name = 'SsrfBlockedError';
        this.code = code;
        this.details = details;
    }
}

/**
 * 将标准点分十进制 IPv4 转为无符号 32 位整数；非法返回 null。
 * @param {string} ip
 * @returns {number | null}
 */
export function parseIpv4ToInt(ip) {
    if (typeof ip !== 'string') return null;
    const parts = ip.split('.');
    if (parts.length !== 4) return null;
    let acc = 0;
    for (const part of parts) {
        if (!/^\d{1,3}$/.test(part)) return null;
        if (part.length > 1 && part.startsWith('0')) return null;
        const num = Number(part);
        if (num < 0 || num > 255) return null;
        acc = (acc * 256) + num;
    }
    return acc >>> 0;
}

function ipv4InCidr(ipInt, baseIp, prefixLen) {
    const baseInt = parseIpv4ToInt(baseIp);
    if (baseInt === null) return false;
    const mask = prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0;
    return ((ipInt & mask) >>> 0) === ((baseInt & mask) >>> 0);
}

/**
 * 判断 IPv4 地址是否属于回环、RFC1918 私网、链路本地/云元数据、CGNAT 或保留段。
 * @param {string} ip
 * @returns {boolean}
 */
export function isBlockedIpv4(ip) {
    const ipInt = parseIpv4ToInt(ip);
    if (ipInt === null) return true;

    const blockedCidrs = [
        ['0.0.0.0', 8],       // Current network / unspecified
        ['10.0.0.0', 8],      // RFC1918 private
        ['100.64.0.0', 10],   // CGNAT (RFC6598)
        ['127.0.0.0', 8],     // Loopback
        ['169.254.0.0', 16],  // Link-local & cloud metadata (169.254.169.254)
        ['172.16.0.0', 12],   // RFC1918 private
        ['192.0.0.0', 24],    // IETF protocol assignments
        ['192.0.2.0', 24],    // TEST-NET-1
        ['192.88.99.0', 24],  // 6to4 relay anycast
        ['192.168.0.0', 16],  // RFC1918 private
        ['198.18.0.0', 15],   // Benchmarking
        ['198.51.100.0', 24], // TEST-NET-2
        ['203.0.113.0', 24],  // TEST-NET-3
        ['224.0.0.0', 4],     // Multicast
        ['240.0.0.0', 4],     // Reserved & broadcast (255.255.255.255)
    ];

    for (const [base, prefix] of blockedCidrs) {
        if (ipv4InCidr(ipInt, base, prefix)) return true;
    }
    return false;
}

/**
 * 将 IPv6 字符串展开为 8 个 16-bit 整数；非法返回 null。
 * @param {string} rawIp
 * @returns {number[] | null}
 */
export function expandIpv6Groups(rawIp) {
    if (typeof rawIp !== 'string') return null;
    let ip = rawIp.trim().toLowerCase();
    if (ip.startsWith('[') && ip.endsWith(']')) {
        ip = ip.slice(1, -1);
    }
    const zoneIdx = ip.indexOf('%');
    if (zoneIdx !== -1) {
        ip = ip.slice(0, zoneIdx);
    }
    if (!ip.includes(':')) return null;

    const lastColon = ip.lastIndexOf(':');
    const tail = ip.slice(lastColon + 1);
    if (tail.includes('.')) {
        const v4Int = parseIpv4ToInt(tail);
        if (v4Int === null) return null;
        const hi = ((v4Int >>> 16) & 0xffff).toString(16);
        const lo = (v4Int & 0xffff).toString(16);
        ip = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
    }

    const halves = ip.split('::');
    if (halves.length > 2) return null;

    const parsePart = (segment) => {
        if (!segment) return [];
        const parts = segment.split(':');
        const nums = [];
        for (const p of parts) {
            if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
            nums.push(parseInt(p, 16));
        }
        return nums;
    };

    const left = parsePart(halves[0]);
    const right = halves.length === 2 ? parsePart(halves[1]) : [];
    if (!left || !right) return null;

    if (halves.length === 1) {
        return left.length === 8 ? left : null;
    }

    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    return [...left, ...new Array(missing).fill(0), ...right];
}

function groupsToIpv4(hi16, lo16) {
    return `${(hi16 >>> 8) & 0xff}.${hi16 & 0xff}.${(lo16 >>> 8) & 0xff}.${lo16 & 0xff}`;
}

/**
 * 判断 IPv6 地址（含 IPv4-mapped / IPv4-translated / NAT64 / 6to4 / Teredo / ULA / Link-Local）是否被封锁。
 * @param {string} rawIp
 * @returns {boolean}
 */
export function isBlockedIpv6(rawIp) {
    const g = expandIpv6Groups(rawIp);
    if (!g) return true;

    if (g.every((v) => v === 0)) return true; // ::/128

    // ::1/128 loopback
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 1) {
        return true;
    }

    // ::ffff:0:0/96 IPv4-mapped IPv6
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
        return isBlockedIpv4(groupsToIpv4(g[6], g[7]));
    }

    // ::ffff:0:0:0/96 RFC 2765 IPv4-translated IPv6
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) {
        return isBlockedIpv4(groupsToIpv4(g[6], g[7]));
    }

    // ::/96 deprecated IPv4-compatible IPv6
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
        return isBlockedIpv4(groupsToIpv4(g[6], g[7]));
    }

    // 64:ff9b::/96 & 64:ff9b:1::/48 NAT64
    if (g[0] === 0x0064 && g[1] === 0xff9b) return true;

    // fc00::/7 Unique Local Address (fc00:: - fdff::)
    if ((g[0] & 0xfe00) === 0xfc00) return true;

    // fe80::/10 Link-Local (fe80:: - febf::)
    if ((g[0] & 0xffc0) === 0xfe80) return true;

    // fec0::/10 Deprecated Site-Local
    if ((g[0] & 0xffc0) === 0xfec0) return true;

    // ff00::/8 Multicast
    if ((g[0] & 0xff00) === 0xff00) return true;

    // 100::/64 Discard-Only
    if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true;

    // 2001::/23 IETF Protocol Assignments (includes Teredo 2001::/32, Benchmarking 2001:2::/48, ORCHID)
    if (g[0] === 0x2001 && (g[1] & 0xfe00) === 0x0000) return true;

    // 2001:db8::/32 Documentation
    if (g[0] === 0x2001 && g[1] === 0x0db8) return true;

    // 2002::/16 6to4 embedding IPv4 in groups[1..2]
    if (g[0] === 0x2002) {
        return isBlockedIpv4(groupsToIpv4(g[1], g[2]));
    }

    return false;
}

/**
 * 判断任意 IPv4 或 IPv6 地址是否命中 SSRF 禁区。
 * @param {string} rawIp
 * @returns {boolean}
 */
export function isBlockedIp(rawIp) {
    if (typeof rawIp !== 'string' || !rawIp.trim()) return true;
    const cleaned = rawIp.trim().replace(/^\[|\]$/g, '');
    const zoneStripped = cleaned.includes('%') ? cleaned.slice(0, cleaned.indexOf('%')) : cleaned;
    const version = net.isIP(zoneStripped);
    if (version === 4) return isBlockedIpv4(zoneStripped);
    if (version === 6) return isBlockedIpv6(zoneStripped);
    return true;
}

/**
 * 带超时保护的 DNS 解析包装器，防止黑洞 DNS 无限阻塞。
 */
async function lookupWithTimeout(dnsLookup, hostname, timeoutMs) {
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
        throw new SsrfBlockedError('SSRF_REQUEST_TIMEOUT', 'Request timed out before DNS resolution.');
    }
    let timer;
    try {
        return await Promise.race([
            dnsLookup(hostname, { all: true, verbatim: true }),
            new Promise((_, reject) => {
                timer = setTimeout(() => {
                    reject(new SsrfBlockedError(
                        'SSRF_REQUEST_TIMEOUT',
                        `DNS resolution timed out after ${timeoutMs} ms for ${hostname}.`,
                        { hostname, timeoutMs },
                    ));
                }, timeoutMs);
            }),
        ]);
    } finally {
        clearTimeout(timer);
    }
}

/**
 * 校验单个 URL 并完成 DNS 解析与全量 IP 禁区排查（双栈保留全量已验记录并优先 IPv4）。
 * @param {string} rawUrl
 * @param {object} [options]
 */
export async function validateAndResolveUrl(rawUrl, options = {}) {
    const {
        dnsLookup = (hostname, opts) => dns.promises.lookup(hostname, opts),
        dnsTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
        allowHttpForLocalTest = false,
        allowPrivateIpForLocalTest = false,
        allowedLocalHosts = [],
    } = options;

    if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
        throw new SsrfBlockedError('SSRF_INVALID_URL', 'URL must be a non-empty string.');
    }

    let parsed;
    try {
        parsed = new URL(rawUrl.trim());
    } catch {
        throw new SsrfBlockedError('SSRF_INVALID_URL', `Malformed URL: ${rawUrl}`);
    }

    const allowedProtocols = allowHttpForLocalTest ? ['https:', 'http:'] : ['https:'];
    if (!allowedProtocols.includes(parsed.protocol)) {
        throw new SsrfBlockedError(
            'SSRF_PROTOCOL_BLOCKED',
            `Blocked protocol "${parsed.protocol}". Only HTTPS PDF URLs are permitted.`,
            { protocol: parsed.protocol },
        );
    }

    if (parsed.username || parsed.password) {
        throw new SsrfBlockedError(
            'SSRF_CREDENTIALS_BLOCKED',
            'URLs containing embedded credentials (user:pass@host) are blocked.',
        );
    }

    const port = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80);
    if (!allowHttpForLocalTest && port !== 443) {
        throw new SsrfBlockedError(
            'SSRF_PORT_BLOCKED',
            `Blocked non-standard port ${port}. Only port 443 is permitted for HTTPS fetches.`,
            { port },
        );
    }

    const rawHostname = parsed.hostname.toLowerCase();
    const normalizedHost = rawHostname.replace(/\.+$/, '');
    const unbracketedHost = normalizedHost.replace(/^\[|\]$/g, '');

    if (!unbracketedHost) {
        throw new SsrfBlockedError('SSRF_INVALID_URL', 'URL hostname is empty.');
    }

    const isExplicitLocalTestAllowed = Boolean(
        allowPrivateIpForLocalTest
        && allowedLocalHosts.includes(unbracketedHost),
    );

    if (!isExplicitLocalTestAllowed) {
        if (BLOCKED_HOSTNAMES.has(unbracketedHost)
            || BLOCKED_HOSTNAME_SUFFIXES.some((suffix) => unbracketedHost.endsWith(suffix))) {
            throw new SsrfBlockedError(
                'SSRF_HOSTNAME_BLOCKED',
                `Blocked internal or reserved hostname: ${unbracketedHost}`,
                { hostname: unbracketedHost },
            );
        }
    }

    const directIpVersion = net.isIP(unbracketedHost);
    if (directIpVersion !== 0) {
        if (!isExplicitLocalTestAllowed && isBlockedIp(unbracketedHost)) {
            throw new SsrfBlockedError(
                'SSRF_PRIVATE_IP_BLOCKED',
                `Blocked non-public IP address: ${unbracketedHost}`,
                { ip: unbracketedHost },
            );
        }
        const single = { address: unbracketedHost, family: directIpVersion };
        return {
            url: parsed,
            hostname: unbracketedHost,
            resolvedIp: single.address,
            family: single.family,
            resolvedRecords: [single],
        };
    }

    let records;
    try {
        records = await lookupWithTimeout(dnsLookup, unbracketedHost, dnsTimeoutMs);
    } catch (err) {
        if (err instanceof SsrfBlockedError) throw err;
        throw new SsrfBlockedError(
            'SSRF_DNS_RESOLUTION_FAILED',
            `DNS resolution failed for ${unbracketedHost}: ${err.message}`,
            { hostname: unbracketedHost },
        );
    }

    const normalizedRecords = Array.isArray(records) ? records : (records ? [records] : []);
    if (normalizedRecords.length === 0) {
        throw new SsrfBlockedError(
            'SSRF_DNS_RESOLUTION_FAILED',
            `DNS returned no address records for ${unbracketedHost}.`,
            { hostname: unbracketedHost },
        );
    }

    const verifiedRecords = [];
    for (const rec of normalizedRecords) {
        const addr = typeof rec === 'string' ? rec : rec?.address;
        if (!addr || (!isExplicitLocalTestAllowed && isBlockedIp(addr))) {
            throw new SsrfBlockedError(
                'SSRF_PRIVATE_IP_BLOCKED',
                `Blocked DNS resolution of ${unbracketedHost} to non-public IP: ${addr || 'unknown'}`,
                { hostname: unbracketedHost, ip: addr },
            );
        }
        const family = (typeof rec === 'object' && rec.family) ? rec.family : net.isIP(addr);
        verifiedRecords.push({ address: addr, family: family === 6 ? 6 : 4 });
    }

    // 优先 IPv4 以便在纯 IPv4 Docker/Apify 容器中默认首选可达地址，同时保留全量记录支持 autoSelectFamily
    verifiedRecords.sort((a, b) => a.family - b.family);

    return {
        url: parsed,
        hostname: unbracketedHost,
        resolvedIp: verifiedRecords[0].address,
        family: verifiedRecords[0].family,
        resolvedRecords: verifiedRecords,
    };
}

/**
 * 校验响应 Content-Type 是否可能为 PDF。
 * @param {string | undefined} rawHeader
 */
export function assertAcceptablePdfContentType(rawHeader) {
    if (!rawHeader) return '';
    const mime = String(rawHeader).split(';')[0].trim().toLowerCase();
    if (!ALLOWED_PDF_CONTENT_TYPES.has(mime)) {
        throw new SsrfBlockedError(
            'SSRF_CONTENT_TYPE_BLOCKED',
            `Rejected non-PDF Content-Type "${mime}".`,
            { contentType: mime },
        );
    }
    return mime;
}

/**
 * 校验文件前 1024 字节内包含 %PDF- 魔数。
 * @param {Buffer} buffer
 */
export function assertPdfMagicHeader(buffer) {
    if (!Buffer.isBuffer(buffer) || buffer.length < 5) {
        throw new SsrfBlockedError(
            'SSRF_INVALID_PDF_MAGIC',
            'Response body is empty or too short to be a valid PDF.',
        );
    }
    const probe = buffer.subarray(0, Math.min(buffer.length, MAGIC_PROBE_WINDOW_BYTES));
    if (probe.indexOf('%PDF-') === -1) {
        throw new SsrfBlockedError(
            'SSRF_INVALID_PDF_MAGIC',
            'Response body failed %PDF- magic header verification.',
        );
    }
}

/**
 * 默认零代理、DNS-Pinned HTTPS/HTTP 底层请求器，支持双栈回退、首块魔数提前拦截与严格总超时。
 */
function defaultPinnedRequest(target, options) {
    const {
        maxFileSizeBytes,
        requestTimeoutMs,
        userAgent,
    } = options;

    return new Promise((resolve, reject) => {
        const isHttps = target.url.protocol === 'https:';
        const lib = isHttps ? https : http;
        let settled = false;
        let timer;

        const finishErr = (err) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            reject(err);
        };

        const finishOk = (val) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            resolve(val);
        };

        const records = Array.isArray(target.resolvedRecords) && target.resolvedRecords.length > 0
            ? target.resolvedRecords
            : [{ address: target.resolvedIp, family: target.family }];

        const isLiteralIp = net.isIP(target.hostname) !== 0;

        const reqOptions = {
            protocol: target.url.protocol,
            hostname: target.hostname,
            port: target.url.port ? Number(target.url.port) : (isHttps ? 443 : 80),
            path: `${target.url.pathname}${target.url.search}`,
            method: 'GET',
            agent: false, // 显式零代理直连，不受 HTTP_PROXY/HTTPS_PROXY 劫持
            autoSelectFamily: true,
            headers: {
                'User-Agent': userAgent,
                Accept: 'application/pdf,application/octet-stream;q=0.9,*/*;q=0.1',
                'Accept-Encoding': 'identity',
            },
            // DNS Pinning：只向底层 socket 暴露已通过 SSRF 校验的 IP 列表，彻底防 DNS Rebinding
            lookup: (_hostname, lookupOpts, cb) => {
                const callback = typeof lookupOpts === 'function' ? lookupOpts : cb;
                if (typeof lookupOpts === 'object' && lookupOpts?.all) {
                    callback(null, records);
                } else {
                    callback(null, records[0].address, records[0].family);
                }
            },
            ...(isHttps
                ? {
                    // RFC 6066：SNI 仅允许 DNS 域名，禁止 IP 字面量
                    ...(isLiteralIp ? {} : { servername: target.hostname }),
                    rejectUnauthorized: true,
                }
                : {}),
        };

        const req = lib.request(reqOptions, (res) => {
            const statusCode = res.statusCode || 0;
            const headers = res.headers || {};

            if ([301, 302, 303, 307, 308].includes(statusCode)) {
                // 立即销毁 3xx 连接，防止恶意服务器推送无限 chunked 重定向体
                res.destroy();
                req.destroy();
                finishOk({
                    statusCode,
                    headers,
                    body: Buffer.alloc(0),
                });
                return;
            }

            if (statusCode < 200 || statusCode >= 300) {
                res.destroy();
                req.destroy();
                finishErr(new SsrfBlockedError(
                    'SSRF_HTTP_ERROR',
                    `Remote server returned HTTP ${statusCode} for ${target.url.toString()}`,
                    { statusCode },
                ));
                return;
            }

            const declaredLength = headers['content-length'] ? Number(headers['content-length']) : NaN;
            if (Number.isFinite(declaredLength) && declaredLength > maxFileSizeBytes) {
                res.destroy();
                req.destroy();
                finishErr(new SsrfBlockedError(
                    'SSRF_SIZE_LIMIT_EXCEEDED',
                    `Declared Content-Length (${declaredLength} bytes) exceeds limit (${maxFileSizeBytes} bytes).`,
                    { declaredLength, maxFileSizeBytes },
                ));
                return;
            }

            try {
                assertAcceptablePdfContentType(headers['content-type']);
            } catch (err) {
                res.destroy();
                req.destroy();
                finishErr(err);
                return;
            }

            const chunks = [];
            let receivedBytes = 0;
            let magicChecked = false;

            res.on('data', (chunk) => {
                receivedBytes += chunk.length;
                if (receivedBytes > maxFileSizeBytes) {
                    res.destroy();
                    req.destroy();
                    finishErr(new SsrfBlockedError(
                        'SSRF_SIZE_LIMIT_EXCEEDED',
                        `Streaming response exceeded max file size limit (${maxFileSizeBytes} bytes).`,
                        { receivedBytes, maxFileSizeBytes },
                    ));
                    return;
                }
                chunks.push(chunk);

                // 首块满 1024 字节时立即前置校验 %PDF- 魔数，避免下载完 25MB 伪装文件才拒收
                if (!magicChecked && receivedBytes >= MAGIC_PROBE_WINDOW_BYTES) {
                    magicChecked = true;
                    const headProbe = Buffer.concat(chunks, receivedBytes).subarray(0, MAGIC_PROBE_WINDOW_BYTES);
                    if (headProbe.indexOf('%PDF-') === -1) {
                        res.destroy();
                        req.destroy();
                        finishErr(new SsrfBlockedError(
                            'SSRF_INVALID_PDF_MAGIC',
                            'Streaming response failed early %PDF- magic header verification.',
                        ));
                    }
                }
            });

            res.on('end', () => {
                if (settled) return;
                finishOk({
                    statusCode,
                    headers,
                    body: Buffer.concat(chunks, receivedBytes),
                });
            });

            res.on('error', (err) => {
                finishErr(new SsrfBlockedError('SSRF_HTTP_ERROR', `Stream error: ${err.message}`));
            });
        });

        timer = setTimeout(() => {
            req.destroy();
            finishErr(new SsrfBlockedError(
                'SSRF_REQUEST_TIMEOUT',
                `Request timed out after ${requestTimeoutMs} ms.`,
                { requestTimeoutMs },
            ));
        }, requestTimeoutMs);

        req.on('close', () => clearTimeout(timer));
        req.on('error', (err) => {
            finishErr(new SsrfBlockedError('SSRF_HTTP_ERROR', `Network request failed: ${err.message}`));
        });

        req.end();
    });
}

/**
 * 安全获取单个显式提交的公开 PDF URL（整趟总超时预算 + DNS 超时 + 逐跳重定向复核 + 体积/魔数校验）。
 * @param {string} rawUrl
 * @param {object} [options]
 */
export async function fetchPdfSafely(rawUrl, options = {}) {
    const startMs = performance.now();
    const maxFileSizeBytes = Math.min(
        Math.max(1024, Number(options.maxFileSizeBytes || DEFAULT_MAX_FILE_SIZE_BYTES)),
        HARD_MAX_FILE_SIZE_BYTES,
    );
    const totalTimeoutMs = Math.max(200, Number(options.requestTimeoutMs || DEFAULT_REQUEST_TIMEOUT_MS));
    const deadlineMs = Date.now() + totalTimeoutMs;
    const maxRedirects = Number.isInteger(options.maxRedirects) ? options.maxRedirects : DEFAULT_MAX_REDIRECTS;
    const userAgent = options.userAgent || 'Crisplo-ADA-PDF-Auditor/1.0 (+https://crisplo.com; zero-crawl explicit URL audit)';
    const transport = options.transport || defaultPinnedRequest;

    let currentUrl = rawUrl;
    let redirectCount = 0;

    while (true) {
        const remainingBeforeDns = deadlineMs - Date.now();
        if (remainingBeforeDns <= 0) {
            throw new SsrfBlockedError(
                'SSRF_REQUEST_TIMEOUT',
                `Total request timeout (${totalTimeoutMs} ms) exceeded across redirects.`,
                { requestTimeoutMs: totalTimeoutMs },
            );
        }

        const target = await validateAndResolveUrl(currentUrl, {
            ...options,
            dnsTimeoutMs: remainingBeforeDns,
        });

        const remainingForHttp = deadlineMs - Date.now();
        if (remainingForHttp <= 0) {
            throw new SsrfBlockedError(
                'SSRF_REQUEST_TIMEOUT',
                `Total request timeout (${totalTimeoutMs} ms) exceeded after DNS resolution.`,
                { requestTimeoutMs: totalTimeoutMs },
            );
        }

        const response = await transport(target, {
            maxFileSizeBytes,
            requestTimeoutMs: remainingForHttp,
            userAgent,
        });

        const statusCode = response.statusCode || 0;
        const headers = response.headers || {};

        if ([301, 302, 303, 307, 308].includes(statusCode)) {
            if (redirectCount >= maxRedirects) {
                throw new SsrfBlockedError(
                    'SSRF_REDIRECT_LIMIT',
                    `Exceeded maximum redirect limit (${maxRedirects}).`,
                    { redirectCount, maxRedirects },
                );
            }
            const location = headers.location || headers.Location;
            if (!location) {
                throw new SsrfBlockedError(
                    'SSRF_HTTP_ERROR',
                    `Redirect HTTP ${statusCode} missing Location header.`,
                    { statusCode },
                );
            }
            let nextUrl;
            try {
                nextUrl = new URL(String(location), target.url).toString();
            } catch {
                throw new SsrfBlockedError(
                    'SSRF_INVALID_URL',
                    `Malformed redirect Location header: ${String(location)}`,
                );
            }
            redirectCount += 1;
            currentUrl = nextUrl;
            continue;
        }

        if (statusCode < 200 || statusCode >= 300) {
            throw new SsrfBlockedError(
                'SSRF_HTTP_ERROR',
                `Remote server returned HTTP ${statusCode}.`,
                { statusCode },
            );
        }

        const contentType = assertAcceptablePdfContentType(headers['content-type'] || headers['Content-Type']);
        const body = Buffer.isBuffer(response.body) ? response.body : Buffer.from(response.body || '');

        if (body.length > maxFileSizeBytes) {
            throw new SsrfBlockedError(
                'SSRF_SIZE_LIMIT_EXCEEDED',
                `PDF size (${body.length} bytes) exceeds limit (${maxFileSizeBytes} bytes).`,
                { byteLength: body.length, maxFileSizeBytes },
            );
        }

        assertPdfMagicHeader(body);

        return {
            buffer: body,
            finalUrl: target.url.toString(),
            resolvedIp: target.resolvedIp,
            contentType: contentType || 'application/pdf',
            byteLength: body.length,
            redirectCount,
            fetchDurationMs: Number((performance.now() - startMs).toFixed(2)),
            lastModifiedHeader: headers['last-modified'] || headers['Last-Modified'] || null,
        };
    }
}

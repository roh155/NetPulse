/**
 * NetPulse Day 15: RFC 9111 HTTP Caching Proxy & ETag / 304 Conditional Validation Engine
 * Features:
 *  - Cache-Control directive parser (max-age, no-store, no-cache, stale-while-revalidate)
 *  - SHA-256 strong ETag validator + conditional If-None-Match -> 304 Not Modified revalidation
 *  - Zero-byte origin payload transfer on 304 revalidation + Age & X-Cache telemetry headers
 *  - Non-blocking stale-while-revalidate (SWR) background refresh + origin mutation detection
 */

const http = require('http');
const crypto = require('crypto');

function computeEtag(buffer) {
    const hash = crypto.createHash('sha256').update(buffer).digest('hex').slice(0, 16);
    return `"${hash}"`;
}

function parseCacheControl(headerVal = '') {
    const directives = {};
    for (const part of String(headerVal).toLowerCase().split(',')) {
        const trimmed = part.trim();
        if (!trimmed) continue;
        const [k, v] = trimmed.split('=');
        directives[k.trim()] = v !== undefined ? Number(v.trim()) : true;
    }
    return directives;
}

// === RFC 9111 Edge Caching Proxy ===
class NetPulseHttpCachingProxy {
    constructor({ originHost = '127.0.0.1', originPort }) {
        this.originHost = originHost;
        this.originPort = originPort;
        this.cache = new Map(); // cacheKey -> { statusCode, headers, body, storedAtMs, maxAgeMs, swrMs, revalidating }
        this.server = null;

        this.metrics = {
            totalRequests: 0,
            cacheHits: 0,
            cacheMisses: 0,
            revalidated304: 0,
            swrServed: 0,
            bypasses: 0,
            originPayloadBytesTransferred: 0
        };
    }

    fetchFromOrigin(req, extraHeaders = {}) {
        return new Promise((resolve, reject) => {
            const headers = { ...req.headers, ...extraHeaders, host: `${this.originHost}:${this.originPort}` };
            const proxyReq = http.request(
                {
                    hostname: this.originHost,
                    port: this.originPort,
                    path: req.url,
                    method: req.method,
                    headers
                },
                (originRes) => {
                    const chunks = [];
                    originRes.on('data', (c) => chunks.push(c));
                    originRes.on('end', () => {
                        const body = Buffer.concat(chunks);
                        this.metrics.originPayloadBytesTransferred += body.length;
                        resolve({
                            statusCode: originRes.statusCode || 200,
                            headers: originRes.headers,
                            body
                        });
                    });
                }
            );
            proxyReq.on('error', reject);
            proxyReq.end();
        });
    }

    storeEntry(cacheKey, originResp, nowMs = Date.now()) {
        const cc = parseCacheControl(originResp.headers['cache-control']);
        if (cc['no-store'] || originResp.statusCode !== 200) {
            return false;
        }
        const maxAgeSec = typeof cc['max-age'] === 'number' && !Number.isNaN(cc['max-age']) ? cc['max-age'] : 0;
        const swrSec =
            typeof cc['stale-while-revalidate'] === 'number' && !Number.isNaN(cc['stale-while-revalidate'])
                ? cc['stale-while-revalidate']
                : 0;

        this.cache.set(cacheKey, {
            statusCode: originResp.statusCode,
            headers: { ...originResp.headers },
            body: originResp.body,
            storedAtMs: nowMs,
            maxAgeMs: maxAgeSec * 1000,
            swrMs: swrSec * 1000,
            revalidating: false
        });
        return true;
    }

    async revalidateEntry(req, cacheKey, entry) {
        const condHeaders = {};
        if (entry.headers['etag']) {
            condHeaders['if-none-match'] = entry.headers['etag'];
        }
        const originResp = await this.fetchFromOrigin(req, condHeaders);

        if (originResp.statusCode === 304) {
            // Origin confirmed unchanged -> 0 payload bytes downloaded, reset freshness timestamp!
            this.metrics.revalidated304++;
            entry.storedAtMs = Date.now();
            if (originResp.headers['cache-control']) {
                const cc = parseCacheControl(originResp.headers['cache-control']);
                if (typeof cc['max-age'] === 'number') entry.maxAgeMs = cc['max-age'] * 1000;
            }
            return { entry, statusLabel: 'REVALIDATED_304' };
        }

        // Origin content mutated -> update cache with fresh payload & new ETag
        this.storeEntry(cacheKey, originResp, Date.now());
        return { entry: this.cache.get(cacheKey), statusLabel: 'REFRESHED_200' };
    }

    start(port = 0) {
        return new Promise((resolve) => {
            this.server = http.createServer(async (req, res) => {
                this.metrics.totalRequests++;
                const cacheKey = `${req.method}:${req.url}`;
                const reqCc = parseCacheControl(req.headers['cache-control']);

                // Non-GET or explicit no-store bypasses cache
                if (req.method !== 'GET' || reqCc['no-store']) {
                    this.metrics.bypasses++;
                    const direct = await this.fetchFromOrigin(req);
                    res.writeHead(direct.statusCode, { ...direct.headers, 'X-Cache': 'BYPASS' });
                    res.end(direct.body);
                    return;
                }

                const nowMs = Date.now();
                const entry = this.cache.get(cacheKey);

                if (entry) {
                    const ageMs = nowMs - entry.storedAtMs;
                    const isFresh = !reqCc['no-cache'] && ageMs < entry.maxAgeMs;

                    if (isFresh) {
                        this.metrics.cacheHits++;
                        res.writeHead(200, {
                            ...entry.headers,
                            'Age': String(Math.floor(ageMs / 1000)),
                            'X-Cache': 'HIT'
                        });
                        res.end(entry.body);
                        return;
                    }

                    // Stale-While-Revalidate window check
                    const withinSwr = !reqCc['no-cache'] && ageMs < entry.maxAgeMs + entry.swrMs;
                    if (withinSwr) {
                        this.metrics.swrServed++;
                        if (!entry.revalidating) {
                            entry.revalidating = true;
                            this.revalidateEntry(req, cacheKey, entry).finally(() => {
                                entry.revalidating = false;
                            });
                        }
                        res.writeHead(200, {
                            ...entry.headers,
                            'Age': String(Math.floor(ageMs / 1000)),
                            'X-Cache': 'STALE_SWR'
                        });
                        res.end(entry.body);
                        return;
                    }

                    // Entry is stale -> perform conditional If-None-Match validation with origin
                    const { entry: updated, statusLabel } = await this.revalidateEntry(req, cacheKey, entry);
                    res.writeHead(200, {
                        ...updated.headers,
                        'Age': '0',
                        'X-Cache': statusLabel
                    });
                    res.end(updated.body);
                    return;
                }

                // Cache MISS -> fetch from origin and store if cacheable
                this.metrics.cacheMisses++;
                const freshResp = await this.fetchFromOrigin(req);
                const cached = this.storeEntry(cacheKey, freshResp, nowMs);
                res.writeHead(freshResp.statusCode, {
                    ...freshResp.headers,
                    'Age': '0',
                    'X-Cache': cached ? 'MISS' : 'BYPASS'
                });
                res.end(freshResp.body);
            });

            this.server.listen(port, '127.0.0.1', () => resolve(this.server.address().port));
        });
    }

    stop() {
        if (this.server) this.server.close();
    }
}

// === Stateful Origin Server with ETag & Conditional 304 Support ===
function startOriginServer() {
    const state = {
        version: 1,
        originHits: 0,
        origin304Count: 0,
        payloadBytesSent: 0
    };

    const makePayload = () =>
        Buffer.from(
            JSON.stringify({
                service: 'netpulse-catalog',
                version: state.version,
                regions: ['ap-south-1', 'us-east-1', 'eu-central-1'],
                padding: 'D'.repeat(220)
            }),
            'utf8'
        );

    return new Promise((resolve) => {
        const server = http.createServer((req, res) => {
            state.originHits++;

            if (req.url === '/v1/ephemeral') {
                const body = Buffer.from(JSON.stringify({ ts: Date.now(), secret: 'ephemeral-data' }), 'utf8');
                state.payloadBytesSent += body.length;
                res.writeHead(200, {
                    'Content-Type': 'application/json',
                    'Cache-Control': 'no-store'
                });
                res.end(body);
                return;
            }

            const body = makePayload();
            const etag = computeEtag(body);
            const ccHeader =
                req.url === '/v1/swr-config'
                    ? 'public, max-age=0, stale-while-revalidate=2'
                    : 'public, max-age=1';

            if (req.headers['if-none-match'] === etag) {
                state.origin304Count++;
                res.writeHead(304, {
                    'ETag': etag,
                    'Cache-Control': ccHeader
                });
                res.end(); // 0 payload bytes!
                return;
            }

            state.payloadBytesSent += body.length;
            res.writeHead(200, {
                'Content-Type': 'application/json',
                'ETag': etag,
                'Cache-Control': ccHeader
            });
            res.end(body);
        });

        server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, state }));
    });
}

function queryProxy(port, path, headers = {}) {
    return new Promise((resolve, reject) => {
        const req = http.request({ hostname: '127.0.0.1', port, path, method: 'GET', headers }, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const body = Buffer.concat(chunks);
                resolve({
                    status: res.statusCode,
                    xCache: res.headers['x-cache'],
                    etag: res.headers['etag'] || '-',
                    bodyBytes: body.length,
                    json: JSON.parse(body.toString('utf8'))
                });
            });
        });
        req.on('error', reject);
        req.end();
    });
}

// === CLI Cache Lifecycle, 304 Conditional Revalidation & SWR Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 15: Running RFC 9111 HTTP Caching Proxy & ETag/304 Validation Engine...\n");

        const origin = await startOriginServer();
        const proxy = new NetPulseHttpCachingProxy({ originPort: origin.port });
        const proxyPort = await proxy.start(0);
        const telemetry = [];

        const snapshot = (step, resp, prevOriginBytes) => {
            const deltaOriginBytes = origin.state.payloadBytesSent - prevOriginBytes;
            telemetry.push({
                Step: step,
                XCacheVerdict: resp.xCache,
                ETag: resp.etag,
                ClientBytes: `${resp.bodyBytes}B`,
                OriginWireBytes: `${deltaOriginBytes}B`,
                DataVersion: `v${resp.json.version || 0}`
            });
        };

        // 1. Cold Cache MISS (max-age=1s)
        let b0 = origin.state.payloadBytesSent;
        const r1 = await queryProxy(proxyPort, '/v1/catalog');
        snapshot('1. Cold Request', r1, b0);

        // 2. Warm Cache HIT (within 1s max-age -> 0 origin hits, 0 origin bytes)
        b0 = origin.state.payloadBytesSent;
        const r2 = await queryProxy(proxyPort, '/v1/catalog');
        snapshot('2. Fresh Cache Hit', r2, b0);

        // 3. Wait 1.1s for max-age=1 to expire -> Conditional If-None-Match -> Origin returns 304 Not Modified (0B payload!)
        await new Promise((r) => setTimeout(r, 1100));
        b0 = origin.state.payloadBytesSent;
        const r3 = await queryProxy(proxyPort, '/v1/catalog');
        snapshot('3. Stale -> 304 Revalidate', r3, b0);

        // 4. Mutate origin resource to v2 + expire TTL -> Conditional validation sees ETag mismatch -> fetches v2 (200 OK)
        origin.state.version = 2;
        await new Promise((r) => setTimeout(r, 1100));
        b0 = origin.state.payloadBytesSent;
        const r4 = await queryProxy(proxyPort, '/v1/catalog');
        snapshot('4. Origin Mutated -> Refresh', r4, b0);

        // 5. Stale-While-Revalidate (max-age=0, swr=2s): primes cache, then serves STALE_SWR immediately while revalidating async
        await queryProxy(proxyPort, '/v1/swr-config');
        await new Promise((r) => setTimeout(r, 20));
        b0 = origin.state.payloadBytesSent;
        const r5 = await queryProxy(proxyPort, '/v1/swr-config');
        await new Promise((r) => setTimeout(r, 40)); // Allow async background 304 revalidation to finish
        snapshot('5. Stale-While-Revalidate', r5, b0);

        // 6. Cache-Control: no-store -> Always bypasses cache
        b0 = origin.state.payloadBytesSent;
        const r6 = await queryProxy(proxyPort, '/v1/ephemeral');
        snapshot('6. Cache-Control: no-store', r6, b0);

        console.log("HTTP Caching Proxy, ETag Conditional Validation & SWR Telemetry:");
        console.table(telemetry);

        console.log(`\nEdge & Origin Efficiency: ClientRequests=${proxy.metrics.totalRequests} | CacheHits=${proxy.metrics.cacheHits} | Revalidated304=${proxy.metrics.revalidated304} (Origin304s=${origin.state.origin304Count}) | SWRServed=${proxy.metrics.swrServed} | OriginPayloadBytes=${origin.state.payloadBytesSent}B`);
        console.log("Insight: Strong SHA-256 ETags + If-None-Match conditional revalidation let stale edge caches verify freshness with 0 payload bytes transferred over the wire (304 Not Modified), while stale-while-revalidate eliminates origin tail latency!");

        proxy.stop();
        origin.server.close();
    })();
}

module.exports = { NetPulseHttpCachingProxy, computeEtag, parseCacheControl };
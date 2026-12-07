/**
 * NetPulse Day 13: Zero-Dependency L7 Reverse Proxy with Consistent-Hashing Sticky Sessions
 * Features:
 *  - SHA-256 32-bit Consistent Hash Ring with 100 virtual nodes per upstream
 *  - L7 path-prefix routing & rewriting (/api/v1/* -> /*)
 *  - RFC 9110 hop-by-hop header stripping + X-Forwarded-For/Proto/Host & Via injection
 *  - Streaming HTTP request/response piping + topology rebalance retention benchmark
 */

const http = require('http');
const crypto = require('crypto');

const HOP_BY_HOP_HEADERS = new Set([
    'connection',
    'keep-alive',
    'proxy-authenticate',
    'proxy-authorization',
    'te',
    'trailer',
    'transfer-encoding',
    'upgrade'
]);

function hash32(input) {
    const digest = crypto.createHash('sha256').update(String(input)).digest();
    return digest.readUInt32BE(0);
}

// === Consistent Hash Ring with Virtual Nodes ===
class ConsistentHashRing {
    constructor(vnodesPerNode = 100) {
        this.vnodesPerNode = vnodesPerNode;
        this.ring = []; // Sorted array of { hash, node }
        this.nodes = new Map(); // nodeId -> upstream config
    }

    addNode(node) {
        if (this.nodes.has(node.id)) return;
        this.nodes.set(node.id, node);
        for (let i = 0; i < this.vnodesPerNode; i++) {
            this.ring.push({
                hash: hash32(`${node.id}#vnode-${i}`),
                node
            });
        }
        this.ring.sort((a, b) => a.hash - b.hash);
    }

    removeNode(nodeId) {
        if (!this.nodes.has(nodeId)) return;
        this.nodes.delete(nodeId);
        this.ring = this.ring.filter((entry) => entry.node.id !== nodeId);
    }

    getNode(key) {
        if (this.ring.length === 0) return null;
        const targetHash = hash32(key);

        // Binary search for first vnode with hash >= targetHash
        let low = 0;
        let high = this.ring.length - 1;
        while (low <= high) {
            const mid = (low + high) >>> 1;
            if (this.ring[mid].hash >= targetHash) {
                high = mid - 1;
            } else {
                low = mid + 1;
            }
        }
        return low < this.ring.length ? this.ring[low].node : this.ring[0].node;
    }
}

// === L7 Reverse Proxy Server ===
class NetPulseL7ReverseProxy {
    constructor({ upstreams, prefixStrip = '/api/v1', vnodes = 100 }) {
        this.ring = new ConsistentHashRing(vnodes);
        upstreams.forEach((u) => this.ring.addNode(u));
        this.prefixStrip = prefixStrip;
        this.server = null;

        this.metrics = {
            requestsProxied: 0,
            pathsRewritten: 0,
            hopHeadersStripped: 0,
            badGateways: 0
        };
    }

    buildUpstreamHeaders(req) {
        const outHeaders = {};
        for (const [rawKey, val] of Object.entries(req.headers)) {
            const key = rawKey.toLowerCase();
            if (HOP_BY_HOP_HEADERS.has(key) || key === 'host') {
                this.metrics.hopHeadersStripped++;
                continue;
            }
            outHeaders[key] = val;
        }

        const remoteIp = req.socket.remoteAddress || '127.0.0.1';
        const priorXff = req.headers['x-forwarded-for'];
        outHeaders['x-forwarded-for'] = priorXff ? `${priorXff}, ${remoteIp}` : remoteIp;
        outHeaders['x-forwarded-proto'] = 'http';
        outHeaders['x-forwarded-host'] = req.headers['host'] || 'edge.netpulse.io';
        outHeaders['via'] = '1.1 netpulse-l7-proxy';
        return outHeaders;
    }

    rewritePath(rawUrl) {
        if (rawUrl.startsWith(this.prefixStrip)) {
            this.metrics.pathsRewritten++;
            const stripped = rawUrl.slice(this.prefixStrip.length);
            return stripped.startsWith('/') ? stripped : `/${stripped}`;
        }
        return rawUrl;
    }

    start(port = 0) {
        return new Promise((resolve) => {
            this.server = http.createServer((req, res) => {
                const sessionKey = req.headers['x-session-id'] || req.socket.remoteAddress || 'anon';
                const target = this.ring.getNode(sessionKey);

                if (!target) {
                    res.writeHead(503, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ error: 'NO_HEALTHY_UPSTREAMS' }));
                    return;
                }

                const rewrittenPath = this.rewritePath(req.url || '/');
                const upstreamHeaders = this.buildUpstreamHeaders(req);
                upstreamHeaders['host'] = `${target.host}:${target.port}`;

                const proxyReq = http.request(
                    {
                        hostname: target.host,
                        port: target.port,
                        path: rewrittenPath,
                        method: req.method,
                        headers: upstreamHeaders
                    },
                    (proxyRes) => {
                        this.metrics.requestsProxied++;
                        const cleanResHeaders = {};
                        for (const [k, v] of Object.entries(proxyRes.headers)) {
                            if (!HOP_BY_HOP_HEADERS.has(k.toLowerCase())) {
                                cleanResHeaders[k] = v;
                            }
                        }
                        cleanResHeaders['x-served-by-upstream'] = target.id;
                        res.writeHead(proxyRes.statusCode || 200, cleanResHeaders);
                        proxyRes.pipe(res);
                    }
                );

                proxyReq.on('error', (err) => {
                    this.metrics.badGateways++;
                    if (!res.headersSent) {
                        res.writeHead(502, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ error: 'BAD_GATEWAY', upstream: target.id, detail: err.message }));
                    }
                });

                req.pipe(proxyReq);
            });

            this.server.listen(port, '127.0.0.1', () => resolve(this.server.address().port));
        });
    }

    stop() {
        if (this.server) this.server.close();
    }
}

// === Upstream Microservice Helper ===
function startUpstreamPod(podId) {
    return new Promise((resolve) => {
        const server = http.createServer((req, res) => {
            let body = '';
            req.on('data', (c) => (body += c));
            req.on('end', () => {
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(
                    JSON.stringify({
                        podId,
                        receivedPath: req.url,
                        xff: req.headers['x-forwarded-for'],
                        via: req.headers['via'],
                        bodyEcho: body || null
                    })
                );
            });
        });
        server.listen(0, '127.0.0.1', () => resolve({ server, id: podId, host: '127.0.0.1', port: server.address().port }));
    });
}

function sendHttpRequest(port, { method = 'GET', path, headers = {}, body = null }) {
    return new Promise((resolve, reject) => {
        const req = http.request({ hostname: '127.0.0.1', port, method, path, headers }, (res) => {
            let raw = '';
            res.on('data', (c) => (raw += c));
            res.on('end', () => {
                resolve({
                    status: res.statusCode,
                    servedBy: res.headers['x-served-by-upstream'],
                    data: JSON.parse(raw)
                });
            });
        });
        req.on('error', reject);
        if (body) req.write(body);
        req.end();
    });
}

// === CLI L7 Proxy, Sticky Session & Consistent-Hash Rebalance Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 13: Running Zero-Dependency L7 Reverse Proxy & Consistent-Hash Ring...\n");

        const pods = await Promise.all([
            startUpstreamPod('edge-pod-1'),
            startUpstreamPod('edge-pod-2'),
            startUpstreamPod('edge-pod-3')
        ]);

        const proxy = new NetPulseL7ReverseProxy({
            upstreams: pods.map(({ id, host, port }) => ({ id, host, port })),
            prefixStrip: '/api/v1',
            vnodes: 120
        });
        const proxyPort = await proxy.start(0);

        const sessions = ['sess_alice_901', 'sess_bob_442', 'sess_charlie_778'];
        const telemetry = [];

        // Verify sticky session routing + path rewriting + X-Forwarded-* headers across 2 rounds
        for (const sess of sessions) {
            const r1 = await sendHttpRequest(proxyPort, {
                path: '/api/v1/orders/checkout',
                headers: {
                    'X-Session-ID': sess,
                    'Connection': 'keep-alive',
                    'Keep-Alive': 'timeout=5'
                }
            });
            const r2 = await sendHttpRequest(proxyPort, {
                method: 'POST',
                path: '/api/v1/orders/confirm',
                headers: { 'X-Session-ID': sess },
                body: '{"ok":true}'
            });

            telemetry.push({
                SessionID: sess,
                Req1Pod: r1.servedBy,
                Req2Pod: r2.servedBy,
                StickyAffinity: r1.servedBy === r2.servedBy ? '✅ LOCKED' : '❌ DRIFT',
                RewrittenPath: r1.data.receivedPath,
                InjectedXFF: r1.data.xff,
                InjectedVia: r1.data.via
            });
        }

        // Measure Consistent Hashing key retention across 1,000 sessions when removing edge-pod-3
        const sampleKeys = Array.from({ length: 1000 }, (_, i) => `user_session_${i}`);
        const beforeMapping = sampleKeys.map((k) => proxy.ring.getNode(k).id);
        proxy.ring.removeNode('edge-pod-3');
        const afterMapping = sampleKeys.map((k) => proxy.ring.getNode(k).id);

        let preserved = 0;
        for (let i = 0; i < sampleKeys.length; i++) {
            if (beforeMapping[i] === afterMapping[i]) preserved++;
        }
        const retentionPct = ((preserved / sampleKeys.length) * 100).toFixed(1);

        console.log("L7 Reverse Proxy Sticky Routing, Path Rewrite & Header Provenance Telemetry:");
        console.table(telemetry);

        console.log(`\nProxy & Ring Telemetry: Proxied=${proxy.metrics.requestsProxied} | PathsRewritten=${proxy.metrics.pathsRewritten} | HopHeadersStripped=${proxy.metrics.hopHeadersStripped} | RingScaleDownRetention=${retentionPct}% (${preserved}/1000 sessions untouched after removing 1/3 pods)`);
        console.log("Insight: Unlike modulo hashing (hash % N) which reshuffles ~67% of sticky sessions when 1 of 3 pods goes down, a 120-vnode consistent hash ring preserves ~67% of active sessions untouched while rewriting L7 paths and sanitizing hop-by-hop headers!");

        proxy.stop();
        pods.forEach((p) => p.server.close());
    })();
}

module.exports = { NetPulseL7ReverseProxy, ConsistentHashRing };
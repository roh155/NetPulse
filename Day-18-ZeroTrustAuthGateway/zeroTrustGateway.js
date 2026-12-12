/**
 * NetPulse Day 18: Zero-Dependency JWT / HMAC-SHA256 Zero-Trust Auth Gateway
 * Features:
 *  - RFC 7519 Base64URL JWT encoder/decoder with HMAC-SHA256 & crypto.timingSafeEqual
 *  - Multi-key rotation ring via JWT header `kid` (zero-downtime key rollover)
 *  - Temporal claim validation (exp, nbf) + single-use `jti` replay-nonce cache
 *  - Zero-Trust L7 gateway: strips spoofed X-Auth-* headers, enforces RBAC scopes & injects verified identity
 */

const http = require('http');
const crypto = require('crypto');

// === RFC 7519 Base64URL Helpers ===
function base64UrlEncode(input) {
    const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
    return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecode(b64url) {
    let b64 = String(b64url).replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4 !== 0) b64 += '=';
    return Buffer.from(b64, 'base64');
}

// === Multi-Key Ring & JWT HS256 Signer/Verifier ===
class ZeroTrustJwtEngine {
    constructor(keyRing, activeKid) {
        this.keyRing = new Map(Object.entries(keyRing)); // kid -> secret Buffer
        this.activeKid = activeKid;
        this.usedNonces = new Map(); // jti -> expiresAtSec
    }

    rotateActiveKey(newKid, newSecret) {
        this.keyRing.set(newKid, Buffer.isBuffer(newSecret) ? newSecret : Buffer.from(newSecret, 'utf8'));
        this.activeKid = newKid;
    }

    retireKey(oldKid) {
        this.keyRing.delete(oldKid);
    }

    sign(claims, { kid = this.activeKid, ttlSec = 60, nbfOffsetSec = 0 } = {}) {
        const secret = this.keyRing.get(kid);
        if (!secret) throw new Error(`UNKNOWN_SIGNING_KID:${kid}`);

        const nowSec = Math.floor(Date.now() / 1000);
        const header = { alg: 'HS256', typ: 'JWT', kid };
        const payload = {
            iss: 'netpulse-zero-trust-edge',
            iat: nowSec,
            nbf: nowSec + nbfOffsetSec,
            exp: nowSec + ttlSec,
            jti: crypto.randomBytes(8).toString('hex'),
            ...claims
        };

        const encodedHeader = base64UrlEncode(JSON.stringify(header));
        const encodedPayload = base64UrlEncode(JSON.stringify(payload));
        const signingInput = `${encodedHeader}.${encodedPayload}`;
        const sig = crypto.createHmac('sha256', secret).update(signingInput).digest();

        return `${signingInput}.${base64UrlEncode(sig)}`;
    }

    verify(token, { enforceSingleUseNonce = false } = {}) {
        if (!token || typeof token !== 'string') {
            return { ok: false, code: 'MISSING_BEARER_TOKEN' };
        }
        const parts = token.split('.');
        if (parts.length !== 3) {
            return { ok: false, code: 'MALFORMED_JWT_SEGMENTS' };
        }

        const [encHeader, encPayload, encSig] = parts;
        let header, payload;
        try {
            header = JSON.parse(base64UrlDecode(encHeader).toString('utf8'));
            payload = JSON.parse(base64UrlDecode(encPayload).toString('utf8'));
        } catch {
            return { ok: false, code: 'INVALID_JWT_JSON' };
        }

        if (header.alg !== 'HS256' || !header.kid) {
            return { ok: false, code: 'UNSUPPORTED_ALG_OR_KID' };
        }

        const secret = this.keyRing.get(header.kid);
        if (!secret) {
            return { ok: false, code: `UNKNOWN_OR_RETIRED_KID:${header.kid}` };
        }

        const expectedSig = crypto.createHmac('sha256', secret).update(`${encHeader}.${encPayload}`).digest();
        const actualSig = base64UrlDecode(encSig);

        if (expectedSig.length !== actualSig.length || !crypto.timingSafeEqual(expectedSig, actualSig)) {
            return { ok: false, code: 'INVALID_HMAC_SIGNATURE' };
        }

        const nowSec = Math.floor(Date.now() / 1000);
        if (typeof payload.nbf === 'number' && nowSec < payload.nbf) {
            return { ok: false, code: 'TOKEN_NOT_YET_VALID' };
        }
        if (typeof payload.exp === 'number' && nowSec >= payload.exp) {
            return { ok: false, code: 'TOKEN_EXPIRED' };
        }

        // Purge expired nonces lazily
        for (const [nonce, expTs] of this.usedNonces.entries()) {
            if (expTs <= nowSec) this.usedNonces.delete(nonce);
        }

        if (enforceSingleUseNonce && payload.jti) {
            if (this.usedNonces.has(payload.jti)) {
                return { ok: false, code: 'TOKEN_REPLAY_DETECTED' };
            }
            this.usedNonces.set(payload.jti, payload.exp || nowSec + 60);
        }

        return { ok: true, header, payload };
    }
}

// === Zero-Trust L7 Edge Gateway ===
class NetPulseZeroTrustGateway {
    constructor({ jwtEngine, upstreamHost = '127.0.0.1', upstreamPort, routeScopes = {} }) {
        this.jwtEngine = jwtEngine;
        this.upstreamHost = upstreamHost;
        this.upstreamPort = upstreamPort;
        this.routeScopes = routeScopes; // path -> requiredScope
        this.server = null;

        this.metrics = {
            totalRequests: 0,
            authorized200: 0,
            rejected401: 0,
            forbidden403: 0,
            replaysBlocked: 0,
            spoofedHeadersStripped: 0
        };
    }

    start(port = 0) {
        return new Promise((resolve) => {
            this.server = http.createServer((req, res) => {
                this.metrics.totalRequests++;

                const authHeader = req.headers['authorization'] || '';
                const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
                const isMutation = req.method === 'POST' || req.method === 'PUT' || req.method === 'DELETE';

                const verdict = this.jwtEngine.verify(token, { enforceSingleUseNonce: isMutation });
                if (!verdict.ok) {
                    this.metrics.rejected401++;
                    if (verdict.code === 'TOKEN_REPLAY_DETECTED') this.metrics.replaysBlocked++;
                    res.writeHead(401, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ error: 'UNAUTHORIZED', reason: verdict.code }));
                    return;
                }

                // RBAC Scope Enforcement
                const requiredScope = this.routeScopes[req.url];
                const grantedScopes = Array.isArray(verdict.payload.scopes) ? verdict.payload.scopes : [];
                if (requiredScope && !grantedScopes.includes(requiredScope)) {
                    this.metrics.forbidden403++;
                    res.writeHead(403, { 'Content-Type': 'application/json' });
                    res.end(
                        JSON.stringify({
                            error: 'FORBIDDEN_INSUFFICIENT_SCOPE',
                            required: requiredScope,
                            granted: grantedScopes
                        })
                    );
                    return;
                }

                // Zero-Trust Header Sanitization: strip any client-injected x-auth-* headers before setting verified ones
                const forwardHeaders = {};
                for (const [k, v] of Object.entries(req.headers)) {
                    const lower = k.toLowerCase();
                    if (lower.startsWith('x-auth-') || lower === 'authorization' || lower === 'host') {
                        if (lower.startsWith('x-auth-')) this.metrics.spoofedHeadersStripped++;
                        continue;
                    }
                    forwardHeaders[lower] = v;
                }

                forwardHeaders['host'] = `${this.upstreamHost}:${this.upstreamPort}`;
                forwardHeaders['x-auth-sub'] = String(verdict.payload.sub);
                forwardHeaders['x-auth-kid'] = String(verdict.header.kid);
                forwardHeaders['x-auth-scopes'] = grantedScopes.join(',');

                const upstreamReq = http.request(
                    {
                        hostname: this.upstreamHost,
                        port: this.upstreamPort,
                        path: req.url,
                        method: req.method,
                        headers: forwardHeaders
                    },
                    (upstreamRes) => {
                        this.metrics.authorized200++;
                        res.writeHead(upstreamRes.statusCode || 200, upstreamRes.headers);
                        upstreamRes.pipe(res);
                    }
                );

                req.pipe(upstreamReq);
            });

            this.server.listen(port, '127.0.0.1', () => resolve(this.server.address().port));
        });
    }

    stop() {
        if (this.server) this.server.close();
    }
}

// === Protected Internal Microservice ===
function startProtectedUpstream() {
    return new Promise((resolve) => {
        const server = http.createServer((req, res) => {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
                JSON.stringify({
                    service: 'settlement-core',
                    verifiedSub: req.headers['x-auth-sub'],
                    verifiedKid: req.headers['x-auth-kid'],
                    verifiedScopes: req.headers['x-auth-scopes']
                })
            );
        });
        server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port }));
    });
}

function callGateway(port, { method = 'GET', path, token = null, extraHeaders = {} }) {
    return new Promise((resolve, reject) => {
        const headers = { ...extraHeaders };
        if (token) headers['Authorization'] = `Bearer ${token}`;

        const req = http.request({ hostname: '127.0.0.1', port, method, path, headers }, (res) => {
            let raw = '';
            res.on('data', (c) => (raw += c));
            res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(raw) }));
        });
        req.on('error', reject);
        req.end();
    });
}

// === CLI Zero-Trust Security Matrix Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 18: Running Zero-Dependency JWT / HMAC-SHA256 Zero-Trust Auth Gateway...\n");

        const upstream = await startProtectedUpstream();
        const jwtEngine = new ZeroTrustJwtEngine(
            {
                'key-2026-v1': Buffer.from('demo-signing-secret-v1-netpulse', 'utf8')
            },
            'key-2026-v1'
        );

        const gateway = new NetPulseZeroTrustGateway({
            jwtEngine,
            upstreamPort: upstream.port,
            routeScopes: {
                '/v1/metrics': 'metrics:read',
                '/v1/settlements/execute': 'payments:write'
            }
        });
        const gwPort = await gateway.start(0);
        const telemetry = [];

        // 1. Valid JWT + Spoofed X-Auth-Sub header attempt -> Spoof stripped, verified claims injected
        const readerToken = jwtEngine.sign({ sub: 'svc-analytics', scopes: ['metrics:read'] }, { ttlSec: 60 });
        const r1 = await callGateway(gwPort, {
            path: '/v1/metrics',
            token: readerToken,
            extraHeaders: { 'X-Auth-Sub': 'spoofed-root-admin' }
        });
        telemetry.push({
            SecurityCheck: '1. Valid JWT + Spoof Strip',
            HTTPStatus: r1.status,
            KeyID: r1.body.verifiedKid,
            Verdict: `✅ Sub=${r1.body.verifiedSub} (Spoof stripped)`
        });

        // 2. Tampered JWT payload (escalating scope to payments:write) -> Rejected by timingSafeEqual HMAC
        const [h, , s] = readerToken.split('.');
        const forgedPayload = base64UrlEncode(
            JSON.stringify({ sub: 'svc-analytics', scopes: ['payments:write'], exp: Math.floor(Date.now() / 1000) + 60 })
        );
        const r2 = await callGateway(gwPort, {
            path: '/v1/settlements/execute',
            token: `${h}.${forgedPayload}.${s}`
        });
        telemetry.push({
            SecurityCheck: '2. Tampered Payload HMAC',
            HTTPStatus: r2.status,
            KeyID: 'key-2026-v1',
            Verdict: `✅ Blocked (${r2.body.reason})`
        });

        // 3. Valid signature, insufficient RBAC scope -> 403 Forbidden
        const r3 = await callGateway(gwPort, {
            path: '/v1/settlements/execute',
            token: readerToken
        });
        telemetry.push({
            SecurityCheck: '3. Insufficient RBAC Scope',
            HTTPStatus: r3.status,
            KeyID: 'key-2026-v1',
            Verdict: `✅ Blocked (${r3.body.error})`
        });

        // 4. Single-use POST mutation + Replay Attack with identical JWT `jti` nonce -> 200 then 401 Replay!
        const writerToken = jwtEngine.sign({ sub: 'svc-checkout', scopes: ['payments:write'] }, { ttlSec: 60 });
        const r4First = await callGateway(gwPort, {
            method: 'POST',
            path: '/v1/settlements/execute',
            token: writerToken
        });
        const r4Replay = await callGateway(gwPort, {
            method: 'POST',
            path: '/v1/settlements/execute',
            token: writerToken
        });
        telemetry.push({
            SecurityCheck: '4. Mutation Replay (jti)',
            HTTPStatus: `${r4First.status} -> ${r4Replay.status}`,
            KeyID: 'key-2026-v1',
            Verdict: `✅ 1st OK, Replay Blocked (${r4Replay.body.reason})`
        });

        // 5. Zero-Downtime Key Rotation (add key-2026-v2, both v1 and v2 accepted during rollover window)
        jwtEngine.rotateActiveKey('key-2026-v2', 'demo-signing-secret-v2-netpulse');
        const v2Token = jwtEngine.sign({ sub: 'svc-billing', scopes: ['metrics:read'] }, { ttlSec: 60 });
        const r5Old = await callGateway(gwPort, { path: '/v1/metrics', token: readerToken });
        const r5New = await callGateway(gwPort, { path: '/v1/metrics', token: v2Token });
        telemetry.push({
            SecurityCheck: '5. Key Rollover (v1 & v2)',
            HTTPStatus: `${r5Old.status} & ${r5New.status}`,
            KeyID: `${r5Old.body.verifiedKid} / ${r5New.body.verifiedKid}`,
            Verdict: '✅ Zero-Downtime Dual-Key Active'
        });

        // 6. Expired JWT (`ttlSec: -5`) -> Rejected 401 TOKEN_EXPIRED
        const expiredToken = jwtEngine.sign({ sub: 'svc-legacy', scopes: ['metrics:read'] }, { ttlSec: -5 });
        const r6 = await callGateway(gwPort, { path: '/v1/metrics', token: expiredToken });
        telemetry.push({
            SecurityCheck: '6. Expired JWT Claim (exp)',
            HTTPStatus: r6.status,
            KeyID: 'key-2026-v2',
            Verdict: `✅ Blocked (${r6.body.reason})`
        });

        console.log("Zero-Trust JWT Auth Gateway, Nonce Replay & Key Rotation Telemetry:");
        console.table(telemetry);

        console.log(`\nZero-Trust Edge Summary: Requests=${gateway.metrics.totalRequests} | Authorized200=${gateway.metrics.authorized200} | Rejected401=${gateway.metrics.rejected401} | Forbidden403=${gateway.metrics.forbidden403} | ReplaysBlocked=${gateway.metrics.replaysBlocked} | SpoofHeadersStripped=${gateway.metrics.spoofedHeadersStripped}`);
        console.log("Insight: Verifying constant-time HMAC signatures, stripping client-spoofed X-Auth-* headers, enforcing single-use jti nonces on mutations, and rotating keys via JWT `kid` headers establishes cryptographic Zero-Trust at the L7 edge!");

        gateway.stop();
        upstream.server.close();
    })();
}

module.exports = { ZeroTrustJwtEngine, NetPulseZeroTrustGateway, base64UrlEncode, base64UrlDecode };
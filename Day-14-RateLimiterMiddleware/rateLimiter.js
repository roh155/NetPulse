/**
 * NetPulse Day 14: Rate Limiter Middleware (Token Bucket + Sliding-Window Log)
 * Features:
 *  - Lazy continuous-refill Token Bucket limiter (controlled burst + sustained rate)
 *  - Exact Sliding-Window Log limiter (eliminates fixed-window boundary bursts)
 *  - RFC 6585 429 Too Many Requests + Retry-After + X-RateLimit-* response headers
 *  - Multi-tenant HTTP middleware benchmark comparing burst, throttle, and refill recovery
 */

const http = require('http');

// === Algorithm 1: Continuous-Refill Token Bucket ===
class TokenBucketLimiter {
    constructor({ capacity = 5, refillRatePerSec = 10 }) {
        this.capacity = capacity;
        this.refillRatePerSec = refillRatePerSec;
        this.buckets = new Map(); // key -> { tokens, lastRefillMs }
    }

    consume(key, cost = 1, nowMs = Date.now()) {
        let bucket = this.buckets.get(key);
        if (!bucket) {
            bucket = { tokens: this.capacity, lastRefillMs: nowMs };
            this.buckets.set(key, bucket);
        }

        const elapsedSec = Math.max(0, (nowMs - bucket.lastRefillMs) / 1000);
        bucket.tokens = Math.min(this.capacity, bucket.tokens + elapsedSec * this.refillRatePerSec);
        bucket.lastRefillMs = nowMs;

        if (bucket.tokens >= cost) {
            bucket.tokens -= cost;
            const secToFull = (this.capacity - bucket.tokens) / this.refillRatePerSec;
            return {
                allowed: true,
                limit: this.capacity,
                remaining: Math.floor(bucket.tokens),
                resetAfterMs: Math.ceil(secToFull * 1000),
                retryAfterMs: 0
            };
        }

        const deficit = cost - bucket.tokens;
        const retryAfterMs = Math.ceil((deficit / this.refillRatePerSec) * 1000);
        return {
            allowed: false,
            limit: this.capacity,
            remaining: 0,
            resetAfterMs: retryAfterMs,
            retryAfterMs
        };
    }
}

// === Algorithm 2: Boundary-Safe Sliding-Window Log ===
class SlidingWindowLogLimiter {
    constructor({ maxRequests = 4, windowMs = 200 }) {
        this.maxRequests = maxRequests;
        this.windowMs = windowMs;
        this.logs = new Map(); // key -> number[] (sorted arrival timestamps)
    }

    consume(key, nowMs = Date.now()) {
        let timestamps = this.logs.get(key);
        if (!timestamps) {
            timestamps = [];
            this.logs.set(key, timestamps);
        }

        const cutoff = nowMs - this.windowMs;
        while (timestamps.length > 0 && timestamps[0] <= cutoff) {
            timestamps.shift();
        }

        if (timestamps.length < this.maxRequests) {
            timestamps.push(nowMs);
            const oldest = timestamps[0];
            return {
                allowed: true,
                limit: this.maxRequests,
                remaining: this.maxRequests - timestamps.length,
                resetAfterMs: Math.max(0, oldest + this.windowMs - nowMs),
                retryAfterMs: 0
            };
        }

        const oldest = timestamps[0];
        const retryAfterMs = Math.max(1, oldest + this.windowMs - nowMs);
        return {
            allowed: false,
            limit: this.maxRequests,
            remaining: 0,
            resetAfterMs: retryAfterMs,
            retryAfterMs
        };
    }
}

// === HTTP Server Protected by Dual-Algorithm Rate Limiter Middleware ===
function startRateLimitedServer({ tokenBucket, slidingWindow }) {
    const metrics = {
        totalRequests: 0,
        allowed200: 0,
        throttled429: 0
    };

    return new Promise((resolve) => {
        const server = http.createServer((req, res) => {
            metrics.totalRequests++;
            const clientKey = req.headers['x-client-id'] || req.socket.remoteAddress || 'anon';
            const policy = req.headers['x-rate-policy'] || 'token-bucket';

            const verdict =
                policy === 'sliding-window'
                    ? slidingWindow.consume(clientKey)
                    : tokenBucket.consume(clientKey, 1);

            const commonHeaders = {
                'Content-Type': 'application/json',
                'X-RateLimit-Policy': policy,
                'X-RateLimit-Limit': String(verdict.limit),
                'X-RateLimit-Remaining': String(verdict.remaining),
                'X-RateLimit-Reset-Ms': String(verdict.resetAfterMs)
            };

            if (!verdict.allowed) {
                metrics.throttled429++;
                commonHeaders['Retry-After'] = String(Math.max(1, Math.ceil(verdict.retryAfterMs / 1000)));
                commonHeaders['X-Retry-After-Ms'] = String(verdict.retryAfterMs);
                res.writeHead(429, commonHeaders);
                res.end(
                    JSON.stringify({
                        error: 'TOO_MANY_REQUESTS',
                        policy,
                        retryAfterMs: verdict.retryAfterMs
                    })
                );
                return;
            }

            metrics.allowed200++;
            res.writeHead(200, commonHeaders);
            res.end(
                JSON.stringify({
                    ok: true,
                    clientKey,
                    policy,
                    remaining: verdict.remaining
                })
            );
        });

        server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, metrics }));
    });
}

function hitApi(port, clientId, policy) {
    return new Promise((resolve, reject) => {
        const req = http.request(
            {
                hostname: '127.0.0.1',
                port,
                path: '/v1/inference',
                method: 'GET',
                headers: {
                    'X-Client-ID': clientId,
                    'X-Rate-Policy': policy
                }
            },
            (res) => {
                let raw = '';
                res.on('data', (c) => (raw += c));
                res.on('end', () => {
                    resolve({
                        status: res.statusCode,
                        remaining: res.headers['x-ratelimit-remaining'],
                        retryAfterMs: res.headers['x-retry-after-ms'] || '0',
                        body: JSON.parse(raw)
                    });
                });
            }
        );
        req.on('error', reject);
        req.end();
    });
}

// === CLI Multi-Tenant Burst, Throttle & Refill Recovery Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 14: Running Rate Limiter Middleware (Token Bucket & Sliding-Window Log)...\n");

        const tokenBucket = new TokenBucketLimiter({ capacity: 4, refillRatePerSec: 10 }); // 1 token every 100ms
        const slidingWindow = new SlidingWindowLogLimiter({ maxRequests: 3, windowMs: 180 });

        const { server, port, metrics } = await startRateLimitedServer({ tokenBucket, slidingWindow });
        const telemetry = [];

        // Scenario 1: Token Bucket Burst (capacity=4) -> 6 rapid calls -> 4 allowed, 2 throttled (429)
        const tbBurst = [];
        for (let i = 0; i < 6; i++) {
            tbBurst.push(await hitApi(port, 'tenant-alpha', 'token-bucket'));
        }
        telemetry.push({
            Scenario: '1. TokenBucket Burst (cap=4)',
            Policy: 'token-bucket',
            Sent: 6,
            Allowed200: tbBurst.filter((r) => r.status === 200).length,
            Throttled429: tbBurst.filter((r) => r.status === 429).length,
            RemainingTokens: tbBurst[tbBurst.length - 1].remaining,
            RetryHint: `${tbBurst.find((r) => r.status === 429)?.retryAfterMs || 0}ms`
        });

        // Scenario 2: Wait 220ms -> ~2 tokens refill -> 2 calls succeed, 3rd throttled
        await new Promise((r) => setTimeout(r, 220));
        const tbRefill = [];
        for (let i = 0; i < 3; i++) {
            tbRefill.push(await hitApi(port, 'tenant-alpha', 'token-bucket'));
        }
        telemetry.push({
            Scenario: '2. TokenBucket Refill (+220ms)',
            Policy: 'token-bucket',
            Sent: 3,
            Allowed200: tbRefill.filter((r) => r.status === 200).length,
            Throttled429: tbRefill.filter((r) => r.status === 429).length,
            RemainingTokens: tbRefill[tbRefill.length - 1].remaining,
            RetryHint: `${tbRefill.find((r) => r.status === 429)?.retryAfterMs || 0}ms`
        });

        // Scenario 3: Sliding-Window Log (max=3 per 180ms) -> 5 rapid calls -> 3 allowed, 2 throttled
        const swBurst = [];
        for (let i = 0; i < 5; i++) {
            swBurst.push(await hitApi(port, 'tenant-beta', 'sliding-window'));
        }
        telemetry.push({
            Scenario: '3. SlidingWindow Log (3/180ms)',
            Policy: 'sliding-window',
            Sent: 5,
            Allowed200: swBurst.filter((r) => r.status === 200).length,
            Throttled429: swBurst.filter((r) => r.status === 429).length,
            RemainingTokens: swBurst[swBurst.length - 1].remaining,
            RetryHint: `${swBurst.find((r) => r.status === 429)?.retryAfterMs || 0}ms`
        });

        // Scenario 4: Wait 190ms -> expired timestamps slide out -> 3 new calls succeed
        await new Promise((r) => setTimeout(r, 190));
        const swRecovered = [];
        for (let i = 0; i < 3; i++) {
            swRecovered.push(await hitApi(port, 'tenant-beta', 'sliding-window'));
        }
        telemetry.push({
            Scenario: '4. SlidingWindow Slide (+190ms)',
            Policy: 'sliding-window',
            Sent: 3,
            Allowed200: swRecovered.filter((r) => r.status === 200).length,
            Throttled429: swRecovered.filter((r) => r.status === 429).length,
            RemainingTokens: swRecovered[swRecovered.length - 1].remaining,
            RetryHint: '0ms'
        });

        console.log("L7 Rate Limiter Middleware (Token Bucket vs Sliding-Window Log) Telemetry:");
        console.table(telemetry);

        console.log(`\nGateway Enforcement Summary: Total=${metrics.totalRequests} | Allowed200=${metrics.allowed200} | Throttled429=${metrics.throttled429}`);
        console.log("Insight: Lazy token-bucket refill avoids background timer overhead while smoothing bursts, and sliding-window timestamp eviction eliminates fixed-window boundary spikes with exact Retry-After hints!");

        server.close();
    })();
}

module.exports = { TokenBucketLimiter, SlidingWindowLogLimiter, startRateLimitedServer };
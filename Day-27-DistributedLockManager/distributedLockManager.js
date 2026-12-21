/**
 * NetPulse Day 27: Zero-Dependency Distributed Lock Manager with Fencing Tokens & Lease Expiration
 * Features:
 *  - Exclusive TTL lease locks with owner-verified renew() and release()
 *  - Monotonically increasing fencing tokens per resource (prevents GC-pause split-brain writes)
 *  - Fenced storage guard rejecting stale tokens (token < lastAcceptedToken -> 409 STALE_FENCING_TOKEN)
 *  - End-to-end HTTP benchmark simulating GC stall, lease expiry, takeover & stale-write rejection
 */

const http = require('http');

// === Primitive 1: Lease-Based Lock Manager with Monotonic Fencing Tokens ===
class NetPulseLockManager {
    constructor() {
        // resource -> { owner, token, expiresAt }
        this.locks = new Map();
        // resource -> monotonically increasing integer sequence
        this.fencingSeq = new Map();
        this.metrics = {
            acquired: 0,
            deniedBusy: 0,
            renewed: 0,
            released: 0,
            expiredReclaims: 0
        };
    }

    acquire(resource, owner, leaseMs = 150, nowMs = Date.now()) {
        const current = this.locks.get(resource);

        if (current && current.expiresAt > nowMs) {
            if (current.owner === owner) {
                current.expiresAt = nowMs + leaseMs;
                this.metrics.renewed++;
                return { granted: true, owner, token: current.token, expiresAt: current.expiresAt, renewed: true };
            }
            this.metrics.deniedBusy++;
            return {
                granted: false,
                error: 'LOCK_HELD_BY_OTHER',
                heldBy: current.owner,
                retryAfterMs: Math.max(1, current.expiresAt - nowMs)
            };
        }

        if (current && current.expiresAt <= nowMs) {
            this.metrics.expiredReclaims++;
        }

        // Mint strictly monotonic fencing token
        const nextToken = (this.fencingSeq.get(resource) || 0) + 1;
        this.fencingSeq.set(resource, nextToken);

        const lease = {
            owner,
            token: nextToken,
            expiresAt: nowMs + leaseMs
        };
        this.locks.set(resource, lease);
        this.metrics.acquired++;

        return { granted: true, owner, token: nextToken, expiresAt: lease.expiresAt, renewed: false };
    }

    renew(resource, owner, token, leaseMs = 150, nowMs = Date.now()) {
        const current = this.locks.get(resource);
        if (!current || current.expiresAt <= nowMs) {
            return { renewed: false, error: 'LEASE_EXPIRED' };
        }
        if (current.owner !== owner || current.token !== Number(token)) {
            return { renewed: false, error: 'INVALID_OWNER_OR_TOKEN' };
        }
        current.expiresAt = nowMs + leaseMs;
        this.metrics.renewed++;
        return { renewed: true, owner, token: current.token, expiresAt: current.expiresAt };
    }

    release(resource, owner, token) {
        const current = this.locks.get(resource);
        if (!current) return { released: false, error: 'LOCK_NOT_FOUND' };
        if (current.owner !== owner || current.token !== Number(token)) {
            return { released: false, error: 'INVALID_OWNER_OR_TOKEN' };
        }
        this.locks.delete(resource);
        this.metrics.released++;
        return { released: true, resource, releasedBy: owner };
    }
}

// === Primitive 2: Fenced Storage Guard (Rejects Stale Fencing Tokens) ===
class FencedStorageService {
    constructor() {
        // resource -> { value, lastToken, updatedBy }
        this.records = new Map();
        this.metrics = {
            writesAccepted: 0,
            staleWritesRejected: 0
        };
    }

    write(resource, value, fencingToken, owner) {
        const token = Number(fencingToken);
        const existing = this.records.get(resource);

        if (existing && token < existing.lastToken) {
            this.metrics.staleWritesRejected++;
            return {
                accepted: false,
                status: 409,
                error: 'STALE_FENCING_TOKEN',
                providedToken: token,
                minRequiredToken: existing.lastToken,
                currentValue: existing.value
            };
        }

        this.records.set(resource, { value, lastToken: token, updatedBy: owner });
        this.metrics.writesAccepted++;
        return { accepted: true, status: 200, resource, value, lastToken: token, updatedBy: owner };
    }
}

// === Combined HTTP Lock Coordinator & Fenced Storage Server ===
function startCoordinatorServer() {
    const lockManager = new NetPulseLockManager();
    const storage = new FencedStorageService();

    const server = http.createServer((req, res) => {
        const sendJson = (status, body) => {
            res.writeHead(status, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(body));
        };

        let raw = '';
        req.on('data', (c) => (raw += c));
        req.on('end', () => {
            let body = {};
            if (raw) {
                try {
                    body = JSON.parse(raw);
                } catch {
                    return sendJson(400, { error: 'INVALID_JSON' });
                }
            }

            if (req.method === 'POST' && req.url === '/lock/acquire') {
                const r = lockManager.acquire(body.resource, body.owner, body.leaseMs);
                return sendJson(r.granted ? 200 : 423, r);
            }
            if (req.method === 'POST' && req.url === '/lock/renew') {
                const r = lockManager.renew(body.resource, body.owner, body.token, body.leaseMs);
                return sendJson(r.renewed ? 200 : 409, r);
            }
            if (req.method === 'POST' && req.url === '/lock/release') {
                const r = lockManager.release(body.resource, body.owner, body.token);
                return sendJson(r.released ? 200 : 409, r);
            }
            if (req.method === 'POST' && req.url === '/storage/write') {
                const r = storage.write(body.resource, body.value, body.fencingToken, body.owner);
                return sendJson(r.status, r);
            }
            return sendJson(404, { error: 'ROUTE_NOT_FOUND' });
        });
    });

    return new Promise((resolve) => {
        server.listen(0, '127.0.0.1', () => {
            resolve({ server, port: server.address().port, lockManager, storage });
        });
    });
}

function postJson(port, path, body) {
    return new Promise((resolve, reject) => {
        const buf = Buffer.from(JSON.stringify(body), 'utf8');
        const req = http.request(
            {
                hostname: '127.0.0.1',
                port,
                path,
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Content-Length': buf.length }
            },
            (res) => {
                let raw = '';
                res.on('data', (c) => (raw += c));
                res.on('end', () => resolve({ status: res.statusCode, data: JSON.parse(raw) }));
            }
        );
        req.on('error', reject);
        req.end(buf);
    });
}

// === CLI Distributed Lock, GC-Pause Split-Brain & Fencing Token Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 27: Running Distributed Lock Manager with Fencing Tokens & Lease Expiry...\n");

        const { server, port, lockManager, storage } = await startCoordinatorServer();
        const resource = 'ledger:account-42';
        const telemetry = [];

        // Step 1: Client A acquires lock (lease=120ms, fencing token=1)
        const lockA = await postJson(port, '/lock/acquire', { resource, owner: 'worker-A', leaseMs: 120 });
        telemetry.push({
            Step: '1. worker-A Acquire',
            HTTPStatus: lockA.status,
            FencingToken: lockA.data.token,
            Outcome: `✅ Granted (lease=120ms)`
        });

        // Step 2: Client B tries immediately while A holds valid lease -> Denied (423 Locked)
        const lockBDenied = await postJson(port, '/lock/acquire', { resource, owner: 'worker-B', leaseMs: 120 });
        telemetry.push({
            Step: '2. worker-B Contend',
            HTTPStatus: lockBDenied.status,
            FencingToken: '-',
            Outcome: `🛑 Blocked (${lockBDenied.data.error})`
        });

        // Step 3: worker-A suffers a simulated 150ms GC pause -> lease expires! worker-B acquires token=2
        await new Promise((r) => setTimeout(r, 150));
        const lockB = await postJson(port, '/lock/acquire', { resource, owner: 'worker-B', leaseMs: 200 });
        telemetry.push({
            Step: '3. worker-B Takeover (TTL expired)',
            HTTPStatus: lockB.status,
            FencingToken: lockB.data.token,
            Outcome: `✅ Reclaimed expired lease`
        });

        // Step 4: worker-B writes safely with token=2
        const writeB = await postJson(port, '/storage/write', {
            resource,
            owner: 'worker-B',
            fencingToken: lockB.data.token,
            value: 'balance=5000'
        });
        telemetry.push({
            Step: '4. worker-B Fenced Write',
            HTTPStatus: writeB.status,
            FencingToken: writeB.data.lastToken,
            Outcome: `✅ Committed (${writeB.data.value})`
        });

        // Step 5: Stale worker-A wakes up from GC pause and tries writing with old token=1 -> REJECTED!
        const writeAStale = await postJson(port, '/storage/write', {
            resource,
            owner: 'worker-A',
            fencingToken: lockA.data.token,
            value: 'balance=CORRUPTED'
        });
        telemetry.push({
            Step: '5. worker-A Stale Write Attempt',
            HTTPStatus: writeAStale.status,
            FencingToken: lockA.data.token,
            Outcome: `✅ Blocked (${writeAStale.data.error})`
        });

        // Step 6: Stale worker-A tries to release worker-B's lock -> REJECTED!
        const badRelease = await postJson(port, '/lock/release', {
            resource,
            owner: 'worker-A',
            token: lockA.data.token
        });
        telemetry.push({
            Step: '6. worker-A Bad Release Attempt',
            HTTPStatus: badRelease.status,
            FencingToken: lockA.data.token,
            Outcome: `✅ Blocked (${badRelease.data.error})`
        });

        console.log("Distributed Lock Manager, Fencing Token & Split-Brain Protection Telemetry:");
        console.table(telemetry);

        const finalRecord = storage.records.get(resource);
        console.log(`\nLock Manager Summary: Acquired=${lockManager.metrics.acquired} | BusyDenied=${lockManager.metrics.deniedBusy} | ExpiredReclaims=${lockManager.metrics.expiredReclaims} | WritesAccepted=${storage.metrics.writesAccepted} | StaleWritesBlocked=${storage.metrics.staleWritesRejected} | FinalState=${finalRecord.value} (token=${finalRecord.lastToken})`);
        console.log("Insight: TTL leases alone cannot prevent split-brain overwrites after a GC pause—pairing locks with monotonic fencing tokens lets the storage layer reject stale writers unconditionally!");

        server.close();
    })();
}

module.exports = { NetPulseLockManager, FencedStorageService, startCoordinatorServer };
/**
 * NetPulse Day 28: Zero-Dependency Distributed Cache with Consistent Hashing Ring & Virtual Nodes
 * Features:
 *  - 32-bit SHA-256 Consistent Hashing Ring with configurable Virtual Nodes (vnodes)
 *  - O(log(N*V)) clockwise binary-search key routing
 *  - Direct churn benchmark: Naive Modulo (hash % N) vs Consistent Hashing across 10,000 keys
 *  - Live 4-shard node:http cache cluster verifying balanced key distribution & scale-out
 */

const http = require('http');
const crypto = require('crypto');

function hash32(input) {
    const digest = crypto.createHash('sha256').update(String(input)).digest();
    return digest.readUInt32BE(0);
}

// === Primitive 1: Consistent Hashing Ring with Virtual Nodes ===
class ConsistentHashRing {
    constructor({ vnodes = 64 } = {}) {
        this.vnodes = vnodes;
        this.ring = []; // Sorted array of { hash: uint32, nodeId: string }
        this.nodes = new Set();
    }

    addNode(nodeId) {
        if (this.nodes.has(nodeId)) return;
        this.nodes.add(nodeId);
        for (let i = 0; i < this.vnodes; i++) {
            const h = hash32(`${nodeId}#vnode:${i}`);
            this.ring.push({ hash: h, nodeId });
        }
        this.ring.sort((a, b) => a.hash - b.hash);
    }

    removeNode(nodeId) {
        if (!this.nodes.has(nodeId)) return;
        this.nodes.delete(nodeId);
        this.ring = this.ring.filter((entry) => entry.nodeId !== nodeId);
    }

    getNode(key) {
        if (this.ring.length === 0) return null;
        const targetHash = hash32(key);

        // Binary search for the first ring position >= targetHash
        let low = 0;
        let high = this.ring.length - 1;
        let candidate = 0; // Wrap around clockwise to index 0 if past the largest hash

        while (low <= high) {
            const mid = (low + high) >>> 1;
            if (this.ring[mid].hash >= targetHash) {
                candidate = mid;
                high = mid - 1;
            } else {
                low = mid + 1;
            }
        }
        return this.ring[candidate].nodeId;
    }
}

// === Primitive 2: Minimal In-Memory HTTP Cache Shard ===
function startCacheShard(id) {
    const store = new Map();
    const server = http.createServer((req, res) => {
        const url = new URL(req.url, 'http://127.0.0.1');
        const key = url.searchParams.get('key');

        const sendJson = (status, obj) => {
            res.writeHead(status, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(obj));
        };

        if (req.method === 'POST' && url.pathname === '/set') {
            let raw = '';
            req.on('data', (c) => (raw += c));
            req.on('end', () => {
                const body = JSON.parse(raw || '{}');
                store.set(body.key, body.value);
                sendJson(200, { shard: id, ok: true, size: store.size });
            });
            return;
        }

        if (req.method === 'GET' && url.pathname === '/get') {
            if (!store.has(key)) return sendJson(404, { shard: id, hit: false });
            return sendJson(200, { shard: id, hit: true, key, value: store.get(key) });
        }

        sendJson(404, { error: 'ROUTE_NOT_FOUND' });
    });

    return new Promise((resolve) => {
        server.listen(0, '127.0.0.1', () => {
            resolve({ id, server, port: server.address().port, store });
        });
    });
}

function httpJson(port, method, path, body = null) {
    return new Promise((resolve, reject) => {
        const payload = body ? Buffer.from(JSON.stringify(body), 'utf8') : null;
        const req = http.request(
            {
                hostname: '127.0.0.1',
                port,
                path,
                method,
                headers: payload
                    ? { 'Content-Type': 'application/json', 'Content-Length': payload.length }
                    : {}
            },
            (res) => {
                let raw = '';
                res.on('data', (c) => (raw += c));
                res.on('end', () => resolve({ status: res.statusCode, data: JSON.parse(raw) }));
            }
        );
        req.on('error', reject);
        if (payload) req.write(payload);
        req.end();
    });
}

// === CLI Consistent Hashing, Virtual Node Balance & Modulo Churn Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 28: Running Distributed Cache with Consistent Hashing Ring & Virtual Nodes...\n");

        const TOTAL_KEYS = 10000;
        const VNODES = 64;
        const initialNodes = ['cache-a', 'cache-b', 'cache-c'];
        const scaledNodes = ['cache-a', 'cache-b', 'cache-c', 'cache-d'];

        // 1. Compare Naive Modulo (hash % N) vs Consistent Hashing when scaling 3 -> 4 shards
        const ring = new ConsistentHashRing({ vnodes: VNODES });
        for (const n of initialNodes) ring.addNode(n);

        const modBefore = new Array(TOTAL_KEYS);
        const chBefore = new Array(TOTAL_KEYS);
        for (let i = 0; i < TOTAL_KEYS; i++) {
            const key = `session:user:${i}`;
            modBefore[i] = initialNodes[hash32(key) % initialNodes.length];
            chBefore[i] = ring.getNode(key);
        }

        // Scale out: add 4th shard 'cache-d'
        ring.addNode('cache-d');

        let modMoved = 0;
        let chMoved = 0;
        const distAfter = { 'cache-a': 0, 'cache-b': 0, 'cache-c': 0, 'cache-d': 0 };

        for (let i = 0; i < TOTAL_KEYS; i++) {
            const key = `session:user:${i}`;
            const mAfter = scaledNodes[hash32(key) % scaledNodes.length];
            const cAfter = ring.getNode(key);

            if (mAfter !== modBefore[i]) modMoved++;
            if (cAfter !== chBefore[i]) chMoved++;
            distAfter[cAfter]++;
        }

        // 2. Live HTTP Cache Cluster Verification (route 20 real writes/reads through the ring)
        const shards = await Promise.all(scaledNodes.map((id) => startCacheShard(id)));
        const shardMap = new Map(shards.map((s) => [s.id, s]));

        let liveHits = 0;
        for (let i = 0; i < 20; i++) {
            const key = `item:${i}`;
            const targetId = ring.getNode(key);
            const targetShard = shardMap.get(targetId);
            await httpJson(targetShard.port, 'POST', '/set', { key, value: `val-${i}` });
            const getRes = await httpJson(targetShard.port, 'GET', `/get?key=${encodeURIComponent(key)}`);
            if (getRes.status === 200 && getRes.data.hit) liveHits++;
        }

        const telemetry = scaledNodes.map((nodeId) => ({
            ShardID: nodeId,
            VirtualNodes: VNODES,
            KeysOwned: distAfter[nodeId],
            SharePct: `${((distAfter[nodeId] / TOTAL_KEYS) * 100).toFixed(2)}%`,
            HTTPPort: shardMap.get(nodeId).port
        }));

        console.log("Consistent Hashing Ring Distribution Telemetry (After Scaling 3 -> 4 Shards, 10,000 Keys):");
        console.table(telemetry);

        const modPct = ((modMoved / TOTAL_KEYS) * 100).toFixed(2);
        const chPct = ((chMoved / TOTAL_KEYS) * 100).toFixed(2);
        console.log(`\nChurn Benchmark Summary: TotalKeys=${TOTAL_KEYS} | NaiveModuloMoved=${modMoved} (${modPct}%) | ConsistentHashMoved=${chMoved} (${chPct}%) | LiveHTTPShardHits=${liveHits}/20`);
        console.log("Insight: Scaling a 3-node cluster to 4 nodes invalidates ~75% of keys under naive modulo hashing—virtual-node consistent hashing keeps churn near ~25% (1/N) and balances load evenly across shards!");

        for (const s of shards) s.server.close();
    })();
}

module.exports = { ConsistentHashRing, hash32 };
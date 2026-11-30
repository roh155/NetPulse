/**
 * NetPulse Day 6: Production-Grade TCP Connection Pool
 * Features:
 *  - Strict concurrency-safe capacity accounting (idle + inUse + pendingCreates <= maxConnections)
 *  - LIFO warm-socket reuse & pre-checkout dead-socket scrubbing
 *  - Background idle TTL eviction & bounded waiter queue with backpressure rejection
 */

const net = require('net');

class TCPConnectionPool {
    constructor(options) {
        this.host = options.host || '127.0.0.1';
        this.port = options.port;
        this.minIdle = options.minIdle ?? 1;
        this.maxConnections = options.maxConnections ?? 4;
        this.maxQueueSize = options.maxQueueSize ?? 8;
        this.idleTimeoutMs = options.idleTimeoutMs ?? 250;
        this.acquireTimeoutMs = options.acquireTimeoutMs ?? 300;
        this.reapIntervalMs = options.reapIntervalMs ?? 60;

        this.idle = [];
        this.inUse = new Set();
        this.pendingCreates = 0;
        this.waitQueue = [];
        this.nextConnId = 1;
        this.closed = false;

        this.metrics = {
            totalCreated: 0,
            poolHits: 0,
            poolMisses: 0,
            deadEvicted: 0,
            idleEvicted: 0,
            queueRejected: 0,
            acquireTimeouts: 0
        };

        this.reapTimer = setInterval(() => this.evictIdleConnections(), this.reapIntervalMs);
        this.reapTimer.unref();
    }

    get totalConnections() {
        return this.idle.length + this.inUse.size + this.pendingCreates;
    }

    createRawConnection() {
        this.pendingCreates++;
        return new Promise((resolve, reject) => {
            const connId = `tcp-conn-${String(this.nextConnId++).padStart(2, '0')}`;
            const socket = net.connect({ host: this.host, port: this.port });

            const onConnect = () => {
                socket.off('error', onError);
                this.pendingCreates--;
                this.metrics.totalCreated++;

                const entry = {
                    id: connId,
                    socket,
                    createdAt: Date.now(),
                    lastUsedAt: Date.now(),
                    healthy: true
                };

                // Flag unhealthy on peer FIN/RST so acquire() scrubs & replaces it on checkout
                socket.on('close', () => {
                    entry.healthy = false;
                });
                socket.on('error', () => {
                    entry.healthy = false;
                });

                resolve(entry);
            };

            const onError = (err) => {
                this.pendingCreates--;
                socket.destroy();
                reject(err);
            };

            socket.once('connect', onConnect);
            socket.once('error', onError);
        });
    }

    isEntryAlive(entry) {
        const s = entry.socket;
        return entry.healthy && !s.destroyed && s.writable && !s.readableEnded;
    }

    async acquire() {
        if (this.closed) throw new Error('POOL_CLOSED');

        // 1. LIFO pop from idle stack; scrub any dead/half-closed sockets discovered on checkout
        while (this.idle.length > 0) {
            const entry = this.idle.pop();
            if (this.isEntryAlive(entry)) {
                this.metrics.poolHits++;
                this.inUse.add(entry);
                return this.wrapLease(entry);
            }
            this.metrics.deadEvicted++;
            entry.socket.destroy();
        }

        // 2. Dial a fresh socket if below strict maxConnections (including pending dials)
        if (this.totalConnections < this.maxConnections) {
            this.metrics.poolMisses++;
            const entry = await this.createRawConnection();
            this.inUse.add(entry);
            return this.wrapLease(entry);
        }

        // 3. Enforce bounded queue backpressure
        if (this.waitQueue.length >= this.maxQueueSize) {
            this.metrics.queueRejected++;
            throw new Error('POOL_QUEUE_FULL');
        }

        this.metrics.poolMisses++;
        return new Promise((resolve, reject) => {
            const waiter = {
                resolve,
                reject,
                timer: setTimeout(() => {
                    const idx = this.waitQueue.indexOf(waiter);
                    if (idx !== -1) this.waitQueue.splice(idx, 1);
                    this.metrics.acquireTimeouts++;
                    reject(new Error('ACQUIRE_TIMEOUT'));
                }, this.acquireTimeoutMs)
            };
            this.waitQueue.push(waiter);
        });
    }

    wrapLease(entry) {
        let released = false;
        return {
            id: entry.id,
            socket: entry.socket,
            release: (destroySocket = false) => {
                if (released) return;
                released = true;
                this.releaseEntry(entry, destroySocket);
            }
        };
    }

    releaseEntry(entry, destroySocket = false) {
        this.inUse.delete(entry);

        if (destroySocket || this.closed || !this.isEntryAlive(entry)) {
            if (!this.isEntryAlive(entry)) this.metrics.deadEvicted++;
            entry.socket.destroy();

            if (!this.closed && this.waitQueue.length > 0 && this.totalConnections < this.maxConnections) {
                const waiter = this.waitQueue.shift();
                clearTimeout(waiter.timer);
                this.createRawConnection()
                    .then((fresh) => {
                        this.inUse.add(fresh);
                        waiter.resolve(this.wrapLease(fresh));
                    })
                    .catch(waiter.reject);
            }
            return;
        }

        if (this.waitQueue.length > 0) {
            const waiter = this.waitQueue.shift();
            clearTimeout(waiter.timer);
            this.inUse.add(entry);
            waiter.resolve(this.wrapLease(entry));
            return;
        }

        entry.lastUsedAt = Date.now();
        this.idle.push(entry);
    }

    evictIdleConnections() {
        const now = Date.now();
        while (this.idle.length > this.minIdle) {
            const oldest = this.idle[0];
            if (!this.isEntryAlive(oldest)) {
                this.idle.shift();
                oldest.socket.destroy();
                this.metrics.deadEvicted++;
            } else if (now - oldest.lastUsedAt >= this.idleTimeoutMs) {
                this.idle.shift();
                oldest.socket.destroy();
                this.metrics.idleEvicted++;
            } else {
                break;
            }
        }
    }

    getSnapshot(phaseLabel) {
        const totalRequests = this.metrics.poolHits + this.metrics.poolMisses;
        const hitRate = totalRequests === 0 ? '0.0%' : `${((this.metrics.poolHits / totalRequests) * 100).toFixed(1)}%`;
        return {
            Phase: phaseLabel,
            ActiveInUse: this.inUse.size,
            IdleWarm: this.idle.length,
            TotalDialed: this.metrics.totalCreated,
            PoolHitRate: hitRate,
            DeadScrubbed: this.metrics.deadEvicted,
            IdleEvicted: this.metrics.idleEvicted,
            QueueRejected: this.metrics.queueRejected
        };
    }

    async close() {
        this.closed = true;
        clearInterval(this.reapTimer);
        for (const waiter of this.waitQueue.splice(0)) {
            clearTimeout(waiter.timer);
            waiter.reject(new Error('POOL_CLOSED'));
        }
        for (const entry of this.idle.splice(0)) {
            entry.socket.destroy();
        }
        for (const entry of this.inUse) {
            entry.socket.destroy();
        }
        this.inUse.clear();
    }
}

function queryOverPool(pool, queryText, holdMs = 15) {
    return pool.acquire().then(
        (lease) =>
            new Promise((resolve, reject) => {
                const onData = (chunk) => {
                    lease.socket.off('error', onErr);
                    lease.release(false);
                    resolve({ connId: lease.id, reply: chunk.toString('utf8').trim() });
                };
                const onErr = (err) => {
                    lease.socket.off('data', onData);
                    lease.release(true);
                    reject(err);
                };
                lease.socket.once('data', onData);
                lease.socket.once('error', onErr);
                lease.socket.write(`${queryText}|${holdMs}`);
            })
    );
}

if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 6: Running Production TCP Connection Pool & Backpressure Benchmark...\n");

        const serverSockets = new Set();
        const upstreamServer = net.createServer((sock) => {
            serverSockets.add(sock);
            sock.on('close', () => serverSockets.delete(sock));
            sock.on('data', (chunk) => {
                const [cmd, delayStr] = chunk.toString('utf8').split('|');
                setTimeout(() => {
                    if (!sock.destroyed) sock.write(`ACK:${cmd}`);
                }, Number(delayStr) || 5);
            });
        });

        const port = await new Promise((res) => {
            upstreamServer.listen(0, '127.0.0.1', () => res(upstreamServer.address().port));
        });

        const pool = new TCPConnectionPool({
            port,
            minIdle: 1,
            maxConnections: 3,
            maxQueueSize: 4,
            idleTimeoutMs: 140,
            acquireTimeoutMs: 300,
            reapIntervalMs: 40
        });

        const snapshots = [];

        // Phase 1: Burst of 10 concurrent requests against maxConnections=3 + maxQueueSize=4 (7 fit, 3 shed)
        const burstResults = await Promise.allSettled(
            Array.from({ length: 10 }, (_, i) => queryOverPool(pool, `REQ_${i}`, 25))
        );
        const succeededBurst = burstResults.filter((r) => r.status === 'fulfilled').length;
        const shedBurst = burstResults.filter((r) => r.status === 'rejected').length;
        snapshots.push(pool.getSnapshot(`1. Burst (${succeededBurst} OK / ${shedBurst} Shed)`));

        // Phase 2: Sequential wave reusing the 3 warm pooled connections (0 new dials)
        for (let i = 0; i < 6; i++) {
            await queryOverPool(pool, `WARM_${i}`, 5);
        }
        snapshots.push(pool.getSnapshot('2. Warm Reuse (6 Calls)'));

        // Phase 3: Server forcibly resets 1 active idle socket at the top of the LIFO stack -> scrubbed & re-dialed
        const topIdleSocket = pool.idle[pool.idle.length - 1]?.socket;
        for (const s of serverSockets) {
            if (s.remotePort === topIdleSocket?.localPort) {
                s.destroy();
                break;
            }
        }
        await new Promise((r) => setTimeout(r, 20));
        await queryOverPool(pool, 'POST_RST_PROBE', 5);
        snapshots.push(pool.getSnapshot('3. Server RST Self-Heal'));

        // Phase 4: Wait past idleTimeoutMs -> background reaper shrinks pool down to minIdle=1
        await new Promise((r) => setTimeout(r, 220));
        snapshots.push(pool.getSnapshot('4. Idle TTL Eviction'));

        console.log("TCP Connection Pool Lifecycle, Backpressure & Self-Healing Telemetry:");
        console.table(snapshots);

        console.log(`\nSummary: Burst handled ${succeededBurst}/10 requests within bounded capacity (maxConnections=3, maxQueue=4), reused warm sockets without re-handshaking, auto-healed a server-side RST, and reaped excess idle sockets down to minIdle=1!`);

        await pool.close();
        for (const s of serverSockets) s.destroy();
        upstreamServer.close();
    })();
}

module.exports = TCPConnectionPool;
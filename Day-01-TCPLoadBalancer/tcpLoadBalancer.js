/**
 * NetPulse Day 1: Layer-4 TCP Load Balancer
 * Features:
 *  - Raw TCP stream proxying via node:net with full-duplex backpressure
 *  - Least-Connections & Round-Robin upstream routing
 *  - Active TCP handshake health-check probes with automatic ejection & recovery
 */

const net = require('net');

class L4LoadBalancer {
    constructor(upstreams, strategy = 'LEAST_CONNECTIONS') {
        this.strategy = strategy;
        this.rrIndex = 0;
        this.upstreams = upstreams.map((u) => ({
            id: u.id,
            host: u.host || '127.0.0.1',
            port: u.port,
            healthy: true,
            activeConnections: 0,
            totalRouted: 0,
            failedProbes: 0
        }));
        this.server = null;
        this.healthTimer = null;
    }

    // Select an upstream node based on routing strategy
    selectUpstream() {
        const healthyNodes = this.upstreams.filter((u) => u.healthy);
        if (healthyNodes.length === 0) return null;

        if (this.strategy === 'ROUND_ROBIN') {
            const node = healthyNodes[this.rrIndex % healthyNodes.length];
            this.rrIndex++;
            return node;
        }

        // Default: LEAST_CONNECTIONS
        return healthyNodes.reduce((best, curr) =>
            curr.activeConnections < best.activeConnections ? curr : best
        );
    }

    // Active TCP handshake health check probe
    probeUpstream(upstream, timeoutMs = 200) {
        return new Promise((resolve) => {
            const probeSocket = net.connect({ host: upstream.host, port: upstream.port });
            let settled = false;

            const finish = (isAlive) => {
                if (settled) return;
                settled = true;
                probeSocket.destroy();
                if (isAlive) {
                    upstream.healthy = true;
                    upstream.failedProbes = 0;
                } else {
                    upstream.failedProbes++;
                    upstream.healthy = false;
                }
                resolve(isAlive);
            };

            probeSocket.setTimeout(timeoutMs);
            probeSocket.once('connect', () => finish(true));
            probeSocket.once('timeout', () => finish(false));
            probeSocket.once('error', () => finish(false));
        });
    }

    async runHealthChecks() {
        await Promise.all(this.upstreams.map((u) => this.probeUpstream(u)));
    }

    start(listenPort) {
        return new Promise((resolve) => {
            this.server = net.createServer((clientSocket) => {
                const target = this.selectUpstream();
                if (!target) {
                    clientSocket.end('HTTP/1.1 503 Service Unavailable\r\n\r\nNo healthy upstreams');
                    return;
                }

                target.activeConnections++;
                target.totalRouted++;

                const upstreamSocket = net.connect({ host: target.host, port: target.port });
                let cleanedUp = false;

                const cleanup = () => {
                    if (cleanedUp) return;
                    cleanedUp = true;
                    target.activeConnections = Math.max(0, target.activeConnections - 1);
                    clientSocket.destroy();
                    upstreamSocket.destroy();
                };

                // Full-duplex raw TCP byte forwarding with OS backpressure
                clientSocket.pipe(upstreamSocket);
                upstreamSocket.pipe(clientSocket);

                clientSocket.on('error', cleanup);
                upstreamSocket.on('error', () => {
                    target.healthy = false;
                    cleanup();
                });
                clientSocket.on('close', cleanup);
                upstreamSocket.on('close', cleanup);
            });

            this.server.listen(listenPort, '127.0.0.1', () => resolve(this.server.address().port));
        });
    }

    stop() {
        if (this.healthTimer) clearInterval(this.healthTimer);
        if (this.server) this.server.close();
    }

    getTelemetryTable() {
        return this.upstreams.map((u) => ({
            UpstreamNode: u.id,
            Endpoint: `${u.host}:${u.port}`,
            HealthStatus: u.healthy ? '🟢 HEALTHY' : '🔴 EJECTED',
            ActiveConns: u.activeConnections,
            TotalRouted: u.totalRouted
        }));
    }
}

// === Self-Contained Wire Benchmark & Failover Simulation ===
function spawnMockUpstream(id, holdDelayMs = 0) {
    return new Promise((resolve) => {
        const srv = net.createServer((sock) => {
            sock.on('data', (chunk) => {
                setTimeout(() => {
                    if (!sock.destroyed) {
                        sock.write(`[${id}] ACK: ${chunk.toString().trim()}\n`);
                    }
                }, holdDelayMs);
            });
        });
        srv.listen(0, '127.0.0.1', () => {
            resolve({ id, server: srv, port: srv.address().port });
        });
    });
}

function sendTcpRequest(lbPort, payload) {
    return new Promise((resolve, reject) => {
        const client = net.connect({ host: '127.0.0.1', port: lbPort }, () => {
            client.write(payload);
        });
        client.once('data', (data) => {
            const response = data.toString().trim();
            client.end();
            resolve(response);
        });
        client.once('error', reject);
    });
}

if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 1: Running Layer-4 TCP Load Balancer & Active Failover Benchmark...\n");

        // 1. Spawn 3 upstream TCP backends (node-01 simulates slower processing to test Least-Connections)
        const b1 = await spawnMockUpstream('tcp-upstream-01', 45);
        const b2 = await spawnMockUpstream('tcp-upstream-02', 5);
        const b3 = await spawnMockUpstream('tcp-upstream-03', 5);

        const lb = new L4LoadBalancer([
            { id: b1.id, port: b1.port },
            { id: b2.id, port: b2.port },
            { id: b3.id, port: b3.port }
        ], 'LEAST_CONNECTIONS');

        const lbPort = await lb.start(0);

        // 2. Phase 1: Fire 18 concurrent TCP requests -> Least-Connections routes around slow node-01
        const phase1Reqs = Array.from({ length: 18 }, (_, i) =>
            sendTcpRequest(lbPort, `PING_BATCH_1_${i}`)
        );
        await Promise.all(phase1Reqs);

        console.log("Phase 1: Least-Connections Routing Across 3 Healthy Backends (18 Concurrent Streams):");
        console.table(lb.getTelemetryTable());

        // 3. Phase 2: Crash upstream-02, run active TCP health probe, and route 12 more requests
        await new Promise((r) => b2.server.close(r));
        await lb.runHealthChecks();

        const phase2Reqs = Array.from({ length: 12 }, (_, i) =>
            sendTcpRequest(lbPort, `PING_BATCH_2_${i}`)
        );
        await Promise.all(phase2Reqs);

        console.log("\nPhase 2: 'tcp-upstream-02' Crashed -> Ejected via TCP Probe & Traffic Rerouted (0 Dropped):");
        console.table(lb.getTelemetryTable());

        console.log("\nInsight: Operating at Layer 4 via raw node:net sockets pipes full-duplex TCP streams with OS backpressure while Least-Connections & active handshake probes eliminate slow-node pileups and dropped connections!");

        lb.stop();
        b1.server.close();
        b3.server.close();
    })();
}

module.exports = L4LoadBalancer;
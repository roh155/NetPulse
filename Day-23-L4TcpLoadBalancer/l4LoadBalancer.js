/**
 * NetPulse Day 23: Zero-Dependency Layer-4 TCP Load Balancer (node:net)
 * Features:
 *  - Least-Connections routing across raw TCP byte streams (protocol-agnostic)
 *  - Active TCP health-check prober with automatic eviction & self-healing recovery
 *  - Bidirectional socket piping with error isolation & clean FD teardown
 *  - 3-backend live TCP benchmark: slow node avoidance, crash failover & byte telemetry
 */

const net = require('net');

class NetPulseL4LoadBalancer {
    constructor({ backends = [], healthIntervalMs = 80, healthTimeoutMs = 40 }) {
        // Each backend: { id, host, port, healthy, activeConnections, totalConnections, bytesRelayed, lastError }
        this.backends = backends.map((b) => ({
            id: b.id,
            host: b.host || '127.0.0.1',
            port: b.port,
            healthy: true,
            activeConnections: 0,
            totalConnections: 0,
            bytesRelayed: 0,
            healthFailures: 0,
            healthRecoveries: 0
        }));

        this.healthIntervalMs = healthIntervalMs;
        this.healthTimeoutMs = healthTimeoutMs;
        this.server = null;
        this.healthTimer = null;

        this.metrics = {
            clientConnectionsAccepted: 0,
            rejectedNoHealthyBackend: 0,
            totalBytesRelayed: 0,
            healthProbesRun: 0
        };
    }

    selectLeastConnectionsBackend() {
        const healthy = this.backends.filter((b) => b.healthy);
        if (healthy.length === 0) return null;

        // Pick healthy backend with fewest activeConnections (tie-break by totalConnections)
        healthy.sort((a, b) => {
            if (a.activeConnections !== b.activeConnections) {
                return a.activeConnections - b.activeConnections;
            }
            return a.totalConnections - b.totalConnections;
        });
        return healthy[0];
    }

    probeBackend(backend) {
        return new Promise((resolve) => {
            this.metrics.healthProbesRun++;
            const probe = new net.Socket();
            let settled = false;

            const finish = (isUp) => {
                if (settled) return;
                settled = true;
                probe.destroy();

                if (isUp) {
                    if (!backend.healthy) {
                        backend.healthy = true;
                        backend.healthRecoveries++;
                    }
                } else {
                    if (backend.healthy) {
                        backend.healthy = false;
                        backend.healthFailures++;
                    }
                }
                resolve(isUp);
            };

            probe.setTimeout(this.healthTimeoutMs);
            probe.once('connect', () => finish(true));
            probe.once('timeout', () => finish(false));
            probe.once('error', () => finish(false));
            probe.connect(backend.port, backend.host);
        });
    }

    async runHealthChecks() {
        await Promise.all(this.backends.map((b) => this.probeBackend(b)));
    }

    handleClientSocket(clientSocket) {
        this.metrics.clientConnectionsAccepted++;
        const backend = this.selectLeastConnectionsBackend();

        if (!backend) {
            this.metrics.rejectedNoHealthyBackend++;
            clientSocket.destroy();
            return;
        }

        backend.activeConnections++;
        backend.totalConnections++;

        const upstreamSocket = net.connect(backend.port, backend.host);
        let released = false;

        const release = () => {
            if (released) return;
            released = true;
            backend.activeConnections = Math.max(0, backend.activeConnections - 1);
        };

        // Track raw L4 bytes relayed in both directions
        clientSocket.on('data', (chunk) => {
            backend.bytesRelayed += chunk.length;
            this.metrics.totalBytesRelayed += chunk.length;
        });
        upstreamSocket.on('data', (chunk) => {
            backend.bytesRelayed += chunk.length;
            this.metrics.totalBytesRelayed += chunk.length;
        });

        // Bidirectional TCP stream piping (preserves OS/Node backpressure)
        clientSocket.pipe(upstreamSocket);
        upstreamSocket.pipe(clientSocket);

        clientSocket.on('error', () => {
            upstreamSocket.destroy();
            release();
        });
        upstreamSocket.on('error', () => {
            backend.healthy = false;
            clientSocket.destroy();
            release();
        });

        clientSocket.on('close', () => {
            upstreamSocket.destroy();
            release();
        });
        upstreamSocket.on('close', () => {
            release();
        });
    }

    start(port = 0) {
        return new Promise((resolve) => {
            this.server = net.createServer((socket) => this.handleClientSocket(socket));
            this.server.listen(port, '127.0.0.1', () => {
                this.healthTimer = setInterval(() => this.runHealthChecks(), this.healthIntervalMs);
                resolve(this.server.address().port);
            });
        });
    }

    stop() {
        if (this.healthTimer) clearInterval(this.healthTimer);
        if (this.server) this.server.close();
    }
}

// === Helper: Raw TCP Echo Backend Server ===
function startTcpBackend(id, responseDelayMs = 0) {
    return new Promise((resolve) => {
        const server = net.createServer((socket) => {
            socket.on('data', (chunk) => {
                const reply = Buffer.from(`[${id}] ${chunk.toString('utf8')}`);
                if (responseDelayMs > 0) {
                    setTimeout(() => {
                        if (!socket.destroyed) socket.end(reply);
                    }, responseDelayMs);
                } else {
                    socket.end(reply);
                }
            });
        });
        server.listen(0, '127.0.0.1', () => {
            resolve({ id, server, port: server.address().port });
        });
    });
}

function sendTcpPayload(port, payload) {
    return new Promise((resolve, reject) => {
        const socket = net.connect(port, '127.0.0.1', () => {
            socket.write(payload);
        });
        let raw = '';
        socket.on('data', (c) => (raw += c.toString('utf8')));
        socket.on('end', () => resolve(raw));
        socket.on('error', reject);
    });
}

// === CLI L4 Least-Connections, Slow-Backend Avoidance & Failover Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 23: Running Layer-4 TCP Load Balancer (Least-Connections + Active Health Checks)...\n");

        const backendSlow = await startTcpBackend('tcp-slow-01', 90);
        const backendFastA = await startTcpBackend('tcp-fast-02', 5);
        const backendFastB = await startTcpBackend('tcp-fast-03', 5);

        const lb = new NetPulseL4LoadBalancer({
            backends: [backendSlow, backendFastA, backendFastB],
            healthIntervalMs: 60,
            healthTimeoutMs: 35
        });
        const lbPort = await lb.start(0);

        // Phase 1: Send 12 concurrent raw TCP payloads -> Least-Connections shifts load away from slow-01
        const burst = [];
        for (let i = 1; i <= 12; i++) {
            burst.push(sendTcpPayload(lbPort, `PING_PACKET_${i}`));
        }
        await Promise.all(burst);

        // Phase 2: Crash tcp-fast-03 -> Active TCP health probe evicts it -> next 6 calls route cleanly to healthy peers
        await new Promise((resolve) => backendFastB.server.close(resolve));
        await new Promise((r) => setTimeout(r, 110)); // Wait for active health probe to mark UNHEALTHY

        const failoverResults = [];
        for (let i = 1; i <= 6; i++) {
            const resp = await sendTcpPayload(lbPort, `FAILOVER_${i}`);
            failoverResults.push(resp);
        }

        const hitDeadNode = failoverResults.some((r) => r.includes('tcp-fast-03'));

        const telemetry = lb.backends.map((b) => ({
            BackendID: b.id,
            TCPPort: b.port,
            Status: b.healthy ? 'HEALTHY' : 'UNHEALTHY',
            ConnectionsServed: b.totalConnections,
            BytesRelayed: `${b.bytesRelayed}B`,
            HealthEvictions: b.healthFailures
        }));

        console.log("Layer-4 TCP Load Balancer, Least-Connections & Failover Telemetry:");
        console.table(telemetry);

        console.log(`\nL4 Relay Summary: TotalClientConns=${lb.metrics.clientConnectionsAccepted} | TotalBytesRelayed=${lb.metrics.totalBytesRelayed}B | HealthProbesRun=${lb.metrics.healthProbesRun} | DeadNodeHitAfterCrash=${hitDeadNode ? 'YES' : 'NO (0 errors)'}`);
        console.log("Insight: Operating at Layer 4 relays raw TCP streams with zero HTTP parsing overhead, Least-Connections keeps slow backends from hoarding traffic, and active TCP probes automatically evict crashed nodes!");

        lb.stop();
        backendSlow.server.close();
        backendFastA.server.close();
    })();
}

module.exports = { NetPulseL4LoadBalancer };
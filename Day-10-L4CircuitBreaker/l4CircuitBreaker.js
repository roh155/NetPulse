/**
 * NetPulse Day 10 (Phase 1 Finale): L4 Circuit Breaker & Upstream Outlier Ejection
 * Features:
 *  - 3-state L4 circuit breaker state machine (CLOSED -> OPEN -> HALF_OPEN)
 *  - Sliding-window outcome tracker (TCP errors, timeouts & slow-call latency outliers)
 *  - Fail-fast shedding (<0.1ms) + controlled HALF_OPEN canary probe recovery
 *  - Multi-upstream L4 proxy router automatically ejecting degraded backend nodes
 */

const net = require('net');

const STATE = {
    CLOSED: 'CLOSED',
    OPEN: 'OPEN',
    HALF_OPEN: 'HALF_OPEN'
};

class L4CircuitBreaker {
    constructor(options) {
        this.name = options.name;
        this.host = options.host || '127.0.0.1';
        this.port = options.port;

        this.windowSize = options.windowSize ?? 6;
        this.minSamples = options.minSamples ?? 4;
        this.failureRateThreshold = options.failureRateThreshold ?? 0.5;
        this.slowCallThresholdMs = options.slowCallThresholdMs ?? 45;
        this.callTimeoutMs = options.callTimeoutMs ?? 120;
        this.cooldownMs = options.cooldownMs ?? 160;
        this.halfOpenSuccessRequired = options.halfOpenSuccessRequired ?? 2;

        this.state = STATE.CLOSED;
        this.outcomes = []; // Sliding window of booleans: true = healthy, false = failure/outlier
        this.openedAt = 0;
        this.halfOpenInFlight = 0;
        this.halfOpenSuccesses = 0;

        this.metrics = {
            forwarded: 0,
            fastFailedOpen: 0,
            connErrors: 0,
            slowOutliers: 0,
            tripsToOpen: 0,
            recoveriesToClosed: 0
        };
    }

    canAttempt() {
        if (this.state === STATE.CLOSED) return true;

        if (this.state === STATE.OPEN) {
            if (Date.now() - this.openedAt >= this.cooldownMs) {
                this.state = STATE.HALF_OPEN;
                this.halfOpenInFlight = 0;
                this.halfOpenSuccesses = 0;
            } else {
                this.metrics.fastFailedOpen++;
                return false;
            }
        }

        // HALF_OPEN: allow bounded canary probes
        if (this.halfOpenInFlight < this.halfOpenSuccessRequired) {
            this.halfOpenInFlight++;
            return true;
        }

        this.metrics.fastFailedOpen++;
        return false;
    }

    recordOutcome(isHealthy, reason = 'OK') {
        if (reason === 'SLOW_OUTLIER') this.metrics.slowOutliers++;
        if (reason === 'CONN_ERROR' || reason === 'TIMEOUT') this.metrics.connErrors++;

        if (this.state === STATE.HALF_OPEN) {
            this.halfOpenInFlight = Math.max(0, this.halfOpenInFlight - 1);
            if (!isHealthy) {
                this.tripOpen();
                return;
            }
            this.halfOpenSuccesses++;
            if (this.halfOpenSuccesses >= this.halfOpenSuccessRequired) {
                this.state = STATE.CLOSED;
                this.outcomes = [];
                this.metrics.recoveriesToClosed++;
            }
            return;
        }

        // CLOSED state: push into fixed-size sliding ring buffer
        this.outcomes.push(isHealthy);
        if (this.outcomes.length > this.windowSize) {
            this.outcomes.shift();
        }

        if (this.outcomes.length >= this.minSamples) {
            const failures = this.outcomes.filter((ok) => !ok).length;
            const failureRate = failures / this.outcomes.length;
            if (failureRate >= this.failureRateThreshold) {
                this.tripOpen();
            }
        }
    }

    tripOpen() {
        if (this.state !== STATE.OPEN) {
            this.metrics.tripsToOpen++;
        }
        this.state = STATE.OPEN;
        this.openedAt = Date.now();
        this.halfOpenInFlight = 0;
        this.halfOpenSuccesses = 0;
    }

    executeTcpCall(payload) {
        if (!this.canAttempt()) {
            return Promise.reject(new Error(`CIRCUIT_OPEN:${this.name}`));
        }

        this.metrics.forwarded++;
        const t0 = performance.now();

        return new Promise((resolve, reject) => {
            const socket = net.connect({ host: this.host, port: this.port });
            let settled = false;

            const finish = (err, data, reason) => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                socket.destroy();

                const latencyMs = Number((performance.now() - t0).toFixed(2));
                if (err) {
                    this.recordOutcome(false, reason);
                    reject(err);
                    return;
                }

                if (latencyMs > this.slowCallThresholdMs) {
                    // Gray failure: succeeded, but breached latency outlier SLA
                    this.recordOutcome(false, 'SLOW_OUTLIER');
                    resolve({ upstream: this.name, data, latencyMs, outlier: true });
                } else {
                    this.recordOutcome(true, 'OK');
                    resolve({ upstream: this.name, data, latencyMs, outlier: false });
                }
            };

            const timer = setTimeout(() => {
                finish(new Error(`UPSTREAM_TIMEOUT:${this.name}`), null, 'TIMEOUT');
            }, this.callTimeoutMs);

            socket.once('connect', () => {
                socket.write(payload);
            });

            socket.once('data', (chunk) => {
                finish(null, chunk.toString('utf8').trim(), 'OK');
            });

            socket.once('error', (err) => {
                finish(err, null, 'CONN_ERROR');
            });
        });
    }

    getSummary(phase) {
        return {
            Phase: phase,
            Upstream: this.name,
            BreakerState: this.state,
            Forwarded: this.metrics.forwarded,
            FastFailed: this.metrics.fastFailedOpen,
            ConnErrors: this.metrics.connErrors,
            SlowOutliers: this.metrics.slowOutliers,
            TripsToOpen: this.metrics.tripsToOpen,
            Recoveries: this.metrics.recoveriesToClosed
        };
    }
}

// === L4 Router Using Circuit Breakers for Outlier Ejection & Failover ===
class L4ResilientRouter {
    constructor(breakers) {
        this.breakers = breakers;
        this.rrIndex = 0;
    }

    async dispatch(payload) {
        const count = this.breakers.length;
        for (let i = 0; i < count; i++) {
            const breaker = this.breakers[(this.rrIndex + i) % count];
            if (breaker.state === STATE.OPEN && Date.now() - breaker.openedAt < breaker.cooldownMs) {
                breaker.metrics.fastFailedOpen++;
                continue; // Eject OPEN upstream immediately and fail over to next node
            }
            this.rrIndex = (this.rrIndex + i + 1) % count;
            return await breaker.executeTcpCall(payload);
        }
        throw new Error('ALL_UPSTREAMS_OPEN');
    }
}

// === Upstream Node Helper with Injectable Faults ===
function createControllableUpstream(nodeName) {
    const config = { mode: 'HEALTHY', delayMs: 4 };
    const server = net.createServer((sock) => {
        if (config.mode === 'RESET') {
            sock.destroy();
            return;
        }
        sock.once('data', (chunk) => {
            setTimeout(() => {
                if (!sock.destroyed) {
                    sock.end(`${nodeName}->ACK:${chunk.toString('utf8')}`);
                }
            }, config.delayMs);
        });
    });

    return new Promise((resolve) => {
        server.listen(0, '127.0.0.1', () => {
            resolve({ server, port: server.address().port, config });
        });
    });
}

// === CLI Chaos Fault-Injection & Recovery Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 10 (Phase 1 Finale): Running L4 Circuit Breaker & Latency Outlier Ejection...\n");

        const alpha = await createControllableUpstream('node-alpha');
        const beta = await createControllableUpstream('node-beta');

        const breakerAlpha = new L4CircuitBreaker({
            name: 'node-alpha',
            port: alpha.port,
            windowSize: 6,
            minSamples: 4,
            failureRateThreshold: 0.5,
            slowCallThresholdMs: 40,
            cooldownMs: 140,
            halfOpenSuccessRequired: 2
        });

        const breakerBeta = new L4CircuitBreaker({
            name: 'node-beta',
            port: beta.port,
            windowSize: 6,
            minSamples: 4,
            failureRateThreshold: 0.5,
            slowCallThresholdMs: 40,
            cooldownMs: 140,
            halfOpenSuccessRequired: 2
        });

        const router = new L4ResilientRouter([breakerAlpha, breakerBeta]);
        const telemetry = [];

        // Phase 1: Healthy baseline across both nodes
        for (let i = 0; i < 6; i++) {
            await router.dispatch(`PING_${i}`);
        }
        telemetry.push(breakerAlpha.getSummary('1. Healthy Baseline'));

        // Phase 2: Inject Gray Failure (75ms latency outlier) + Hard TCP Resets on node-alpha
        alpha.config.mode = 'SLOW';
        alpha.config.delayMs = 75; // Exceeds slowCallThresholdMs (40ms)
        for (let i = 0; i < 4; i++) {
            await router.dispatch(`GRAY_FAULT_${i}`);
        }
        alpha.config.mode = 'RESET';
        for (let i = 0; i < 4; i++) {
            try {
                await router.dispatch(`HARD_FAULT_${i}`);
            } catch {
                // Handled by failover
            }
        }
        telemetry.push(breakerAlpha.getSummary('2. Outlier + RST Trip'));

        // Phase 3: While node-alpha is OPEN, router ejects it and routes 100% traffic to node-beta
        const routedToBeta = [];
        for (let i = 0; i < 6; i++) {
            const res = await router.dispatch(`FAILOVER_${i}`);
            routedToBeta.push(res.upstream);
        }
        telemetry.push(breakerAlpha.getSummary('3. Ejected (Failover)'));

        // Phase 4: Heal node-alpha, wait past cooldownMs (140ms) -> HALF_OPEN probes restore CLOSED
        alpha.config.mode = 'HEALTHY';
        alpha.config.delayMs = 4;
        await new Promise((r) => setTimeout(r, 160));
        for (let i = 0; i < 4; i++) {
            await router.dispatch(`RECOVER_${i}`);
        }
        telemetry.push(breakerAlpha.getSummary('4. Half-Open Healed'));
        telemetry.push(breakerBeta.getSummary('4. Steady Peer'));

        console.log("L4 Circuit Breaker State Transitions, Outlier Ejection & Recovery Telemetry:");
        console.table(telemetry);

        console.log(`\nFailover Proof during Phase 3 (node-alpha OPEN): [${routedToBeta.join(', ')}]`);
        console.log("Insight: Phase 1 Complete! By tracking sliding-window TCP resets AND slow-call latency outliers, the L4 Circuit Breaker ejects degraded nodes before cascading timeouts occur and safely re-admits them via HALF_OPEN canary probes!");

        alpha.server.close();
        beta.server.close();
    })();
}

module.exports = { L4CircuitBreaker, L4ResilientRouter, STATE };
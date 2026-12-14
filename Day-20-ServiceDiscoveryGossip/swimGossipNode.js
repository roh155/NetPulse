/**
 * NetPulse Day 20: Zero-Dependency Distributed Service Discovery & SWIM Gossip Protocol (node:dgram)
 * Features:
 *  - UDP SWIM Failure Detector: direct PING -> ACK with indirect PING-REQ relay fallback
 *  - Infection-style piggybacked gossip dissemination (ALIVE, SUSPECT, DEAD) in O(log N) rounds
 *  - Lamport-style Incarnation numbers so falsely suspected nodes refute rumors & self-heal
 *  - 5-node live UDP cluster benchmark: single-seed discovery, crash convergence & suspicion refutation
 */

const dgram = require('dgram');
const crypto = require('crypto');

const STATE_PRIORITY = {
    ALIVE: 1,
    SUSPECT: 2,
    DEAD: 3
};

class SwimGossipNode {
    constructor({ id, role, protocolPeriodMs = 80, directTimeoutMs = 35, suspectTimeoutMs = 180, indirectK = 2 }) {
        this.id = id;
        this.role = role;
        this.protocolPeriodMs = protocolPeriodMs;
        this.directTimeoutMs = directTimeoutMs;
        this.suspectTimeoutMs = suspectTimeoutMs;
        this.indirectK = indirectK;

        this.socket = dgram.createSocket('udp4');
        this.port = 0;
        this.incarnation = 0;
        this.stopped = false;

        // memberId -> { id, role, address, port, state, incarnation, updatedAt }
        this.members = new Map();
        // Gossip dissemination queue: memberId -> { entry, disseminationsLeft }
        this.gossipBuffer = new Map();
        // Pending direct/indirect ping callbacks: reqId -> { timer, onAck }
        this.pendingPings = new Map();
        // Suspect escalation timers: memberId -> Timeout
        this.suspectTimers = new Map();

        this.probeTimer = null;
        this.probeCursor = 0;

        this.metrics = {
            pingsSent: 0,
            acksSent: 0,
            indirectPingReqsSent: 0,
            gossipUpdatesPiggybacked: 0,
            suspicionsRefuted: 0
        };
    }

    start(port = 0) {
        return new Promise((resolve) => {
            this.socket.on('message', (msg, rinfo) => this.handleDatagram(msg, rinfo));
            this.socket.bind(port, '127.0.0.1', () => {
                this.port = this.socket.address().port;
                const selfEntry = {
                    id: this.id,
                    role: this.role,
                    address: '127.0.0.1',
                    port: this.port,
                    state: 'ALIVE',
                    incarnation: this.incarnation
                };
                this.members.set(this.id, selfEntry);
                this.enqueueGossip(selfEntry);

                this.probeTimer = setInterval(() => this.runProtocolTick(), this.protocolPeriodMs);
                resolve(this.port);
            });
        });
    }

    joinSeed(seedPort) {
        const selfEntry = this.members.get(this.id);
        this.sendPacket(seedPort, {
            type: 'PING',
            reqId: crypto.randomBytes(4).toString('hex'),
            from: this.id,
            gossip: [selfEntry]
        });
    }

    enqueueGossip(entry, fanoutCount = 4) {
        this.gossipBuffer.set(entry.id, {
            entry: { ...entry },
            disseminationsLeft: fanoutCount
        });
    }

    collectPiggybackGossip(maxItems = 5) {
        const batch = [];
        for (const [memberId, item] of this.gossipBuffer.entries()) {
            batch.push(item.entry);
            item.disseminationsLeft--;
            this.metrics.gossipUpdatesPiggybacked++;
            if (item.disseminationsLeft <= 0) {
                this.gossipBuffer.delete(memberId);
            }
            if (batch.length >= maxItems) break;
        }
        return batch;
    }

    mergeGossip(gossipList = []) {
        for (const incoming of gossipList) {
            if (!incoming || !incoming.id) continue;

            // Self-refutation rule: if another node gossips that WE are SUSPECT, bump incarnation and broadcast ALIVE!
            if (incoming.id === this.id) {
                if (incoming.state === 'SUSPECT' && incoming.incarnation >= this.incarnation) {
                    this.incarnation = incoming.incarnation + 1;
                    this.metrics.suspicionsRefuted++;
                    const refuted = {
                        id: this.id,
                        role: this.role,
                        address: '127.0.0.1',
                        port: this.port,
                        state: 'ALIVE',
                        incarnation: this.incarnation
                    };
                    this.members.set(this.id, refuted);
                    this.enqueueGossip(refuted, 5);
                }
                continue;
            }

            const existing = this.members.get(incoming.id);
            if (!existing) {
                this.members.set(incoming.id, { ...incoming });
                this.enqueueGossip(incoming);
                if (incoming.state === 'SUSPECT') this.scheduleSuspectToDead(incoming.id, incoming.incarnation);
                continue;
            }

            // Never resurrect a confirmed DEAD node with stale updates unless higher incarnation ALIVE
            const higherIncarnation = incoming.incarnation > existing.incarnation;
            const sameIncarnationHigherSeverity =
                incoming.incarnation === existing.incarnation &&
                STATE_PRIORITY[incoming.state] > STATE_PRIORITY[existing.state];

            if (higherIncarnation || sameIncarnationHigherSeverity) {
                this.members.set(incoming.id, { ...incoming });
                this.enqueueGossip(incoming);

                if (incoming.state === 'ALIVE' && this.suspectTimers.has(incoming.id)) {
                    clearTimeout(this.suspectTimers.get(incoming.id));
                    this.suspectTimers.delete(incoming.id);
                } else if (incoming.state === 'SUSPECT') {
                    this.scheduleSuspectToDead(incoming.id, incoming.incarnation);
                } else if (incoming.state === 'DEAD' && this.suspectTimers.has(incoming.id)) {
                    clearTimeout(this.suspectTimers.get(incoming.id));
                    this.suspectTimers.delete(incoming.id);
                }
            }
        }
    }

    scheduleSuspectToDead(targetId, incarnation) {
        if (this.suspectTimers.has(targetId)) return;
        const timer = setTimeout(() => {
            this.suspectTimers.delete(targetId);
            if (this.stopped) return;
            const current = this.members.get(targetId);
            if (current && current.state === 'SUSPECT' && current.incarnation === incarnation) {
                const deadEntry = { ...current, state: 'DEAD' };
                this.members.set(targetId, deadEntry);
                this.enqueueGossip(deadEntry, 5);
            }
        }, this.suspectTimeoutMs);
        this.suspectTimers.set(targetId, timer);
    }

    markSuspect(target) {
        if (!target || target.id === this.id || target.state === 'DEAD') return;
        if (target.state === 'SUSPECT') return;
        const suspectEntry = { ...target, state: 'SUSPECT' };
        this.members.set(target.id, suspectEntry);
        this.enqueueGossip(suspectEntry, 5);
        this.scheduleSuspectToDead(target.id, suspectEntry.incarnation);
    }

    sendPacket(targetPort, payload) {
        if (this.stopped) return;
        const buf = Buffer.from(JSON.stringify(payload), 'utf8');
        this.socket.send(buf, targetPort, '127.0.0.1');
    }

    handleDatagram(msg, rinfo) {
        if (this.stopped) return;
        let pkt;
        try {
            pkt = JSON.parse(msg.toString('utf8'));
        } catch {
            return;
        }

        if (Array.isArray(pkt.gossip)) {
            this.mergeGossip(pkt.gossip);
        }

        if (pkt.type === 'PING') {
            this.metrics.acksSent++;
            this.sendPacket(rinfo.port, {
                type: 'ACK',
                reqId: pkt.reqId,
                from: this.id,
                gossip: this.collectPiggybackGossip()
            });
        } else if (pkt.type === 'ACK') {
            const pending = this.pendingPings.get(pkt.reqId);
            if (pending) {
                clearTimeout(pending.timer);
                this.pendingPings.delete(pkt.reqId);
                pending.onAck();
            }
        } else if (pkt.type === 'PING-REQ') {
            // Relay probe on behalf of requesting peer
            const relayReqId = `relay-${pkt.reqId}-${this.id}`;
            const timer = setTimeout(() => {
                this.pendingPings.delete(relayReqId);
            }, this.directTimeoutMs);

            this.pendingPings.set(relayReqId, {
                timer,
                onAck: () => {
                    this.sendPacket(pkt.replyPort, {
                        type: 'ACK',
                        reqId: pkt.reqId,
                        from: pkt.targetId,
                        gossip: this.collectPiggybackGossip()
                    });
                }
            });

            this.sendPacket(pkt.targetPort, {
                type: 'PING',
                reqId: relayReqId,
                from: this.id,
                gossip: this.collectPiggybackGossip()
            });
        }
    }

    runProtocolTick() {
        if (this.stopped) return;
        const candidates = [...this.members.values()].filter((m) => m.id !== this.id && m.state !== 'DEAD');
        if (candidates.length === 0) return;

        const target = candidates[this.probeCursor % candidates.length];
        this.probeCursor++;

        const reqId = crypto.randomBytes(4).toString('hex');
        this.metrics.pingsSent++;

        const directTimer = setTimeout(() => {
            this.pendingPings.delete(reqId);
            // Direct PING timed out -> dispatch indirect PING-REQ through up to k healthy helpers
            const helpers = candidates.filter((m) => m.id !== target.id && m.state === 'ALIVE').slice(0, this.indirectK);

            if (helpers.length === 0) {
                this.markSuspect(target);
                return;
            }

            const indirectReqId = `ind-${reqId}`;
            const indirectTimer = setTimeout(() => {
                this.pendingPings.delete(indirectReqId);
                this.markSuspect(this.members.get(target.id));
            }, this.directTimeoutMs);

            this.pendingPings.set(indirectReqId, {
                timer: indirectTimer,
                onAck: () => {}
            });

            for (const helper of helpers) {
                this.metrics.indirectPingReqsSent++;
                this.sendPacket(helper.port, {
                    type: 'PING-REQ',
                    reqId: indirectReqId,
                    targetId: target.id,
                    targetPort: target.port,
                    replyPort: this.port,
                    gossip: this.collectPiggybackGossip()
                });
            }
        }, this.directTimeoutMs);

        this.pendingPings.set(reqId, {
            timer: directTimer,
            onAck: () => {}
        });

        this.sendPacket(target.port, {
            type: 'PING',
            reqId,
            from: this.id,
            gossip: this.collectPiggybackGossip()
        });
    }

    getClusterViewSummary() {
        const alive = [];
        const suspect = [];
        const dead = [];
        for (const m of this.members.values()) {
            if (m.state === 'ALIVE') alive.push(m.id);
            else if (m.state === 'SUSPECT') suspect.push(m.id);
            else if (m.state === 'DEAD') dead.push(m.id);
        }
        return { alive: alive.sort(), suspect: suspect.sort(), dead: dead.sort() };
    }

    stop() {
        this.stopped = true;
        if (this.probeTimer) clearInterval(this.probeTimer);
        for (const t of this.suspectTimers.values()) clearTimeout(t);
        this.suspectTimers.clear();
        for (const p of this.pendingPings.values()) clearTimeout(p.timer);
        this.pendingPings.clear();
        try {
            this.socket.close();
        } catch {}
    }
}

// === CLI 5-Node SWIM Service Discovery, Crash Convergence & Refutation Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 20: Running Distributed Service Discovery & SWIM Gossip Registry (UDP)...\n");

        const specs = [
            { id: 'gateway-01', role: 'edge-proxy' },
            { id: 'auth-01', role: 'zero-trust' },
            { id: 'billing-01', role: 'grpc-core' },
            { id: 'cache-01', role: 'edge-cache' },
            { id: 'worker-01', role: 'stream-worker' }
        ];

        const nodes = specs.map(
            (s) =>
                new SwimGossipNode({
                    id: s.id,
                    role: s.role,
                    protocolPeriodMs: 65,
                    directTimeoutMs: 30,
                    suspectTimeoutMs: 160,
                    indirectK: 2
                })
        );

        for (const n of nodes) {
            await n.start(0);
        }

        // Phase 1: Single-Seed Join — all nodes only contact gateway-01 (nodes[0]); gossip converges all 5!
        const seedPort = nodes[0].port;
        for (let i = 1; i < nodes.length; i++) {
            nodes[i].joinSeed(seedPort);
        }
        await new Promise((r) => setTimeout(r, 320));

        const phase1AllConverged = nodes.every((n) => n.getClusterViewSummary().alive.length === 5);

        // Phase 2: Inject False Suspicion on cache-01 (nodes[3]) -> cache-01 refutes by incrementing incarnation!
        const cacheMember = nodes[0].members.get('cache-01');
        nodes[0].markSuspect(cacheMember);
        await new Promise((r) => setTimeout(r, 260));

        const cacheRefutedCount = nodes[3].metrics.suspicionsRefuted;
        const cacheIncarnation = nodes[3].incarnation;
        const cacheStillAlive = nodes.every((n) => n.getClusterViewSummary().alive.includes('cache-01'));

        // Phase 3: Hard Crash worker-01 (nodes[4]) -> direct PING fails -> indirect PING-REQ fails -> SUSPECT -> DEAD across all 4 survivors
        nodes[4].stop();
        await new Promise((r) => setTimeout(r, 480));

        const survivors = nodes.slice(0, 4);
        const crashConverged = survivors.every(
            (n) =>
                n.getClusterViewSummary().alive.length === 4 &&
                n.getClusterViewSummary().dead.includes('worker-01')
        );

        const telemetry = survivors.map((n) => {
            const view = n.getClusterViewSummary();
            return {
                NodeID: `${n.id} (${n.role})`,
                UDPPort: n.port,
                AlivePeers: `${view.alive.length}/5`,
                DeadPeers: view.dead.join(', ') || 'None',
                PingsSent: n.metrics.pingsSent,
                IndirectProbes: n.metrics.indirectPingReqsSent,
                GossipPiggybacked: n.metrics.gossipUpdatesPiggybacked
            };
        });

        console.log("SWIM Distributed Service Discovery & Gossip Convergence Telemetry:");
        console.table(telemetry);

        const totalGossip = survivors.reduce((acc, n) => acc + n.metrics.gossipUpdatesPiggybacked, 0);
        const totalIndirect = survivors.reduce((acc, n) => acc + n.metrics.indirectPingReqsSent, 0);

        console.log(`\nCluster Convergence Summary: SeedDiscovery=${phase1AllConverged ? '5/5 ALIVE' : 'PARTIAL'} | FalseSuspectRefuted=${cacheStillAlive ? `YES (incarnation=${cacheIncarnation}, refutations=${cacheRefutedCount})` : 'NO'} | CrashConvergence=${crashConverged ? 'worker-01 DEAD on 4/4 survivors' : 'PENDING'} | IndirectProbes=${totalIndirect} | PiggybackedUpdates=${totalGossip}`);
        console.log("Insight: Piggybacking membership deltas onto UDP PING/ACK packets propagates cluster topology in O(log N) rounds with zero broadcast storms, while indirect PING-REQ probes and incarnation numbers prevent false failure detections!");

        for (const n of survivors) n.stop();
    })();
}

module.exports = { SwimGossipNode };
/**
 * NetPulse Day 25: Zero-Dependency Distributed Write-Ahead Log (WAL) & Raft-Style Log Replication
 * Features:
 *  - Append-only WAL persistence (node:fs) with per-entry SHA-256 integrity checksums
 *  - Raft-style AppendEntries RPC (node:http) with prevLogIndex / prevLogTerm log-matching
 *  - Strict majority quorum commit (floor(N/2) + 1) — writes survive minority node failure
 *  - Automatic follower catch-up & deterministic KV state machine convergence after partition
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

function computeEntryChecksum(entry) {
    const payload = `${entry.index}|${entry.term}|${JSON.stringify(entry.command)}`;
    return crypto.createHash('sha256').update(payload).digest('hex').slice(0, 16);
}

// === Primitive 1: Append-Only Checksum-Verified Write-Ahead Log (WAL) ===
class WriteAheadLog {
    constructor(filePath) {
        this.filePath = filePath;
        this.entries = []; // In-memory index of durable log entries (1-based indexing via entries[idx - 1])
        this.loadAndVerify();
    }

    loadAndVerify() {
        if (!fs.existsSync(this.filePath)) {
            fs.writeFileSync(this.filePath, '', 'utf8');
            return;
        }
        const raw = fs.readFileSync(this.filePath, 'utf8');
        const lines = raw.split('\n').filter(Boolean);
        for (const line of lines) {
            const parsed = JSON.parse(line);
            const expected = computeEntryChecksum(parsed);
            if (parsed.checksum !== expected) {
                throw new Error(`WAL_CORRUPTION_DETECTED at index=${parsed.index}`);
            }
            this.entries.push(parsed);
        }
    }

    append(term, command) {
        const index = this.entries.length + 1;
        const entry = { index, term, command };
        entry.checksum = computeEntryChecksum(entry);
        fs.appendFileSync(this.filePath, JSON.stringify(entry) + '\n', 'utf8');
        this.entries.push(entry);
        return entry;
    }

    truncateFrom(index) {
        // Keep entries strictly before `index` (1-based)
        this.entries = this.entries.slice(0, Math.max(0, index - 1));
        const rewritten = this.entries.map((e) => JSON.stringify(e)).join('\n');
        fs.writeFileSync(this.filePath, rewritten ? rewritten + '\n' : '', 'utf8');
    }

    lastIndex() {
        return this.entries.length;
    }

    lastTerm() {
        return this.entries.length > 0 ? this.entries[this.entries.length - 1].term : 0;
    }

    termAt(index) {
        if (index <= 0 || index > this.entries.length) return 0;
        return this.entries[index - 1].term;
    }

    sliceFrom(startIndex) {
        return this.entries.slice(Math.max(0, startIndex - 1));
    }
}

// === Primitive 2: Raft-Style Replicated Node ===
class RaftWalNode {
    constructor({ id, role = 'FOLLOWER', term = 1, walDir }) {
        this.id = id;
        this.role = role; // LEADER | FOLLOWER
        this.currentTerm = term;
        this.commitIndex = 0;
        this.lastApplied = 0;
        this.stateMachine = new Map();

        this.walPath = path.join(walDir, `${id}.wal`);
        this.wal = new WriteAheadLog(this.walPath);

        this.peers = []; // [{ id, port, nextIndex, matchIndex }]
        this.server = null;
        this.port = 0;
        this.offline = false;

        this.metrics = {
            appendEntriesSent: 0,
            appendEntriesAccepted: 0,
            logConflictsResolved: 0,
            quorumCommits: 0
        };
    }

    setPeers(peerList) {
        this.peers = peerList
            .filter((p) => p.id !== this.id)
            .map((p) => ({
                id: p.id,
                port: p.port,
                nextIndex: this.wal.lastIndex() + 1,
                matchIndex: 0
            }));
    }

    applyCommittedEntries() {
        while (this.lastApplied < this.commitIndex) {
            this.lastApplied++;
            const entry = this.wal.entries[this.lastApplied - 1];
            if (!entry) break;
            const { op, key, value } = entry.command;
            if (op === 'SET') {
                this.stateMachine.set(key, value);
            } else if (op === 'DEL') {
                this.stateMachine.delete(key);
            }
        }
    }

    handleAppendEntries(body) {
        if (this.offline) {
            return { status: 503, payload: { success: false, error: 'NODE_OFFLINE' } };
        }

        const { term, prevLogIndex, prevLogTerm, entries, leaderCommit } = body;

        if (term < this.currentTerm) {
            return { status: 200, payload: { success: false, term: this.currentTerm, matchIndex: this.wal.lastIndex() } };
        }
        this.currentTerm = Math.max(this.currentTerm, term);

        // Log Matching Property: verify follower has matching entry at prevLogIndex/prevLogTerm
        if (prevLogIndex > 0) {
            if (this.wal.lastIndex() < prevLogIndex || this.wal.termAt(prevLogIndex) !== prevLogTerm) {
                this.metrics.logConflictsResolved++;
                return {
                    status: 200,
                    payload: {
                        success: false,
                        term: this.currentTerm,
                        reason: 'LOG_MISMATCH',
                        matchIndex: this.wal.lastIndex()
                    }
                };
            }
        }

        // Append any missing or conflicting entries
        for (const incoming of entries) {
            const expectedChecksum = computeEntryChecksum(incoming);
            if (incoming.checksum !== expectedChecksum) {
                return { status: 400, payload: { success: false, error: 'CHECKSUM_MISMATCH' } };
            }

            if (incoming.index <= this.wal.lastIndex()) {
                if (this.wal.termAt(incoming.index) !== incoming.term) {
                    this.wal.truncateFrom(incoming.index);
                    this.wal.append(incoming.term, incoming.command);
                }
            } else {
                this.wal.append(incoming.term, incoming.command);
            }
        }

        if (leaderCommit > this.commitIndex) {
            this.commitIndex = Math.min(leaderCommit, this.wal.lastIndex());
            this.applyCommittedEntries();
        }

        this.metrics.appendEntriesAccepted++;
        return {
            status: 200,
            payload: {
                success: true,
                term: this.currentTerm,
                matchIndex: this.wal.lastIndex()
            }
        };
    }

    sendAppendEntriesToPeer(peer) {
        return new Promise((resolve) => {
            const prevLogIndex = Math.max(0, peer.nextIndex - 1);
            const prevLogTerm = this.wal.termAt(prevLogIndex);
            const entriesToSend = this.wal.sliceFrom(peer.nextIndex);

            const bodyBuf = Buffer.from(
                JSON.stringify({
                    term: this.currentTerm,
                    leaderId: this.id,
                    prevLogIndex,
                    prevLogTerm,
                    entries: entriesToSend,
                    leaderCommit: this.commitIndex
                }),
                'utf8'
            );

            this.metrics.appendEntriesSent++;
            const req = http.request(
                {
                    hostname: '127.0.0.1',
                    port: peer.port,
                    path: '/raft/append-entries',
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Content-Length': bodyBuf.length
                    },
                    timeout: 250
                },
                (res) => {
                    let raw = '';
                    res.on('data', (c) => (raw += c));
                    res.on('end', () => {
                        try {
                            const data = JSON.parse(raw);
                            if (res.statusCode === 200 && data.success) {
                                peer.matchIndex = data.matchIndex;
                                peer.nextIndex = data.matchIndex + 1;
                                resolve({ ok: true, peerId: peer.id, matchIndex: data.matchIndex });
                            } else if (data.reason === 'LOG_MISMATCH') {
                                peer.nextIndex = Math.max(1, peer.nextIndex - 1);
                                resolve({ ok: false, peerId: peer.id, retry: true });
                            } else {
                                resolve({ ok: false, peerId: peer.id });
                            }
                        } catch {
                            resolve({ ok: false, peerId: peer.id });
                        }
                    });
                }
            );
            req.on('error', () => resolve({ ok: false, peerId: peer.id }));
            req.on('timeout', () => {
                req.destroy();
                resolve({ ok: false, peerId: peer.id });
            });
            req.end(bodyBuf);
        });
    }

    async replicateAndCommit(command) {
        if (this.role !== 'LEADER') {
            throw new Error(`NOT_LEADER:${this.id}`);
        }

        // 1. Durably append to leader's own WAL first
        const entry = this.wal.append(this.currentTerm, command);
        const totalNodes = this.peers.length + 1;
        const quorum = Math.floor(totalNodes / 2) + 1;

        // 2. Replicate in parallel to followers
        const results = await Promise.all(this.peers.map((p) => this.sendAppendEntriesToPeer(p)));
        const ackCount = 1 + results.filter((r) => r.ok).length; // 1 = leader itself

        if (ackCount >= quorum) {
            this.commitIndex = entry.index;
            this.applyCommittedEntries();
            this.metrics.quorumCommits++;

            // Piggyback updated leaderCommit so followers apply immediately
            await Promise.all(this.peers.map((p) => this.sendAppendEntriesToPeer(p)));
            return { committed: true, index: entry.index, acks: `${ackCount}/${totalNodes}`, checksum: entry.checksum };
        }

        return { committed: false, index: entry.index, acks: `${ackCount}/${totalNodes}` };
    }

    async syncAllFollowers() {
        await Promise.all(this.peers.map((p) => this.sendAppendEntriesToPeer(p)));
    }

    start(port = 0) {
        return new Promise((resolve) => {
            this.server = http.createServer((req, res) => {
                if (req.method === 'POST' && req.url === '/raft/append-entries') {
                    let raw = '';
                    req.on('data', (c) => (raw += c));
                    req.on('end', () => {
                        const result = this.handleAppendEntries(JSON.parse(raw));
                        res.writeHead(result.status, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify(result.payload));
                    });
                    return;
                }
                res.writeHead(404);
                res.end();
            });
            this.server.listen(port, '127.0.0.1', () => {
                this.port = this.server.address().port;
                resolve(this.port);
            });
        });
    }

    stop() {
        if (this.server) this.server.close();
    }
}

// === CLI 3-Node WAL + Raft Quorum Replication & Partition Recovery Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 25: Running Distributed Write-Ahead Log (WAL) & Raft-Style Replication Engine...\n");

        const tempWalDir = fs.mkdtempSync(path.join(os.tmpdir(), 'netpulse-raft-wal-'));

        const leader = new RaftWalNode({ id: 'leader-01', role: 'LEADER', term: 1, walDir: tempWalDir });
        const followerA = new RaftWalNode({ id: 'follower-02', role: 'FOLLOWER', term: 1, walDir: tempWalDir });
        const followerB = new RaftWalNode({ id: 'follower-03', role: 'FOLLOWER', term: 1, walDir: tempWalDir });

        const cluster = [leader, followerA, followerB];
        for (const n of cluster) await n.start(0);
        leader.setPeers(cluster);

        // Phase 1: Normal quorum writes (3/3 online)
        const w1 = await leader.replicateAndCommit({ op: 'SET', key: 'edge:ap', value: 'healthy' });
        const w2 = await leader.replicateAndCommit({ op: 'SET', key: 'tls:mode', value: 'passthrough' });

        // Phase 2: Partition / take follower-03 offline -> leader commits with 2/3 majority quorum!
        followerB.offline = true;
        const w3 = await leader.replicateAndCommit({ op: 'SET', key: 'rate:cap', value: '9000/s' });
        const w4 = await leader.replicateAndCommit({ op: 'SET', key: 'mesh:proto', value: 'grpc-h2' });

        const followerBLaggingEntries = followerB.wal.lastIndex();

        // Phase 3: follower-03 recovers -> leader automatically catches up missing entries via nextIndex!
        followerB.offline = false;
        await leader.syncAllFollowers();

        const leaderSnapshot = JSON.stringify([...leader.stateMachine.entries()].sort());
        const telemetry = cluster.map((n) => {
            const snap = JSON.stringify([...n.stateMachine.entries()].sort());
            return {
                NodeID: `${n.id} (${n.role})`,
                WALEntries: n.wal.lastIndex(),
                CommitIndex: n.commitIndex,
                LastChecksum: n.wal.entries[n.wal.lastIndex() - 1]?.checksum || '-',
                StateKeys: n.stateMachine.size,
                Consistency: snap === leaderSnapshot ? '✅ Converged' : '❌ DIVERGED'
            };
        });

        console.log("Distributed WAL & Raft-Style Quorum Replication Telemetry:");
        console.table(telemetry);

        console.log(`\nReplication Summary: Phase1(3/3)=idx ${w1.index},${w2.index} | Phase2(Partition 2/3 Quorum)=idx ${w3.index} (${w3.acks}), idx ${w4.index} (${w4.acks}) | Follower03LagBeforeHeal=${followerBLaggingEntries}/4 -> Healed to ${followerB.wal.lastIndex()}/4`);
        console.log("Insight: Appending checksum-verified WAL entries locally before replicating across a majority quorum guarantees durability under minority node failures, and prevLogIndex tracking automatically heals lagging followers!");

        for (const n of cluster) n.stop();
        fs.rmSync(tempWalDir, { recursive: true, force: true });
    })();
}

module.exports = { WriteAheadLog, RaftWalNode, computeEntryChecksum };
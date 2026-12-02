/**
 * NetPulse Day 8: Custom ARQ Reliable UDP Transport Layer (RUDP)
 * Features:
 *  - 10-byte binary packet header: Magic(2B) | Flags(1B) | Seq(2B) | Ack(2B) | Len(2B) | Checksum(1B)
 *  - Sliding send window with per-packet RTO retransmission & smoothed RTT (SRTT) tracking
 *  - Receiver out-of-order reassembly buffer, duplicate suppression & cumulative/selective ACKs
 *  - Built-in Chaos Link simulator injecting configurable packet drop & network jitter
 */

const dgram = require('dgram');

const MAGIC = 0x4e55; // "NU" (NetPulse UDP)
const HEADER_LEN = 10;

const FLAGS = {
    DATA: 0x01,
    ACK: 0x02,
    FIN: 0x04
};

function computeChecksum(buf) {
    let sum = 0;
    for (let i = 0; i < buf.length; i++) {
        if (i === 9) continue; // Skip checksum byte itself
        sum = (sum + buf[i]) & 0xff;
    }
    return sum;
}

function encodePacket(flags, seq, ack, payloadBuf = Buffer.alloc(0)) {
    const pkt = Buffer.alloc(HEADER_LEN + payloadBuf.length);
    pkt.writeUInt16BE(MAGIC, 0);
    pkt.writeUInt8(flags, 2);
    pkt.writeUInt16BE(seq & 0xffff, 3);
    pkt.writeUInt16BE(ack & 0xffff, 5);
    pkt.writeUInt16BE(payloadBuf.length, 7);
    payloadBuf.copy(pkt, HEADER_LEN);
    pkt.writeUInt8(computeChecksum(pkt), 9);
    return pkt;
}

function decodePacket(raw) {
    if (raw.length < HEADER_LEN) return null;
    if (raw.readUInt16BE(0) !== MAGIC) return null;
    if (raw.readUInt8(9) !== computeChecksum(raw)) return null;

    const flags = raw.readUInt8(2);
    const seq = raw.readUInt16BE(3);
    const ack = raw.readUInt16BE(5);
    const len = raw.readUInt16BE(7);
    if (raw.length < HEADER_LEN + len) return null;

    return {
        flags,
        seq,
        ack,
        payload: raw.subarray(HEADER_LEN, HEADER_LEN + len)
    };
}

// === Chaos Link: Simulates Unreliable Internet Packet Drops & Jitter ===
class ChaosUdpProxy {
    constructor({ dropRate = 0.25, maxJitterMs = 12, targetPort }) {
        this.dropRate = dropRate;
        this.maxJitterMs = maxJitterMs;
        this.targetPort = targetPort;
        this.clientPort = null;
        this.socket = dgram.createSocket('udp4');
        this.stats = { forwarded: 0, dropped: 0 };
    }

    start() {
        return new Promise((resolve) => {
            this.socket.on('message', (msg, rinfo) => {
                if (rinfo.port !== this.targetPort) {
                    this.clientPort = rinfo.port;
                }
                const destPort = rinfo.port === this.targetPort ? this.clientPort : this.targetPort;
                if (!destPort) return;

                // Simulate random wire packet loss
                if (Math.random() < this.dropRate) {
                    this.stats.dropped++;
                    return;
                }

                this.stats.forwarded++;
                const jitter = Math.floor(Math.random() * this.maxJitterMs);
                setTimeout(() => {
                    try {
                        this.socket.send(msg, destPort, '127.0.0.1');
                    } catch {
                        // Ignore send on closed socket
                    }
                }, jitter);
            });

            this.socket.bind(0, '127.0.0.1', () => resolve(this.socket.address().port));
        });
    }

    close() {
        this.socket.close();
    }
}

// === Reliable UDP Receiver with Out-of-Order Reassembly ===
class ReliableUdpReceiver {
    constructor(onOrderedMessage) {
        this.socket = dgram.createSocket('udp4');
        this.nextExpectedSeq = 0;
        this.oooBuffer = new Map(); // seq -> Buffer
        this.deliveredMessages = [];
        this.onOrderedMessage = onOrderedMessage;
        this.stats = {
            packetsReceived: 0,
            outOfOrderBuffered: 0,
            duplicatesIgnored: 0,
            acksSent: 0
        };
    }

    start() {
        return new Promise((resolve) => {
            this.socket.on('message', (raw, rinfo) => {
                const pkt = decodePacket(raw);
                if (!pkt) return;

                if (pkt.flags & FLAGS.DATA) {
                    this.stats.packetsReceived++;

                    if (pkt.seq < this.nextExpectedSeq || this.oooBuffer.has(pkt.seq)) {
                        this.stats.duplicatesIgnored++;
                    } else if (pkt.seq === this.nextExpectedSeq) {
                        this.deliver(pkt.payload);
                        this.nextExpectedSeq++;
                        // Flush any contiguous out-of-order packets waiting in reassembly buffer
                        while (this.oooBuffer.has(this.nextExpectedSeq)) {
                            const buffered = this.oooBuffer.get(this.nextExpectedSeq);
                            this.oooBuffer.delete(this.nextExpectedSeq);
                            this.deliver(buffered);
                            this.nextExpectedSeq++;
                        }
                    } else {
                        // Packet arrived early while an earlier seq was dropped
                        this.stats.outOfOrderBuffered++;
                        this.oooBuffer.set(pkt.seq, Buffer.from(pkt.payload));
                    }

                    // Send ACK carrying both exact received seq and cumulative nextExpectedSeq
                    const ackPkt = encodePacket(FLAGS.ACK, pkt.seq, this.nextExpectedSeq);
                    this.stats.acksSent++;
                    this.socket.send(ackPkt, rinfo.port, rinfo.address);
                }
            });

            this.socket.bind(0, '127.0.0.1', () => resolve(this.socket.address().port));
        });
    }

    deliver(buf) {
        const text = buf.toString('utf8');
        this.deliveredMessages.push(text);
        if (this.onOrderedMessage) this.onOrderedMessage(text);
    }

    close() {
        this.socket.close();
    }
}

// === Reliable UDP Sliding-Window Sender with RTO Retransmission ===
class ReliableUdpSender {
    constructor({ remotePort, windowSize = 4, rtoMs = 45, maxRetries = 15 }) {
        this.remotePort = remotePort;
        this.windowSize = windowSize;
        this.rtoMs = rtoMs;
        this.maxRetries = maxRetries;
        this.socket = dgram.createSocket('udp4');

        this.nextSeq = 0;
        this.sendBase = 0;
        this.pendingQueue = []; // { seq, payloadBuf, resolve, reject }
        this.inFlight = new Map(); // seq -> { pkt, sentAt, retries, timer, resolve, reject }
        this.srttMs = null;

        this.stats = {
            originalTransmissions: 0,
            retransmissions: 0,
            acksProcessed: 0
        };
    }

    start() {
        return new Promise((resolve) => {
            this.socket.on('message', (raw) => {
                const pkt = decodePacket(raw);
                if (!pkt || !(pkt.flags & FLAGS.ACK)) return;

                this.stats.acksProcessed++;
                const ackedSeq = pkt.seq;
                const cumulativeAck = pkt.ack;

                // Selective ACK for exact packet + cumulative sweep for any prior packets
                for (const [seq, entry] of this.inFlight.entries()) {
                    if (seq === ackedSeq || seq < cumulativeAck) {
                        clearTimeout(entry.timer);
                        const sampleRtt = performance.now() - entry.sentAt;
                        this.srttMs = this.srttMs === null ? sampleRtt : 0.8 * this.srttMs + 0.2 * sampleRtt;
                        this.inFlight.delete(seq);
                        entry.resolve();
                    }
                }

                while (this.sendBase < cumulativeAck) {
                    this.sendBase++;
                }

                this.pumpWindow();
            });

            this.socket.bind(0, '127.0.0.1', resolve);
        });
    }

    sendReliable(messageText) {
        const seq = this.nextSeq++;
        const payloadBuf = Buffer.from(messageText, 'utf8');

        return new Promise((resolve, reject) => {
            this.pendingQueue.push({ seq, payloadBuf, resolve, reject });
            this.pumpWindow();
        });
    }

    pumpWindow() {
        while (this.inFlight.size < this.windowSize && this.pendingQueue.length > 0) {
            const item = this.pendingQueue.shift();
            const pkt = encodePacket(FLAGS.DATA, item.seq, 0, item.payloadBuf);
            const entry = {
                pkt,
                sentAt: performance.now(),
                retries: 0,
                timer: null,
                resolve: item.resolve,
                reject: item.reject
            };
            this.inFlight.set(item.seq, entry);
            this.transmit(item.seq, entry, false);
        }
    }

    transmit(seq, entry, isRetry) {
        if (isRetry) {
            entry.retries++;
            if (entry.retries > this.maxRetries) {
                this.inFlight.delete(seq);
                entry.reject(new Error(`MAX_RETRIES_EXCEEDED for seq=${seq}`));
                return;
            }
            this.stats.retransmissions++;
        } else {
            this.stats.originalTransmissions++;
        }

        entry.sentAt = performance.now();
        this.socket.send(entry.pkt, this.remotePort, '127.0.0.1');

        // Schedule RTO retransmission timer
        const backoffRto = Math.min(this.rtoMs * Math.pow(1.25, entry.retries), 250);
        entry.timer = setTimeout(() => {
            if (this.inFlight.has(seq)) {
                this.transmit(seq, entry, true);
            }
        }, backoffRto);
    }

    close() {
        for (const entry of this.inFlight.values()) clearTimeout(entry.timer);
        this.inFlight.clear();
        this.socket.close();
    }
}

// === CLI Chaos Link & Sliding-Window ARQ Verification ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 8: Running Custom ARQ Reliable UDP Transport over 25% Lossy Chaos Link...\n");

        const receiver = new ReliableUdpReceiver();
        const receiverPort = await receiver.start();

        // Inject 25% bidirectional packet loss + up to 12ms jitter
        const chaosLink = new ChaosUdpProxy({
            dropRate: 0.25,
            maxJitterMs: 12,
            targetPort: receiverPort
        });
        const proxyPort = await chaosLink.start();

        const sender = new ReliableUdpSender({
            remotePort: proxyPort,
            windowSize: 4,
            rtoMs: 35,
            maxRetries: 20
        });
        await sender.start();

        const totalMessages = 16;
        const expectedOrder = Array.from({ length: totalMessages }, (_, i) => `FRAME_${String(i).padStart(2, '0')}`);

        const t0 = performance.now();
        await Promise.all(expectedOrder.map((msg) => sender.sendReliable(msg)));
        const elapsedMs = Number((performance.now() - t0).toFixed(2));

        const inExactOrder =
            receiver.deliveredMessages.length === expectedOrder.length &&
            receiver.deliveredMessages.every((val, idx) => val === expectedOrder[idx]);

        console.log("ARQ Reliable UDP Sliding-Window & Loss-Recovery Telemetry:");
        console.table([
            {
                Metric: 'Sliding Window & Link Config',
                Value: 'WindowSize=4 | SimulatedDropRate=25% | Jitter=0-12ms'
            },
            {
                Metric: 'Sender Transmissions',
                Value: `${sender.stats.originalTransmissions} Original + ${sender.stats.retransmissions} Retransmissions`
            },
            {
                Metric: 'Chaos Link Wire Losses',
                Value: `${chaosLink.stats.dropped} Datagrams Dropped (${chaosLink.stats.forwarded} Forwarded)`
            },
            {
                Metric: 'Receiver Reassembly',
                Value: `${receiver.stats.outOfOrderBuffered} Out-of-Order Buffered | ${receiver.stats.duplicatesIgnored} Duplicates Suppressed`
            },
            {
                Metric: 'Delivery Integrity & RTT',
                Value: `${receiver.deliveredMessages.length}/${totalMessages} Delivered | StrictOrder=${inExactOrder ? '✅ TRUE' : '❌ FALSE'} | SRTT=${sender.srttMs?.toFixed(2)}ms | Total=${elapsedMs}ms`
            }
        ]);

        console.log(`\nDelivered Stream Order: [${receiver.deliveredMessages.slice(0, 6).join(', ')}, ..., ${receiver.deliveredMessages.slice(-2).join(', ')}]`);
        console.log("Insight: By pairing a sliding window with sequence numbers, out-of-order reassembly buffers, and RTO retransmissions, RUDP achieves 100% ordered delivery over a 25% lossy UDP link—the exact foundation behind QUIC and KCP!");

        sender.close();
        chaosLink.close();
        receiver.close();
    })();
}

module.exports = { ReliableUdpSender, ReliableUdpReceiver, ChaosUdpProxy, encodePacket, decodePacket };
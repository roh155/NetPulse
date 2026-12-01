/**
 * NetPulse Day 7: Custom Length-Prefixed Binary RPC Protocol (NP-RPC v1)
 * Features:
 *  - 12-byte fixed binary header: Magic(2B) | Ver(1B) | Type(1B) | StreamID(4B) | Len(4B)
 *  - Single-socket full-duplex request multiplexing with out-of-order response resolution
 *  - Client deadline timeouts + wire CANCEL frames triggering server-side AbortController
 */

const net = require('net');

const MAGIC = 0x4e50; // "NP"
const VERSION = 0x01;
const HEADER_LEN = 12;

const FRAME_TYPE = {
    REQUEST: 0x01,
    RESPONSE: 0x02,
    ERROR: 0x03,
    CANCEL: 0x04
};

// === Binary Frame Encoder ===
function encodeRpcFrame(type, streamId, payloadObj = null) {
    const payloadBuf = payloadObj !== null ? Buffer.from(JSON.stringify(payloadObj), 'utf8') : Buffer.alloc(0);
    const header = Buffer.alloc(HEADER_LEN);
    header.writeUInt16BE(MAGIC, 0);
    header.writeUInt8(VERSION, 2);
    header.writeUInt8(type, 3);
    header.writeUInt32BE(streamId >>> 0, 4);
    header.writeUInt32BE(payloadBuf.length, 8);
    return Buffer.concat([header, payloadBuf]);
}

// === Incremental TCP Stream Frame Decoder ===
class RpcFrameDecoder {
    constructor() {
        this.buffer = Buffer.alloc(0);
    }

    push(chunk) {
        this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
        const frames = [];

        while (this.buffer.length >= HEADER_LEN) {
            const magic = this.buffer.readUInt16BE(0);
            if (magic !== MAGIC) {
                throw new Error(`Invalid magic bytes: 0x${magic.toString(16)}`);
            }
            const version = this.buffer.readUInt8(2);
            const type = this.buffer.readUInt8(3);
            const streamId = this.buffer.readUInt32BE(4);
            const payloadLen = this.buffer.readUInt32BE(8);

            if (this.buffer.length < HEADER_LEN + payloadLen) {
                break; // Wait for remaining payload bytes
            }

            const rawPayload = this.buffer.subarray(HEADER_LEN, HEADER_LEN + payloadLen);
            this.buffer = this.buffer.subarray(HEADER_LEN + payloadLen);

            const payload = payloadLen > 0 ? JSON.parse(rawPayload.toString('utf8')) : null;
            frames.push({ version, type, streamId, payload });
        }

        return frames;
    }
}

// === Multiplexed Binary RPC Server ===
class NetPulseRpcServer {
    constructor() {
        this.handlers = new Map();
        this.server = null;
        this.metrics = {
            framesReceived: 0,
            completedCalls: 0,
            cancelledCalls: 0
        };
    }

    register(method, handlerFn) {
        this.handlers.set(method, handlerFn);
    }

    start(port = 0) {
        return new Promise((resolve) => {
            this.server = net.createServer((socket) => {
                const decoder = new RpcFrameDecoder();
                const inFlightControllers = new Map(); // streamId -> AbortController

                socket.on('data', async (chunk) => {
                    let frames;
                    try {
                        frames = decoder.push(chunk);
                    } catch {
                        socket.destroy();
                        return;
                    }

                    for (const frame of frames) {
                        this.metrics.framesReceived++;

                        if (frame.type === FRAME_TYPE.CANCEL) {
                            const controller = inFlightControllers.get(frame.streamId);
                            if (controller) {
                                controller.abort();
                                inFlightControllers.delete(frame.streamId);
                                this.metrics.cancelledCalls++;
                            }
                            continue;
                        }

                        if (frame.type === FRAME_TYPE.REQUEST) {
                            const { method, params } = frame.payload;
                            const handler = this.handlers.get(method);
                            if (!handler) {
                                socket.write(encodeRpcFrame(FRAME_TYPE.ERROR, frame.streamId, { message: `Unknown method: ${method}` }));
                                continue;
                            }

                            const controller = new AbortController();
                            inFlightControllers.set(frame.streamId, controller);

                            // Execute concurrently without blocking other multiplexed streams on this socket
                            handler(params, controller.signal)
                                .then((result) => {
                                    if (controller.signal.aborted || socket.destroyed) return;
                                    inFlightControllers.delete(frame.streamId);
                                    this.metrics.completedCalls++;
                                    socket.write(encodeRpcFrame(FRAME_TYPE.RESPONSE, frame.streamId, result));
                                })
                                .catch((err) => {
                                    if (controller.signal.aborted || socket.destroyed) return;
                                    inFlightControllers.delete(frame.streamId);
                                    socket.write(encodeRpcFrame(FRAME_TYPE.ERROR, frame.streamId, { message: err.message }));
                                });
                        }
                    }
                });

                socket.on('close', () => {
                    for (const ctrl of inFlightControllers.values()) ctrl.abort();
                    inFlightControllers.clear();
                });
            });

            this.server.listen(port, '127.0.0.1', () => resolve(this.server.address().port));
        });
    }

    stop() {
        if (this.server) this.server.close();
    }
}

// === Multiplexed Binary RPC Client ===
class NetPulseRpcClient {
    constructor(port) {
        this.port = port;
        this.socket = null;
        this.decoder = new RpcFrameDecoder();
        this.nextStreamId = 1;
        this.pending = new Map(); // streamId -> { resolve, reject, timer, t0 }
    }

    connect() {
        return new Promise((resolve, reject) => {
            this.socket = net.connect({ host: '127.0.0.1', port: this.port }, resolve);
            this.socket.once('error', reject);
            this.socket.on('data', (chunk) => {
                const frames = this.decoder.push(chunk);
                for (const frame of frames) {
                    const entry = this.pending.get(frame.streamId);
                    if (!entry) continue; // Ignore late frame for already-timed-out stream
                    clearTimeout(entry.timer);
                    this.pending.delete(frame.streamId);

                    const rttMs = Number((performance.now() - entry.t0).toFixed(2));
                    if (frame.type === FRAME_TYPE.RESPONSE) {
                        entry.resolve({ streamId: frame.streamId, result: frame.payload, rttMs });
                    } else {
                        entry.reject(new Error(frame.payload?.message || 'RPC_ERROR'));
                    }
                }
            });
        });
    }

    call(method, params, timeoutMs = 500) {
        const streamId = this.nextStreamId++;
        const frameBuf = encodeRpcFrame(FRAME_TYPE.REQUEST, streamId, { method, params });

        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                if (!this.pending.has(streamId)) return;
                this.pending.delete(streamId);
                // Transmit wire CANCEL frame so server aborts work immediately
                if (this.socket && !this.socket.destroyed) {
                    this.socket.write(encodeRpcFrame(FRAME_TYPE.CANCEL, streamId, { reason: 'DEADLINE_EXCEEDED' }));
                }
                reject({ streamId, code: 'DEADLINE_EXCEEDED', timeoutMs });
            }, timeoutMs);

            this.pending.set(streamId, { resolve, reject, timer, t0: performance.now() });
            this.socket.write(frameBuf);
        });
    }

    close() {
        if (this.socket) this.socket.end();
    }
}

// === CLI Multiplexing & Cancellation Verification ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 7: Running Custom Binary RPC Protocol (Multiplexing & Wire Cancellation)...\n");

        const server = new NetPulseRpcServer();

        server.register('compute.hash', async ({ payload, delayMs }, signal) => {
            await new Promise((res, rej) => {
                const t = setTimeout(res, delayMs);
                signal.addEventListener('abort', () => {
                    clearTimeout(t);
                    rej(new Error('ABORTED'));
                });
            });
            return { digest: `sha256:${payload.length * 31337}`, workerMs: delayMs };
        });

        const port = await server.start(0);
        const client = new NetPulseRpcClient(port);
        await client.connect();

        const completionOrder = [];

        // Fire 4 concurrent RPCs over ONE single TCP socket:
        // Stream 1: Slow analytics job (90ms) -> finishes AFTER Streams 2 & 3 (proving zero HoL blocking!)
        // Stream 2: Fast auth check (10ms) -> finishes 1st
        // Stream 3: Medium profile fetch (35ms) -> finishes 2nd
        // Stream 4: Runaway query (400ms) with 45ms deadline -> cancelled on wire via CANCEL (0x04) frame!
        const specs = [
            { name: 'slow_analytics (90ms)', delayMs: 90, timeoutMs: 300 },
            { name: 'fast_auth_check (10ms)', delayMs: 10, timeoutMs: 300 },
            { name: 'profile_lookup (35ms)', delayMs: 35, timeoutMs: 300 },
            { name: 'runaway_scan (400ms)', delayMs: 400, timeoutMs: 45 }
        ];

        const tasks = specs.map((spec, idx) =>
            client
                .call('compute.hash', { payload: spec.name, delayMs: spec.delayMs }, spec.timeoutMs)
                .then((res) => {
                    completionOrder.push(res.streamId);
                    return {
                        StreamID: `#${res.streamId}`,
                        CallName: spec.name,
                        DispatchOrder: idx + 1,
                        ArrivalRank: completionOrder.length,
                        Status: '✅ OK (0x02)',
                        Response: res.result.digest,
                        RTT: `${res.rttMs} ms`
                    };
                })
                .catch((err) => {
                    completionOrder.push(err.streamId);
                    return {
                        StreamID: `#${err.streamId}`,
                        CallName: spec.name,
                        DispatchOrder: idx + 1,
                        ArrivalRank: completionOrder.length,
                        Status: '🛑 CANCELLED (0x04)',
                        Response: 'DEADLINE_EXCEEDED -> Server Aborted',
                        RTT: `${err.timeoutMs} ms`
                    };
                })
        );

        const rows = await Promise.all(tasks);
        await new Promise((r) => setTimeout(r, 25)); // Allow CANCEL frame to hit server metrics

        console.log("Single-Socket Multiplexed Binary RPC & Wire Cancellation Telemetry:");
        console.table(rows);

        console.log(`\nWire Multiplexing Proof: Dispatched in order [1, 2, 3, 4] -> Resolved out-of-order [${completionOrder.join(', ')}] over 1 TCP socket!`);
        console.log(`Server Frame Telemetry: FramesIn=${server.metrics.framesReceived} | Completed=${server.metrics.completedCalls} | ServerAbortedViaCancel=${server.metrics.cancelledCalls}`);
        console.log("Insight: Tagging every length-prefixed binary frame with a 32-bit StreamID eliminates HTTP/1.1 Head-of-Line blocking and lets clients cancel runaway server work mid-flight!");

        client.close();
        server.stop();
    })();
}

module.exports = { NetPulseRpcServer, NetPulseRpcClient, encodeRpcFrame, RpcFrameDecoder };
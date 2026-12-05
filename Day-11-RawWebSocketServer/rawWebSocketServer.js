/**
 * NetPulse Day 11 (Phase 2 Launch): RFC 6455 Raw WebSocket Server from Scratch
 * Features:
 *  - HTTP/1.1 101 Switching Protocols handshake with RFC 6455 SHA-1 Sec-WebSocket-Accept proof
 *  - Binary frame decoder supporting 7-bit, 16-bit (126), and 64-bit (127) payload lengths
 *  - 32-bit XOR client payload unmasking + multi-frame fragmentation reassembly (FIN=0 -> FIN=1)
 *  - Control frames: PING (0x09) -> PONG (0x0A) heartbeat & clean CLOSE (0x08) handshake
 */

const http = require('http');
const net = require('net');
const crypto = require('crypto');

const WS_MAGIC_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

const OPCODE = {
    CONTINUATION: 0x00,
    TEXT: 0x01,
    BINARY: 0x02,
    CLOSE: 0x08,
    PING: 0x09,
    PONG: 0x0a
};

function computeAcceptKey(secWebSocketKey) {
    return crypto
        .createHash('sha1')
        .update(secWebSocketKey.trim() + WS_MAGIC_GUID, 'utf8')
        .digest('base64');
}

// === RFC 6455 Binary Frame Encoder ===
function encodeWsFrame({ fin = true, opcode = OPCODE.TEXT, payload = Buffer.alloc(0), maskKey = null }) {
    const payloadBuf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8');
    const len = payloadBuf.length;
    const maskedBit = maskKey ? 0x80 : 0x00;

    let header;
    if (len < 126) {
        header = Buffer.alloc(2);
        header[0] = (fin ? 0x80 : 0x00) | (opcode & 0x0f);
        header[1] = maskedBit | len;
    } else if (len <= 0xffff) {
        header = Buffer.alloc(4);
        header[0] = (fin ? 0x80 : 0x00) | (opcode & 0x0f);
        header[1] = maskedBit | 126;
        header.writeUInt16BE(len, 2);
    } else {
        header = Buffer.alloc(10);
        header[0] = (fin ? 0x80 : 0x00) | (opcode & 0x0f);
        header[1] = maskedBit | 127;
        header.writeBigUInt64BE(BigInt(len), 2);
    }

    if (!maskKey) {
        return Buffer.concat([header, payloadBuf]);
    }

    const maskedPayload = Buffer.alloc(len);
    for (let i = 0; i < len; i++) {
        maskedPayload[i] = payloadBuf[i] ^ maskKey[i % 4];
    }
    return Buffer.concat([header, maskKey, maskedPayload]);
}

// === Streaming RFC 6455 Binary Frame Parser ===
class WsFrameParser {
    constructor() {
        this.buffer = Buffer.alloc(0);
    }

    push(chunk) {
        this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
        const frames = [];

        while (this.buffer.length >= 2) {
            const firstByte = this.buffer[0];
            const secondByte = this.buffer[1];

            const fin = (firstByte & 0x80) !== 0;
            const opcode = firstByte & 0x0f;
            const isMasked = (secondByte & 0x80) !== 0;
            let payloadLen = secondByte & 0x7f;
            let offset = 2;

            if (payloadLen === 126) {
                if (this.buffer.length < 4) break;
                payloadLen = this.buffer.readUInt16BE(2);
                offset = 4;
            } else if (payloadLen === 127) {
                if (this.buffer.length < 10) break;
                payloadLen = Number(this.buffer.readBigUInt64BE(2));
                offset = 10;
            }

            const maskBytes = isMasked ? 4 : 0;
            if (this.buffer.length < offset + maskBytes + payloadLen) {
                break; // Wait for full frame bytes
            }

            let maskKey = null;
            if (isMasked) {
                maskKey = this.buffer.subarray(offset, offset + 4);
                offset += 4;
            }

            const rawPayload = this.buffer.subarray(offset, offset + payloadLen);
            this.buffer = this.buffer.subarray(offset + payloadLen);

            let unmasked;
            if (isMasked) {
                unmasked = Buffer.alloc(payloadLen);
                for (let i = 0; i < payloadLen; i++) {
                    unmasked[i] = rawPayload[i] ^ maskKey[i % 4];
                }
            } else {
                unmasked = Buffer.from(rawPayload);
            }

            frames.push({ fin, opcode, isMasked, payload: unmasked });
        }

        return frames;
    }
}

// === Raw RFC 6455 WebSocket Server ===
class NetPulseWebSocketServer {
    constructor(onMessage) {
        this.onMessage = onMessage;
        this.httpServer = null;
        this.clients = new Set();
        this.metrics = {
            upgradesCompleted: 0,
            framesDecoded: 0,
            unmaskedBytes: 0,
            fragmentsReassembled: 0,
            pongsSent: 0,
            cleanCloses: 0
        };
    }

    start(port = 0) {
        return new Promise((resolve) => {
            this.httpServer = http.createServer((req, res) => {
                res.writeHead(426, { 'Content-Type': 'text/plain' });
                res.end('Upgrade Required: RFC 6455 WebSocket Endpoint');
            });

            this.httpServer.on('upgrade', (req, socket) => {
                const upgradeHeader = (req.headers['upgrade'] || '').toLowerCase();
                const wsKey = req.headers['sec-websocket-key'];

                if (upgradeHeader !== 'websocket' || !wsKey) {
                    socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
                    socket.destroy();
                    return;
                }

                const acceptKey = computeAcceptKey(wsKey);
                const handshakeResponse = [
                    'HTTP/1.1 101 Switching Protocols',
                    'Upgrade: websocket',
                    'Connection: Upgrade',
                    `Sec-WebSocket-Accept: ${acceptKey}`,
                    '\r\n'
                ].join('\r\n');

                socket.write(handshakeResponse);
                this.metrics.upgradesCompleted++;
                this.clients.add(socket);

                const parser = new WsFrameParser();
                let fragmentChunks = [];
                let fragmentOpcode = null;

                const sendFrame = (opts) => {
                    if (!socket.destroyed) socket.write(encodeWsFrame(opts));
                };

                socket.on('data', (chunk) => {
                    const frames = parser.push(chunk);
                    for (const frame of frames) {
                        this.metrics.framesDecoded++;
                        if (frame.isMasked) {
                            this.metrics.unmaskedBytes += frame.payload.length;
                        }

                        // RFC 6455 requires all client-to-server frames to be XOR-masked
                        if (!frame.isMasked) {
                            const closeBuf = Buffer.alloc(2);
                            closeBuf.writeUInt16BE(1002, 0); // Protocol Error
                            sendFrame({ opcode: OPCODE.CLOSE, payload: closeBuf });
                            socket.end();
                            return;
                        }

                        if (frame.opcode === OPCODE.PING) {
                            this.metrics.pongsSent++;
                            sendFrame({ opcode: OPCODE.PONG, payload: frame.payload });
                            continue;
                        }

                        if (frame.opcode === OPCODE.CLOSE) {
                            this.metrics.cleanCloses++;
                            const closeCode = frame.payload.length >= 2 ? frame.payload.readUInt16BE(0) : 1000;
                            const replyClose = Buffer.alloc(2);
                            replyClose.writeUInt16BE(closeCode, 0);
                            sendFrame({ opcode: OPCODE.CLOSE, payload: replyClose });
                            socket.end();
                            return;
                        }

                        // Handle fragmented vs single-frame data messages
                        if (frame.opcode === OPCODE.TEXT || frame.opcode === OPCODE.BINARY) {
                            if (frame.fin) {
                                this.onMessage(frame.opcode, frame.payload, sendFrame);
                            } else {
                                fragmentOpcode = frame.opcode;
                                fragmentChunks = [frame.payload];
                                this.metrics.fragmentsReassembled++;
                            }
                        } else if (frame.opcode === OPCODE.CONTINUATION) {
                            fragmentChunks.push(frame.payload);
                            this.metrics.fragmentsReassembled++;
                            if (frame.fin && fragmentOpcode !== null) {
                                const fullMessage = Buffer.concat(fragmentChunks);
                                const op = fragmentOpcode;
                                fragmentChunks = [];
                                fragmentOpcode = null;
                                this.onMessage(op, fullMessage, sendFrame);
                            }
                        }
                    }
                });

                socket.on('close', () => this.clients.delete(socket));
                socket.on('error', () => this.clients.delete(socket));
            });

            this.httpServer.listen(port, '127.0.0.1', () => resolve(this.httpServer.address().port));
        });
    }

    stop() {
        for (const s of this.clients) s.destroy();
        if (this.httpServer) this.httpServer.close();
    }
}

// === Raw RFC 6455 Wire Client for Protocol Verification ===
async function runRawWsVerification(port) {
    const clientKey = crypto.randomBytes(16).toString('base64');
    const expectedAccept = computeAcceptKey(clientKey);
    const results = [];

    const socket = net.connect({ host: '127.0.0.1', port });
    await new Promise((res) => socket.once('connect', res));

    // Step 1: Send HTTP/1.1 Upgrade Handshake
    const reqHeaders = [
        'GET /stream HTTP/1.1',
        `Host: 127.0.0.1:${port}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${clientKey}`,
        'Sec-WebSocket-Version: 13',
        '\r\n'
    ].join('\r\n');

    socket.write(reqHeaders);

    const parser = new WsFrameParser();
    let upgraded = false;
    let handshakeBuf = Buffer.alloc(0);
    const incomingFrames = [];
    let frameWaiter = null;

    socket.on('data', (chunk) => {
        if (!upgraded) {
            handshakeBuf = Buffer.concat([handshakeBuf, chunk]);
            const idx = handshakeBuf.indexOf('\r\n\r\n');
            if (idx !== -1) {
                const headText = handshakeBuf.subarray(0, idx).toString('utf8');
                const leftover = handshakeBuf.subarray(idx + 4);
                upgraded = true;
                const acceptMatch = headText.match(/Sec-WebSocket-Accept:\s*([^\r\n]+)/i);
                const validProof = acceptMatch && acceptMatch[1].trim() === expectedAccept;
                results.push({
                    FrameStep: '1. HTTP 101 Upgrade',
                    WireOpcode: 'HTTP/1.1 101',
                    ClientMasked: 'SHA-1 Proof',
                    ServerReply: validProof ? `✅ Verified (${acceptMatch[1].trim().slice(0, 14)}...)` : 'INVALID'
                });
                if (leftover.length > 0) {
                    incomingFrames.push(...parser.push(leftover));
                }
            }
        } else {
            incomingFrames.push(...parser.push(chunk));
        }
        if (frameWaiter && incomingFrames.length > 0) {
            const resolve = frameWaiter;
            frameWaiter = null;
            resolve(incomingFrames.shift());
        }
    });

    const nextFrame = () =>
        incomingFrames.length > 0
            ? Promise.resolve(incomingFrames.shift())
            : new Promise((res) => (frameWaiter = res));

    // Wait briefly for 101 Switching Protocols
    await new Promise((r) => setTimeout(r, 20));

    // Step 2: Send 7-bit Masked TEXT Frame (0x01)
    socket.write(
        encodeWsFrame({
            fin: true,
            opcode: OPCODE.TEXT,
            payload: 'SUBSCRIBE:BTC-USD',
            maskKey: crypto.randomBytes(4)
        })
    );
    const f2 = await nextFrame();
    results.push({
        FrameStep: '2. Masked Text Frame',
        WireOpcode: `0x0${f2.opcode.toString(16).toUpperCase()} (TEXT)`,
        ClientMasked: '✅ 32-bit XOR',
        ServerReply: f2.payload.toString('utf8')
    });

    // Step 3: Send Extended 16-bit Payload (300 bytes -> Len=126)
    const largePayload = 'X'.repeat(300);
    socket.write(
        encodeWsFrame({
            fin: true,
            opcode: OPCODE.TEXT,
            payload: largePayload,
            maskKey: crypto.randomBytes(4)
        })
    );
    const f3 = await nextFrame();
    results.push({
        FrameStep: '3. Extended 16-bit (126)',
        WireOpcode: `0x0${f3.opcode.toString(16).toUpperCase()} (300B)`,
        ClientMasked: '✅ 32-bit XOR',
        ServerReply: f3.payload.toString('utf8')
    });

    // Step 4: Multi-Frame Fragmented Message (FIN=0 TEXT -> FIN=0 CONT -> FIN=1 CONT)
    socket.write(encodeWsFrame({ fin: false, opcode: OPCODE.TEXT, payload: 'CHUNK_1|', maskKey: crypto.randomBytes(4) }));
    socket.write(encodeWsFrame({ fin: false, opcode: OPCODE.CONTINUATION, payload: 'CHUNK_2|', maskKey: crypto.randomBytes(4) }));
    socket.write(encodeWsFrame({ fin: true, opcode: OPCODE.CONTINUATION, payload: 'CHUNK_3', maskKey: crypto.randomBytes(4) }));
    const f4 = await nextFrame();
    results.push({
        FrameStep: '4. 3-Part Fragmented Msg',
        WireOpcode: '0x01 -> 0x00 -> 0x00',
        ClientMasked: '✅ Reassembled',
        ServerReply: f4.payload.toString('utf8')
    });

    // Step 5: Control PING (0x09) -> Expect PONG (0x0A)
    socket.write(encodeWsFrame({ fin: true, opcode: OPCODE.PING, payload: 'hb-99', maskKey: crypto.randomBytes(4) }));
    const f5 = await nextFrame();
    results.push({
        FrameStep: '5. Control Heartbeat',
        WireOpcode: `0x09 -> 0x0${f5.opcode.toString(16).toUpperCase()} (PONG)`,
        ClientMasked: '✅ 32-bit XOR',
        ServerReply: `PONG:${f5.payload.toString('utf8')}`
    });

    // Step 6: Clean CLOSE (0x08) with status 1000
    const closePayload = Buffer.alloc(2);
    closePayload.writeUInt16BE(1000, 0);
    socket.write(encodeWsFrame({ fin: true, opcode: OPCODE.CLOSE, payload: closePayload, maskKey: crypto.randomBytes(4) }));
    const f6 = await nextFrame();
    results.push({
        FrameStep: '6. Two-Way Close',
        WireOpcode: `0x0${f6.opcode.toString(16).toUpperCase()} (CLOSE)`,
        ClientMasked: '✅ Status 1000',
        ServerReply: `ACK_CLOSE_${f6.payload.readUInt16BE(0)}`
    });

    socket.destroy();
    return results;
}

// === CLI Wire Verification ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 11 (Phase 2 Launch): Running RFC 6455 Raw WebSocket Wire Server...\n");

        const wsServer = new NetPulseWebSocketServer((opcode, payloadBuf, sendFrame) => {
            const msg = payloadBuf.toString('utf8');
            if (msg.length > 50) {
                sendFrame({ opcode: OPCODE.TEXT, payload: `ACK_EXTENDED_PAYLOAD(${msg.length}B)` });
            } else {
                sendFrame({ opcode: OPCODE.TEXT, payload: `ECHO:${msg}` });
            }
        });

        const port = await wsServer.start(0);
        const telemetry = await runRawWsVerification(port);

        console.log("RFC 6455 WebSocket Handshake, XOR Masking, Fragmentation & Control Frame Telemetry:");
        console.table(telemetry);

        console.log(`\nServer Wire Telemetry: Upgrades=${wsServer.metrics.upgradesCompleted} | FramesDecoded=${wsServer.metrics.framesDecoded} | UnmaskedBytes=${wsServer.metrics.unmaskedBytes}B | Fragments=${wsServer.metrics.fragmentsReassembled} | Pongs=${wsServer.metrics.pongsSent} | CleanCloses=${wsServer.metrics.cleanCloses}`);
        console.log("Insight: Starting from a standard HTTP/1.1 Upgrade request, RFC 6455 switches the raw TCP socket into a compact binary framing protocol with 32-bit XOR client masking (preventing cache-poisoning proxy attacks) and multi-frame message reassembly!");

        wsServer.stop();
    })();
}

module.exports = { NetPulseWebSocketServer, WsFrameParser, encodeWsFrame, computeAcceptKey };
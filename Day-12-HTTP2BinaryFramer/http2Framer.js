/**
 * NetPulse Day 12: HTTP/2 Binary Framing & HPACK Header Compression Inspector (RFC 9113 / RFC 7541)
 * Features:
 *  - 24-byte HTTP/2 connection preface + 9-byte binary frame encoder/decoder
 *  - Frame types: DATA (0x00), HEADERS (0x01), SETTINGS (0x04), PING (0x06), GOAWAY (0x07), WINDOW_UPDATE (0x08)
 *  - Stateful HPACK encoder/decoder (Static Table + Dynamic FIFO Table + N-bit prefix integers)
 *  - End-to-end raw TCP HTTP/2 exchange comparing raw HTTP/1.1 vs HPACK wire overhead
 */

const net = require('net');

// Exact 24-byte HTTP/2 Client Connection Preface (RFC 9113 Section 3.4)
const HTTP2_PREFACE = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n', 'ascii');
const FRAME_HEADER_LEN = 9;

const H2_FRAME = {
    DATA: 0x00,
    HEADERS: 0x01,
    PRIORITY: 0x02,
    RST_STREAM: 0x03,
    SETTINGS: 0x04,
    PUSH_PROMISE: 0x05,
    PING: 0x06,
    GOAWAY: 0x07,
    WINDOW_UPDATE: 0x08
};

const H2_FLAGS = {
    NONE: 0x00,
    END_STREAM: 0x01,
    ACK: 0x01,
    END_HEADERS: 0x04
};

const H2_SETTINGS = {
    HEADER_TABLE_SIZE: 0x01,
    ENABLE_PUSH: 0x02,
    MAX_CONCURRENT_STREAMS: 0x03,
    INITIAL_WINDOW_SIZE: 0x04,
    MAX_FRAME_SIZE: 0x05
};

// Subset of RFC 7541 Appendix A Static Table (1-indexed)
const HPACK_STATIC_TABLE = [
    null, // Index 0 unused
    [':authority', ''],
    [':method', 'GET'],
    [':method', 'POST'],
    [':path', '/'],
    [':path', '/index.html'],
    [':scheme', 'http'],
    [':scheme', 'https'],
    [':status', '200'],
    [':status', '204'],
    [':status', '206'],
    [':status', '304'],
    [':status', '400'],
    [':status', '404'],
    [':status', '500'],
    ['accept-charset', ''],
    ['accept-encoding', 'gzip, deflate'],
    ['accept-language', ''],
    ['accept-ranges', ''],
    ['accept', ''],
    ['access-control-allow-origin', ''],
    ['age', ''],
    ['allow', ''],
    ['authorization', ''],
    ['cache-control', ''],
    ['content-disposition', ''],
    ['content-encoding', ''],
    ['content-language', ''],
    ['content-length', ''],
    ['content-location', ''],
    ['content-range', ''],
    ['content-type', ''],
    ['user-agent', '']
];

// === HPACK Stateful Compressor & Decompressor (RFC 7541) ===
class HpackContext {
    constructor(maxEntries = 32) {
        this.dynamicTable = []; // Prepended at index 0 (becomes index 62 overall)
        this.maxEntries = maxEntries;
    }

    lookup(name, value) {
        // 1. Check Static Table (indices 1..32)
        let nameOnlyIdx = 0;
        for (let i = 1; i < HPACK_STATIC_TABLE.length; i++) {
            const [sName, sVal] = HPACK_STATIC_TABLE[i];
            if (sName === name) {
                if (sVal === value) return { index: i, exact: true };
                if (!nameOnlyIdx) nameOnlyIdx = i;
            }
        }
        // 2. Check Dynamic Table (indices 62+)
        for (let i = 0; i < this.dynamicTable.length; i++) {
            const [dName, dVal] = this.dynamicTable[i];
            const hpackIdx = 62 + i;
            if (dName === name) {
                if (dVal === value) return { index: hpackIdx, exact: true };
                if (!nameOnlyIdx) nameOnlyIdx = hpackIdx;
            }
        }
        return { index: nameOnlyIdx, exact: false };
    }

    getByIndex(index) {
        if (index >= 1 && index < HPACK_STATIC_TABLE.length) {
            return HPACK_STATIC_TABLE[index];
        }
        const dynOffset = index - 62;
        if (dynOffset >= 0 && dynOffset < this.dynamicTable.length) {
            return this.dynamicTable[dynOffset];
        }
        throw new Error(`HPACK_INVALID_INDEX:${index}`);
    }

    addDynamic(name, value) {
        this.dynamicTable.unshift([name, value]);
        if (this.dynamicTable.length > this.maxEntries) {
            this.dynamicTable.pop();
        }
    }

    encodeInt(value, prefixBits, maskByte) {
        const maxPrefix = (1 << prefixBits) - 1;
        if (value < maxPrefix) {
            return Buffer.from([maskByte | value]);
        }
        const bytes = [maskByte | maxPrefix];
        let rem = value - maxPrefix;
        while (rem >= 128) {
            bytes.push((rem & 0x7f) | 0x80);
            rem >>= 7;
        }
        bytes.push(rem);
        return Buffer.from(bytes);
    }

    decodeInt(buf, offset, prefixBits) {
        const maxPrefix = (1 << prefixBits) - 1;
        let value = buf[offset] & maxPrefix;
        let pos = offset + 1;
        if (value < maxPrefix) return { value, nextOffset: pos };

        let m = 0;
        while (pos < buf.length) {
            const b = buf[pos++];
            value += (b & 0x7f) << m;
            m += 7;
            if ((b & 0x80) === 0) break;
        }
        return { value, nextOffset: pos };
    }

    encodeHeaders(headersObj) {
        const chunks = [];
        for (const [rawName, rawVal] of Object.entries(headersObj)) {
            const name = rawName.toLowerCase();
            const value = String(rawVal);
            const match = this.lookup(name, value);

            if (match.exact) {
                // Indexed Header Field Representation (1xxxxxxx)
                chunks.push(this.encodeInt(match.index, 7, 0x80));
            } else {
                // Literal Header Field with Incremental Indexing (01xxxxxx)
                chunks.push(this.encodeInt(match.index, 6, 0x40));
                if (match.index === 0) {
                    const nameBuf = Buffer.from(name, 'utf8');
                    chunks.push(this.encodeInt(nameBuf.length, 7, 0x00), nameBuf);
                }
                const valBuf = Buffer.from(value, 'utf8');
                chunks.push(this.encodeInt(valBuf.length, 7, 0x00), valBuf);
                this.addDynamic(name, value);
            }
        }
        return Buffer.concat(chunks);
    }

    decodeHeaders(buf) {
        const headers = {};
        let pos = 0;

        while (pos < buf.length) {
            const first = buf[pos];
            if ((first & 0x80) !== 0) {
                // Indexed Header Field (1xxxxxxx)
                const { value: idx, nextOffset } = this.decodeInt(buf, pos, 7);
                pos = nextOffset;
                const [name, val] = this.getByIndex(idx);
                headers[name] = val;
            } else if ((first & 0xc0) === 0x40) {
                // Literal Header Field with Incremental Indexing (01xxxxxx)
                const { value: nameIdx, nextOffset } = this.decodeInt(buf, pos, 6);
                pos = nextOffset;

                let name;
                if (nameIdx === 0) {
                    const nLen = this.decodeInt(buf, pos, 7);
                    name = buf.subarray(nLen.nextOffset, nLen.nextOffset + nLen.value).toString('utf8');
                    pos = nLen.nextOffset + nLen.value;
                } else {
                    name = this.getByIndex(nameIdx)[0];
                }

                const vLen = this.decodeInt(buf, pos, 7);
                const val = buf.subarray(vLen.nextOffset, vLen.nextOffset + vLen.value).toString('utf8');
                pos = vLen.nextOffset + vLen.value;

                headers[name] = val;
                this.addDynamic(name, val);
            } else {
                throw new Error(`UNSUPPORTED_HPACK_PREFIX:0x${first.toString(16)}`);
            }
        }
        return headers;
    }
}

// === 9-Byte HTTP/2 Binary Frame Encoder & Streaming Decoder ===
function encodeH2Frame(type, flags, streamId, payload = Buffer.alloc(0)) {
    const header = Buffer.alloc(FRAME_HEADER_LEN);
    const len = payload.length;
    header[0] = (len >>> 16) & 0xff;
    header[1] = (len >>> 8) & 0xff;
    header[2] = len & 0xff;
    header[3] = type & 0xff;
    header[4] = flags & 0xff;
    header.writeUInt32BE(streamId & 0x7fffffff, 5); // Clear reserved R bit
    return Buffer.concat([header, payload]);
}

function encodeSettingsFrame(entries = [], ack = false) {
    if (ack) return encodeH2Frame(H2_FRAME.SETTINGS, H2_FLAGS.ACK, 0);
    const buf = Buffer.alloc(entries.length * 6);
    entries.forEach(([id, val], i) => {
        buf.writeUInt16BE(id, i * 6);
        buf.writeUInt32BE(val >>> 0, i * 6 + 2);
    });
    return encodeH2Frame(H2_FRAME.SETTINGS, H2_FLAGS.NONE, 0, buf);
}

function encodeWindowUpdateFrame(streamId, increment) {
    const buf = Buffer.alloc(4);
    buf.writeUInt32BE(increment & 0x7fffffff, 0);
    return encodeH2Frame(H2_FRAME.WINDOW_UPDATE, H2_FLAGS.NONE, streamId, buf);
}

function encodeGoawayFrame(lastStreamId, errorCode = 0) {
    const buf = Buffer.alloc(8);
    buf.writeUInt32BE(lastStreamId & 0x7fffffff, 0);
    buf.writeUInt32BE(errorCode >>> 0, 4);
    return encodeH2Frame(H2_FRAME.GOAWAY, H2_FLAGS.NONE, 0, buf);
}

class H2FrameParser {
    constructor() {
        this.buffer = Buffer.alloc(0);
    }

    push(chunk) {
        this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
        const frames = [];

        while (this.buffer.length >= FRAME_HEADER_LEN) {
            const length = (this.buffer[0] << 16) | (this.buffer[1] << 8) | this.buffer[2];
            const type = this.buffer[3];
            const flags = this.buffer[4];
            const streamId = this.buffer.readUInt32BE(5) & 0x7fffffff;

            if (this.buffer.length < FRAME_HEADER_LEN + length) break;

            const payload = this.buffer.subarray(FRAME_HEADER_LEN, FRAME_HEADER_LEN + length);
            this.buffer = this.buffer.subarray(FRAME_HEADER_LEN + length);
            frames.push({ length, type, flags, streamId, payload });
        }
        return frames;
    }
}

// === Raw HTTP/2 Server over TCP ===
function startRawHttp2Server() {
    const serverMetrics = {
        prefaceVerified: false,
        settingsAcked: false,
        windowUpdates: 0,
        streamsHandled: 0,
        goawayReceived: false
    };

    return new Promise((resolve) => {
        const server = net.createServer((socket) => {
            let acc = Buffer.alloc(0);
            let gotPreface = false;
            const parser = new H2FrameParser();
            const serverDecoderHpack = new HpackContext();
            const serverEncoderHpack = new HpackContext();
            const streamState = new Map();

            // Send server SETTINGS immediately on connect
            socket.write(
                encodeSettingsFrame([
                    [H2_SETTINGS.MAX_CONCURRENT_STREAMS, 100],
                    [H2_SETTINGS.INITIAL_WINDOW_SIZE, 65535]
                ])
            );

            socket.on('data', (chunk) => {
                let wireData = chunk;
                if (!gotPreface) {
                    acc = Buffer.concat([acc, chunk]);
                    if (acc.length < HTTP2_PREFACE.length) return;
                    if (!acc.subarray(0, HTTP2_PREFACE.length).equals(HTTP2_PREFACE)) {
                        socket.destroy();
                        return;
                    }
                    gotPreface = true;
                    serverMetrics.prefaceVerified = true;
                    wireData = acc.subarray(HTTP2_PREFACE.length);
                    acc = Buffer.alloc(0);
                }

                const frames = parser.push(wireData);
                for (const frame of frames) {
                    if (frame.type === H2_FRAME.SETTINGS) {
                        if ((frame.flags & H2_FLAGS.ACK) === 0) {
                            socket.write(encodeSettingsFrame([], true));
                        } else {
                            serverMetrics.settingsAcked = true;
                        }
                    } else if (frame.type === H2_FRAME.WINDOW_UPDATE) {
                        serverMetrics.windowUpdates++;
                    } else if (frame.type === H2_FRAME.GOAWAY) {
                        serverMetrics.goawayReceived = true;
                        socket.end();
                    } else if (frame.type === H2_FRAME.HEADERS) {
                        const headers = serverDecoderHpack.decodeHeaders(frame.payload);
                        streamState.set(frame.streamId, { headers, bodyChunks: [] });
                        if (frame.flags & H2_FLAGS.END_STREAM) {
                            respondToStream(frame.streamId);
                        }
                    } else if (frame.type === H2_FRAME.DATA) {
                        const entry = streamState.get(frame.streamId);
                        if (entry) {
                            entry.bodyChunks.push(frame.payload);
                            if (frame.flags & H2_FLAGS.END_STREAM) {
                                respondToStream(frame.streamId);
                            }
                        }
                    }
                }
            });

            function respondToStream(streamId) {
                const req = streamState.get(streamId);
                if (!req) return;
                streamState.delete(streamId);
                serverMetrics.streamsHandled++;

                const respHeaders = serverEncoderHpack.encodeHeaders({
                    ':status': '200',
                    'content-type': 'application/json',
                    'x-netpulse-proto': 'h2'
                });
                const body = Buffer.from(
                    JSON.stringify({
                        streamId,
                        method: req.headers[':method'],
                        path: req.headers[':path'],
                        authSeen: Boolean(req.headers['authorization']),
                        bodyBytes: Buffer.concat(req.bodyChunks).length
                    }),
                    'utf8'
                );

                socket.write(encodeH2Frame(H2_FRAME.HEADERS, H2_FLAGS.END_HEADERS, streamId, respHeaders));
                socket.write(encodeH2Frame(H2_FRAME.DATA, H2_FLAGS.END_STREAM, streamId, body));
            }
        });

        server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, serverMetrics }));
    });
}

// === CLI Wire & HPACK Compression Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 12: Running HTTP/2 Binary Framing & HPACK Header Compression Inspector...\n");

        const { server, port, serverMetrics } = await startRawHttp2Server();
        const socket = net.connect({ host: '127.0.0.1', port });
        await new Promise((res) => socket.once('connect', res));

        const clientEncoderHpack = new HpackContext();
        const clientDecoderHpack = new HpackContext();
        const parser = new H2FrameParser();
        const telemetry = [];

        // Step 1: Transmit 24-byte HTTP/2 Preface + Client SETTINGS + Connection WINDOW_UPDATE (+65535)
        socket.write(HTTP2_PREFACE);
        socket.write(encodeSettingsFrame([[H2_SETTINGS.ENABLE_PUSH, 0]]));
        socket.write(encodeWindowUpdateFrame(0, 65535));

        const commonHeaders = {
            ':method': 'GET',
            ':scheme': 'https',
            ':authority': 'api.netpulse.io',
            ':path': '/v1/telemetry/nodes',
            'authorization': 'Bearer np_live_9f8a7b6c5d4e3f2a1b0c',
            'user-agent': 'NetPulse-H2-Engine/2.0',
            'accept-encoding': 'gzip, deflate'
        };

        const rawHttp1Size =
            Object.entries(commonHeaders)
                .map(([k, v]) => `${k}: ${v}\r\n`)
                .join('').length + 4;

        // Stream #1 (Cold HPACK Dynamic Table -> populates dynamic entries)
        const hpackStream1 = clientEncoderHpack.encodeHeaders(commonHeaders);
        socket.write(encodeH2Frame(H2_FRAME.HEADERS, H2_FLAGS.END_HEADERS | H2_FLAGS.END_STREAM, 1, hpackStream1));

        // Stream #3 (Warm HPACK Dynamic Table -> reuses indexed dynamic entries!)
        const stream3Headers = { ...commonHeaders, ':path': '/v1/telemetry/health' };
        const hpackStream3 = clientEncoderHpack.encodeHeaders(stream3Headers);
        socket.write(encodeH2Frame(H2_FRAME.HEADERS, H2_FLAGS.END_HEADERS | H2_FLAGS.END_STREAM, 3, hpackStream3));

        // Stream #5 (POST with HEADERS + DATA frames)
        const stream5Headers = { ...commonHeaders, ':method': 'POST', ':path': '/v1/telemetry/ingest' };
        const hpackStream5 = clientEncoderHpack.encodeHeaders(stream5Headers);
        const postBody = Buffer.from('{"node":"edge-01","rttMs":4.2}', 'utf8');
        socket.write(encodeH2Frame(H2_FRAME.HEADERS, H2_FLAGS.END_HEADERS, 5, hpackStream5));
        socket.write(encodeH2Frame(H2_FRAME.DATA, H2_FLAGS.END_STREAM, 5, postBody));

        const responses = new Map();
        await new Promise((resolve) => {
            socket.on('data', (chunk) => {
                const frames = parser.push(chunk);
                for (const frame of frames) {
                    if (frame.type === H2_FRAME.SETTINGS && (frame.flags & H2_FLAGS.ACK) === 0) {
                        socket.write(encodeSettingsFrame([], true));
                    } else if (frame.type === H2_FRAME.HEADERS) {
                        const decoded = clientDecoderHpack.decodeHeaders(frame.payload);
                        responses.set(frame.streamId, { headers: decoded, body: '' });
                    } else if (frame.type === H2_FRAME.DATA) {
                        const entry = responses.get(frame.streamId);
                        if (entry) entry.body += frame.payload.toString('utf8');
                        if (responses.size === 3 && [...responses.values()].every((r) => r.body.length > 0)) {
                            resolve();
                        }
                    }
                }
            });
        });

        // Graceful shutdown via GOAWAY (0x07)
        socket.write(encodeGoawayFrame(5, 0));
        await new Promise((r) => setTimeout(r, 20));

        const savings1 = (((rawHttp1Size - hpackStream1.length) / rawHttp1Size) * 100).toFixed(1);
        const savings3 = (((rawHttp1Size - hpackStream3.length) / rawHttp1Size) * 100).toFixed(1);
        const savings5 = (((rawHttp1Size - hpackStream5.length) / rawHttp1Size) * 100).toFixed(1);

        telemetry.push(
            {
                Stream: 'Stream #1 (GET Cold)',
                RawHTTP1Bytes: `${rawHttp1Size}B`,
                HPACKWireBytes: `${hpackStream1.length}B`,
                HeaderCompression: `-${savings1}%`,
                DynamicTableEntries: clientEncoderHpack.dynamicTable.length,
                ServerStatus: `${responses.get(1).headers[':status']} OK`
            },
            {
                Stream: 'Stream #3 (GET Warm)',
                RawHTTP1Bytes: `${rawHttp1Size}B`,
                HPACKWireBytes: `${hpackStream3.length}B`,
                HeaderCompression: `-${savings3}%`,
                DynamicTableEntries: clientEncoderHpack.dynamicTable.length,
                ServerStatus: `${responses.get(3).headers[':status']} OK`
            },
            {
                Stream: 'Stream #5 (POST + DATA)',
                RawHTTP1Bytes: `${rawHttp1Size}B`,
                HPACKWireBytes: `${hpackStream5.length}B`,
                HeaderCompression: `-${savings5}%`,
                DynamicTableEntries: clientEncoderHpack.dynamicTable.length,
                ServerStatus: `${responses.get(5).headers[':status']} OK (${JSON.parse(responses.get(5).body).bodyBytes}B body)`
            }
        );

        console.log("HTTP/2 Binary Framing & HPACK Header Compression Telemetry:");
        console.table(telemetry);

        console.log(`\nConnection Control Telemetry: Preface24B=${serverMetrics.prefaceVerified ? '✅' : '❌'} | SettingsACK=${serverMetrics.settingsAcked ? '✅' : '❌'} | WindowUpdates=${serverMetrics.windowUpdates} | StreamsHandled=${serverMetrics.streamsHandled} | GoAwayClean=${serverMetrics.goawayReceived ? '✅' : '❌'}`);
        console.log("Insight: Once Stream #1 populates the HPACK dynamic table with :authority and authorization tokens, subsequent HTTP/2 streams compress identical headers into single-byte dynamic indices—slashing header overhead by over 85%!");

        socket.destroy();
        server.close();
    })();
}

module.exports = { HpackContext, H2FrameParser, encodeH2Frame, encodeSettingsFrame, encodeWindowUpdateFrame, encodeGoawayFrame };
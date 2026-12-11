/**
 * NetPulse Day 17: Zero-Dependency gRPC Wire Protocol & Protobuf Codec over HTTP/2
 * Features:
 *  - Base-128 Protobuf Varint encoder/decoder + Wire Type 0 (VARINT) & Wire Type 2 (LEN) field tags
 *  - gRPC 5-byte Length-Prefixed Message Framing ([Compressed:1B][Length:4B BE][ProtobufPayload])
 *  - Native node:http2 gRPC Server & Client supporting Unary RPC, Server-Streaming RPC, and HTTP/2 TRAILERS
 *  - Wire size comparison: JSON payload bytes vs binary Protobuf + gRPC frame bytes
 */

const http2 = require('http2');

const WIRE_TYPE = {
    VARINT: 0,
    LEN: 2
};

const GRPC_STATUS = {
    OK: 0,
    INVALID_ARGUMENT: 3,
    NOT_FOUND: 5,
    INTERNAL: 13
};

// === Protobuf Base-128 Varint & Field Codec ===
function encodeVarint(num) {
    let value = BigInt(num);
    const bytes = [];
    while (value > 0x7fn) {
        bytes.push(Number((value & 0x7fn) | 0x80n));
        value >>= 7n;
    }
    bytes.push(Number(value & 0x7fn));
    return Buffer.from(bytes);
}

function decodeVarint(buf, offset = 0) {
    let result = 0n;
    let shift = 0n;
    let pos = offset;

    while (pos < buf.length) {
        const byte = buf[pos++];
        result |= BigInt(byte & 0x7f) << shift;
        if ((byte & 0x80) === 0) {
            return { value: Number(result), nextOffset: pos };
        }
        shift += 7n;
    }
    throw new Error('PROTOBUF_TRUNCATED_VARINT');
}

function encodeProtoFields(schema, obj) {
    const chunks = [];
    for (const [fieldName, spec] of Object.entries(schema)) {
        const val = obj[fieldName];
        if (val === undefined || val === null) continue;

        const tag = (spec.id << 3) | spec.type;
        chunks.push(encodeVarint(tag));

        if (spec.type === WIRE_TYPE.VARINT) {
            chunks.push(encodeVarint(typeof val === 'boolean' ? (val ? 1 : 0) : val));
        } else if (spec.type === WIRE_TYPE.LEN) {
            const raw = Buffer.isBuffer(val) ? val : Buffer.from(String(val), 'utf8');
            chunks.push(encodeVarint(raw.length), raw);
        }
    }
    return Buffer.concat(chunks);
}

function decodeProtoFields(schema, buf) {
    const byId = new Map();
    for (const [name, spec] of Object.entries(schema)) {
        byId.set(spec.id, { name, ...spec });
    }

    const out = {};
    let pos = 0;
    while (pos < buf.length) {
        const { value: tag, nextOffset } = decodeVarint(buf, pos);
        pos = nextOffset;
        const fieldId = tag >>> 3;
        const wireType = tag & 0x07;
        const spec = byId.get(fieldId);

        if (wireType === WIRE_TYPE.VARINT) {
            const decoded = decodeVarint(buf, pos);
            pos = decoded.nextOffset;
            if (spec) out[spec.name] = decoded.value;
        } else if (wireType === WIRE_TYPE.LEN) {
            const lenDec = decodeVarint(buf, pos);
            pos = lenDec.nextOffset;
            const slice = buf.subarray(pos, pos + lenDec.value);
            pos += lenDec.value;
            if (spec) out[spec.name] = slice.toString('utf8');
        } else {
            throw new Error(`UNSUPPORTED_PROTO_WIRE_TYPE:${wireType}`);
        }
    }
    return out;
}

// === gRPC 5-Byte Length-Prefixed Message Framer ===
function encodeGrpcFrame(protoBuf, compressed = 0) {
    const header = Buffer.alloc(5);
    header[0] = compressed ? 1 : 0;
    header.writeUInt32BE(protoBuf.length, 1);
    return Buffer.concat([header, protoBuf]);
}

class GrpcStreamFramer {
    constructor() {
        this.buffer = Buffer.alloc(0);
    }

    push(chunk) {
        this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
        const messages = [];

        while (this.buffer.length >= 5) {
            const compressed = this.buffer[0];
            const msgLen = this.buffer.readUInt32BE(1);
            if (this.buffer.length < 5 + msgLen) break;

            const payload = this.buffer.subarray(5, 5 + msgLen);
            this.buffer = this.buffer.subarray(5 + msgLen);
            messages.push({ compressed, payload });
        }
        return messages;
    }
}

// === Protobuf Message Schemas ===
const TELEMETRY_REQ_SCHEMA = {
    nodeId: { id: 1, type: WIRE_TYPE.LEN },
    region: { id: 2, type: WIRE_TYPE.LEN },
    sampleCount: { id: 3, type: WIRE_TYPE.VARINT }
};

const TELEMETRY_RES_SCHEMA = {
    nodeId: { id: 1, type: WIRE_TYPE.LEN },
    cpuPct: { id: 2, type: WIRE_TYPE.VARINT },
    activeSockets: { id: 3, type: WIRE_TYPE.VARINT },
    statusTag: { id: 4, type: WIRE_TYPE.LEN }
};

// === Native HTTP/2 gRPC Service ===
function startGrpcServer() {
    const metrics = {
        unaryCalls: 0,
        streamCalls: 0,
        framesSent: 0,
        notFoundErrors: 0
    };

    return new Promise((resolve) => {
        const server = http2.createServer();

        server.on('stream', (stream, headers) => {
            const methodPath = headers[':path'];
            const framer = new GrpcStreamFramer();
            const reqMessages = [];

            stream.on('data', (chunk) => {
                for (const frame of framer.push(chunk)) {
                    reqMessages.push(decodeProtoFields(TELEMETRY_REQ_SCHEMA, frame.payload));
                }
            });

            stream.on('end', () => {
                const reqObj = reqMessages[0] || {};

                // Route 1: Unary RPC (/netpulse.v1.TelemetryService/GetNodeSnapshot)
                if (methodPath === '/netpulse.v1.TelemetryService/GetNodeSnapshot') {
                    if (reqObj.nodeId === 'unknown-node') {
                        metrics.notFoundErrors++;
                        stream.respond(
                            { ':status': 200, 'content-type': 'application/grpc+proto' },
                            { waitForTrailers: true }
                        );
                        stream.on('wantTrailers', () => {
                            stream.sendTrailers({
                                'grpc-status': String(GRPC_STATUS.NOT_FOUND),
                                'grpc-message': 'NODE_ID_NOT_REGISTERED'
                            });
                        });
                        stream.end();
                        return;
                    }

                    metrics.unaryCalls++;
                    const respProto = encodeProtoFields(TELEMETRY_RES_SCHEMA, {
                        nodeId: reqObj.nodeId,
                        cpuPct: 42,
                        activeSockets: 18420,
                        statusTag: 'HEALTHY'
                    });

                    stream.respond(
                        { ':status': 200, 'content-type': 'application/grpc+proto' },
                        { waitForTrailers: true }
                    );
                    stream.on('wantTrailers', () => {
                        stream.sendTrailers({
                            'grpc-status': String(GRPC_STATUS.OK),
                            'grpc-message': 'OK'
                        });
                    });
                    metrics.framesSent++;
                    stream.end(encodeGrpcFrame(respProto));
                    return;
                }

                // Route 2: Server-Streaming RPC (/netpulse.v1.TelemetryService/StreamMetrics)
                if (methodPath === '/netpulse.v1.TelemetryService/StreamMetrics') {
                    metrics.streamCalls++;
                    const count = reqObj.sampleCount || 3;

                    stream.respond(
                        { ':status': 200, 'content-type': 'application/grpc+proto' },
                        { waitForTrailers: true }
                    );
                    stream.on('wantTrailers', () => {
                        stream.sendTrailers({
                            'grpc-status': String(GRPC_STATUS.OK),
                            'grpc-message': 'STREAM_COMPLETE'
                        });
                    });

                    for (let i = 1; i <= count; i++) {
                        const frameProto = encodeProtoFields(TELEMETRY_RES_SCHEMA, {
                            nodeId: reqObj.nodeId,
                            cpuPct: 35 + i * 4,
                            activeSockets: 18000 + i * 250,
                            statusTag: `TICK_${i}`
                        });
                        metrics.framesSent++;
                        stream.write(encodeGrpcFrame(frameProto));
                    }
                    stream.end();
                    return;
                }

                stream.respond({ ':status': 200, 'content-type': 'application/grpc+proto', 'grpc-status': '12' });
                stream.end();
            });
        });

        server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, metrics }));
    });
}

function callGrpcMethod(clientSession, path, reqPayloadObj) {
    return new Promise((resolve, reject) => {
        const encodedReq = encodeProtoFields(TELEMETRY_REQ_SCHEMA, reqPayloadObj);
        const grpcWireReq = encodeGrpcFrame(encodedReq);

        const req = clientSession.request({
            ':method': 'POST',
            ':path': path,
            'content-type': 'application/grpc+proto',
            'te': 'trailers'
        });

        const framer = new GrpcStreamFramer();
        const messages = [];
        let trailers = {};

        req.on('data', (chunk) => {
            for (const frame of framer.push(chunk)) {
                messages.push(decodeProtoFields(TELEMETRY_RES_SCHEMA, frame.payload));
            }
        });

        req.on('trailers', (t) => {
            trailers = t;
        });

        req.on('end', () => {
            resolve({
                messages,
                grpcStatus: trailers['grpc-status'] || '0',
                grpcMessage: trailers['grpc-message'] || 'OK',
                reqProtoBytes: encodedReq.length
            });
        });

        req.on('error', reject);
        req.end(grpcWireReq);
    });
}

// === CLI Unary, Server-Streaming & Protobuf vs JSON Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 17: Running Zero-Dependency gRPC Wire Protocol & Protobuf Engine over HTTP/2...\n");

        const { server, port, metrics } = await startGrpcServer();
        const client = http2.connect(`http://127.0.0.1:${port}`);
        await new Promise((res) => client.once('connect', res));

        const telemetry = [];

        // 1. Unary RPC + JSON vs Protobuf Wire Comparison
        const sampleReqObj = { nodeId: 'edge-mumbai-01', region: 'ap-south-1', sampleCount: 1 };
        const jsonReqBytes = Buffer.byteLength(JSON.stringify(sampleReqObj), 'utf8');
        const unaryRes = await callGrpcMethod(client, '/netpulse.v1.TelemetryService/GetNodeSnapshot', sampleReqObj);
        const sampleRespObj = unaryRes.messages[0];
        const jsonRespBytes = Buffer.byteLength(JSON.stringify(sampleRespObj), 'utf8');
        const protoRespBytes = encodeProtoFields(TELEMETRY_RES_SCHEMA, sampleRespObj).length;
        const savingsPct = (((jsonRespBytes - protoRespBytes) / jsonRespBytes) * 100).toFixed(1);

        telemetry.push({
            RPCCall: '1. Unary GetNodeSnapshot',
            StreamFrames: `${unaryRes.messages.length} frame`,
            JSONBytes: `${jsonReqBytes}B -> ${jsonRespBytes}B`,
            ProtobufBytes: `${unaryRes.reqProtoBytes}B -> ${protoRespBytes}B (-${savingsPct}%)`,
            GrpcTrailerStatus: `${unaryRes.grpcStatus} (${unaryRes.grpcMessage})`,
            DecodedOutput: `${sampleRespObj.nodeId} | CPU=${sampleRespObj.cpuPct}%`
        });

        // 2. Server-Streaming RPC (3 length-prefixed Protobuf frames over 1 HTTP/2 stream)
        const streamRes = await callGrpcMethod(client, '/netpulse.v1.TelemetryService/StreamMetrics', {
            nodeId: 'edge-mumbai-01',
            region: 'ap-south-1',
            sampleCount: 3
        });
        telemetry.push({
            RPCCall: '2. Server-Stream Metrics',
            StreamFrames: `${streamRes.messages.length} frames`,
            JSONBytes: `${jsonRespBytes * 3}B (3x JSON)`,
            ProtobufBytes: `${protoRespBytes * 3}B (3x Proto)`,
            GrpcTrailerStatus: `${streamRes.grpcStatus} (${streamRes.grpcMessage})`,
            DecodedOutput: streamRes.messages.map((m) => `${m.statusTag}:${m.cpuPct}%`).join(', ')
        });

        // 3. Canonical gRPC Error via HTTP/2 Trailers (NOT_FOUND = 5)
        const errRes = await callGrpcMethod(client, '/netpulse.v1.TelemetryService/GetNodeSnapshot', {
            nodeId: 'unknown-node',
            region: 'ap-south-1',
            sampleCount: 1
        });
        telemetry.push({
            RPCCall: '3. Unknown Node Error',
            StreamFrames: `${errRes.messages.length} frames`,
            JSONBytes: '-',
            ProtobufBytes: `${errRes.reqProtoBytes}B req`,
            GrpcTrailerStatus: `${errRes.grpcStatus} (${errRes.grpcMessage})`,
            DecodedOutput: 'Handled via HTTP/2 Trailers'
        });

        console.log("gRPC over HTTP/2 & Binary Protobuf Varint Framing Telemetry:");
        console.table(telemetry);

        console.log(`\ngRPC Wire Summary: UnaryCalls=${metrics.unaryCalls} | StreamCalls=${metrics.streamCalls} | FramesSent=${metrics.framesSent} | NotFoundTrailers=${metrics.notFoundErrors}`);
        console.log("Insight: gRPC eliminates JSON key overhead via Base-128 Protobuf field tags, packs multiple length-prefixed binary frames into a single HTTP/2 stream, and reports canonical RPC status codes in HTTP/2 trailing headers!");

        client.close();
        server.close();
    })();
}

module.exports = { encodeVarint, decodeVarint, encodeProtoFields, decodeProtoFields, encodeGrpcFrame, GrpcStreamFramer };
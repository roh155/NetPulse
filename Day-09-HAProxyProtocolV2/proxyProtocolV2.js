 /**
 * NetPulse Day 9: Binary HAProxy PROXY Protocol v2 Header Parser & Injector
 * Features:
 *  - Exact 12-byte binary signature + 16-byte v2 preamble encoder/decoder
 *  - Supports PROXY (0x21) & LOCAL (0x20) commands, IPv4/TCP (0x11) & IPv6/TCP (0x21)
 *  - Optional TLV (Type-Length-Value) extension parsing (e.g., PP2_TYPE_AUTHORITY SNI)
 *  - End-to-end L4 Edge Proxy -> Backend stream pipeline preserving coalesced app bytes
 */

const net = require('net');

// Exact 12-byte HAProxy PROXY Protocol v2 Binary Signature
const PP2_SIGNATURE = Buffer.from([
    0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a
]);

const PP2_VERSION = 0x20;
const PP2_CMD = {
    LOCAL: 0x00,
    PROXY: 0x01
};

const PP2_FAM_PROTO = {
    UNSPEC: 0x00,
    TCP4: 0x11, // AF_INET (1) + STREAM (1)
    TCP6: 0x21  // AF_INET6 (2) + STREAM (1)
};

const PP2_TLV = {
    ALPN: 0x01,
    AUTHORITY: 0x02,
    UNIQUE_ID: 0x05
};

function ipv4ToBuffer(ip) {
    return Buffer.from(ip.split('.').map(Number));
}

function bufferToIpv4(buf) {
    return `${buf[0]}.${buf[1]}.${buf[2]}.${buf[3]}`;
}

function ipv6ToBuffer(ip) {
    const parts = ip.split('::');
    const left = parts[0] ? parts[0].split(':').filter(Boolean) : [];
    const right = parts[1] ? parts[1].split(':').filter(Boolean) : [];
    const missing = 8 - (left.length + right.length);
    const fullGroups = [...left, ...Array(missing).fill('0'), ...right];
    const out = Buffer.alloc(16);
    fullGroups.forEach((hex, idx) => {
        out.writeUInt16BE(parseInt(hex, 16) || 0, idx * 2);
    });
    return out;
}

function bufferToIpv6(buf) {
    const groups = [];
    for (let i = 0; i < 16; i += 2) {
        groups.push(buf.readUInt16BE(i).toString(16));
    }
    return groups.join(':');
}

// === Binary PROXY Protocol v2 Header Encoder ===
function encodeProxyV2Header({ command = 'PROXY', family = 'TCP4', srcIp, srcPort, dstIp, dstPort, tlvs = [] }) {
    const verCmd = PP2_VERSION | (command === 'LOCAL' ? PP2_CMD.LOCAL : PP2_CMD.PROXY);
    let famProto = PP2_FAM_PROTO.UNSPEC;
    let addrBlock = Buffer.alloc(0);

    if (command === 'PROXY' && family === 'TCP4') {
        famProto = PP2_FAM_PROTO.TCP4;
        addrBlock = Buffer.alloc(12);
        ipv4ToBuffer(srcIp).copy(addrBlock, 0);
        ipv4ToBuffer(dstIp).copy(addrBlock, 4);
        addrBlock.writeUInt16BE(srcPort, 8);
        addrBlock.writeUInt16BE(dstPort, 10);
    } else if (command === 'PROXY' && family === 'TCP6') {
        famProto = PP2_FAM_PROTO.TCP6;
        addrBlock = Buffer.alloc(36);
        ipv6ToBuffer(srcIp).copy(addrBlock, 0);
        ipv6ToBuffer(dstIp).copy(addrBlock, 16);
        addrBlock.writeUInt16BE(srcPort, 32);
        addrBlock.writeUInt16BE(dstPort, 34);
    }

    // Encode optional Type-Length-Value (TLV) extensions
    const tlvBuffers = tlvs.map(({ type, value }) => {
        const valBuf = Buffer.isBuffer(value) ? value : Buffer.from(String(value), 'utf8');
        const entry = Buffer.alloc(3 + valBuf.length);
        entry.writeUInt8(type, 0);
        entry.writeUInt16BE(valBuf.length, 1);
        valBuf.copy(entry, 3);
        return entry;
    });

    const variablePayload = Buffer.concat([addrBlock, ...tlvBuffers]);
    const fixedHeader = Buffer.alloc(16);
    PP2_SIGNATURE.copy(fixedHeader, 0);
    fixedHeader.writeUInt8(verCmd, 12);
    fixedHeader.writeUInt8(famProto, 13);
    fixedHeader.writeUInt16BE(variablePayload.length, 14);

    return Buffer.concat([fixedHeader, variablePayload]);
}

// === Binary PROXY Protocol v2 Header Parser ===
function parseProxyV2Header(buffer) {
    if (buffer.length < 16) return null; // Need more bytes

    if (!buffer.subarray(0, 12).equals(PP2_SIGNATURE)) {
        throw new Error('INVALID_PP2_SIGNATURE');
    }

    const verCmd = buffer.readUInt8(12);
    const version = verCmd & 0xf0;
    const cmdCode = verCmd & 0x0f;
    if (version !== PP2_VERSION) {
        throw new Error(`UNSUPPORTED_PP2_VERSION: 0x${version.toString(16)}`);
    }

    const famProto = buffer.readUInt8(13);
    const payloadLen = buffer.readUInt16BE(14);
    const totalHeaderBytes = 16 + payloadLen;

    if (buffer.length < totalHeaderBytes) return null; // Wait for remaining address/TLV bytes

    const command = cmdCode === PP2_CMD.LOCAL ? 'LOCAL' : 'PROXY';
    let offset = 16;
    let family = 'UNSPEC';
    let srcIp = null;
    let dstIp = null;
    let srcPort = null;
    let dstPort = null;

    if (command === 'PROXY' && famProto === PP2_FAM_PROTO.TCP4) {
        family = 'TCP4';
        srcIp = bufferToIpv4(buffer.subarray(offset, offset + 4));
        dstIp = bufferToIpv4(buffer.subarray(offset + 4, offset + 8));
        srcPort = buffer.readUInt16BE(offset + 8);
        dstPort = buffer.readUInt16BE(offset + 10);
        offset += 12;
    } else if (command === 'PROXY' && famProto === PP2_FAM_PROTO.TCP6) {
        family = 'TCP6';
        srcIp = bufferToIpv6(buffer.subarray(offset, offset + 16));
        dstIp = bufferToIpv6(buffer.subarray(offset + 16, offset + 32));
        srcPort = buffer.readUInt16BE(offset + 32);
        dstPort = buffer.readUInt16BE(offset + 34);
        offset += 36;
    }

    const tlvs = {};
    while (offset + 3 <= totalHeaderBytes) {
        const tlvType = buffer.readUInt8(offset);
        const tlvLen = buffer.readUInt16BE(offset + 1);
        const tlvVal = buffer.subarray(offset + 3, offset + 3 + tlvLen).toString('utf8');
        if (tlvType === PP2_TLV.AUTHORITY) tlvs.authority = tlvVal;
        else if (tlvType === PP2_TLV.ALPN) tlvs.alpn = tlvVal;
        else if (tlvType === PP2_TLV.UNIQUE_ID) tlvs.uniqueId = tlvVal;
        offset += 3 + tlvLen;
    }

    return {
        headerBytes: totalHeaderBytes,
        command,
        family,
        srcIp,
        srcPort,
        dstIp,
        dstPort,
        tlvs,
        leftoverPayload: buffer.subarray(totalHeaderBytes)
    };
}

// === Backend Service Accepting PROXY Protocol v2 Connections ===
function startProxyAwareBackend() {
    return new Promise((resolve) => {
        const server = net.createServer((socket) => {
            let acc = Buffer.alloc(0);
            let parsedMeta = null;

            const onData = (chunk) => {
                if (!parsedMeta) {
                    acc = Buffer.concat([acc, chunk]);
                    try {
                        const result = parseProxyV2Header(acc);
                        if (!result) return; // Wait for full v2 header
                        parsedMeta = result;

                        if (parsedMeta.command === 'LOCAL') {
                            socket.end(
                                JSON.stringify({
                                    osSocketPeer: `${socket.remoteAddress}:${socket.remotePort}`,
                                    pp2Command: 'LOCAL',
                                    recoveredClient: 'LB_HEALTH_PROBE',
                                    authoritySNI: '-',
                                    appMessage: 'PONG'
                                })
                            );
                            return;
                        }

                        if (parsedMeta.leftoverPayload.length > 0) {
                            handleAppData(parsedMeta.leftoverPayload);
                        }
                    } catch (err) {
                        socket.destroy();
                    }
                } else {
                    handleAppData(chunk);
                }
            };

            const handleAppData = (appBuf) => {
                const msg = appBuf.toString('utf8').trim();
                const response = {
                    osSocketPeer: `${socket.remoteAddress}:${socket.remotePort}`,
                    pp2Command: `${parsedMeta.command} (${parsedMeta.family})`,
                    recoveredClient: `${parsedMeta.srcIp}:${parsedMeta.srcPort}`,
                    authoritySNI: parsedMeta.tlvs.authority || '-',
                    appMessage: msg
                };
                socket.end(JSON.stringify(response));
            };

            socket.on('data', onData);
        });

        server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port }));
    });
}

// === CLI Wire Verification ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 9: Running Binary HAProxy PROXY Protocol v2 Header Injector & Parser...\n");

        const { server: backend, port: backendPort } = await startProxyAwareBackend();

        const sendThroughL4Proxy = (pp2Spec, appPayload = '') =>
            new Promise((resolve, reject) => {
                const headerBuf = encodeProxyV2Header(pp2Spec);
                const sock = net.connect({ host: '127.0.0.1', port: backendPort }, () => {
                    // Coalesce PROXY v2 header + initial application bytes in a single write
                    const wireFrame = appPayload
                        ? Buffer.concat([headerBuf, Buffer.from(appPayload, 'utf8')])
                        : headerBuf;
                    sock.write(wireFrame);
                });

                let raw = '';
                sock.setEncoding('utf8');
                sock.on('data', (d) => (raw += d));
                sock.on('end', () => {
                    const parsed = JSON.parse(raw);
                    resolve({
                        WireHeaderBytes: `${headerBuf.length}B`,
                        OSSocketPeer: parsed.osSocketPeer,
                        PP2FrameType: parsed.pp2Command,
                        RecoveredTrueClient: parsed.recoveredClient,
                        TLV_Authority: parsed.authoritySNI,
                        AppPayload: parsed.appMessage
                    });
                });
                sock.once('error', reject);
            });

        const results = [
            // Case 1: IPv4 Client behind L4 Load Balancer + Authority SNI TLV
            await sendThroughL4Proxy(
                {
                    command: 'PROXY',
                    family: 'TCP4',
                    srcIp: '203.0.113.42',
                    srcPort: 54120,
                    dstIp: '10.0.1.15',
                    dstPort: 443,
                    tlvs: [{ type: PP2_TLV.AUTHORITY, value: 'api.netpulse.io' }]
                },
                'GET /v1/edge/status'
            ),
            // Case 2: IPv6 Client behind L4 Load Balancer + Authority SNI TLV
            await sendThroughL4Proxy(
                {
                    command: 'PROXY',
                    family: 'TCP6',
                    srcIp: '2001:db8:85a3::8a2e:370:7334',
                    srcPort: 61004,
                    dstIp: '2001:db8::1',
                    dstPort: 443,
                    tlvs: [{ type: PP2_TLV.AUTHORITY, value: 'mesh.netpulse.io' }]
                },
                'POST /v1/telemetry/ingest'
            ),
            // Case 3: Load Balancer Health Check using LOCAL (0x20) command
            await sendThroughL4Proxy({
                command: 'LOCAL',
                family: 'UNSPEC'
            })
        ];

        console.log("HAProxy PROXY Protocol v2 Wire Decoding & Source-IP Recovery Telemetry:");
        console.table(results);

        console.log("\nInsight: Even though the backend OS socket only sees 127.0.0.1 (the L4 proxy), the 16-byte binary PROXY v2 preamble + TLV block recovers the true IPv4/IPv6 client identity and TLS SNI authority without decrypting L7 traffic!");
        backend.close();
    })();
}

module.exports = { encodeProxyV2Header, parseProxyV2Header, PP2_TLV };
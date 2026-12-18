/**
 * NetPulse Day 24: Zero-Dependency TLS/SSL SNI Passthrough Router & ClientHello Wire Parser
 * Features:
 *  - Binary TLS ClientHello parser (RFC 5246 / RFC 8446 / RFC 6066 Extension 0x0000 SNI)
 *  - Fragmented TCP header guard (buffers safely when ClientHello splits < 43B across packets)
 *  - Zero-decryption Layer-4.5 TCP passthrough: routes by SNI without holding backend private keys
 *  - Replays peeked ClientHello bytes verbatim and splices encrypted TCP streams bidirectionally
 */

const net = require('net');
const tls = require('tls');

// === RFC 6066 Binary TLS ClientHello SNI Extractor ===
function extractTlsSni(buf) {
    // Wait until at least the 5-byte TLS record header arrives
    if (!buf || buf.length < 5) return { incomplete: true };

    // ContentType 0x16 = Handshake
    if (buf[0] !== 0x16) return null;

    // Wait for minimum ClientHello body (record 5B + handshake 4B + version 2B + random 32B = 43B)
    if (buf.length < 43) return { incomplete: true };

    const recordLength = buf.readUInt16BE(3);
    if (buf.length < 5 + recordLength) {
        // Wait for more TCP bytes if ClientHello is fragmented across packets
        return { incomplete: true };
    }

    let pos = 5;
    // HandshakeType 0x01 = ClientHello
    if (buf[pos] !== 0x01) return null;
    pos += 4; // skip handshake type (1B) + length (3B)
    pos += 2; // skip legacy_version (2B)
    pos += 32; // skip client random (32B)

    // Session ID
    if (pos + 1 > buf.length) return null;
    const sessionIdLen = buf[pos++];
    pos += sessionIdLen;

    // Cipher Suites
    if (pos + 2 > buf.length) return null;
    const cipherSuitesLen = buf.readUInt16BE(pos);
    pos += 2 + cipherSuitesLen;

    // Compression Methods
    if (pos + 1 > buf.length) return null;
    const compMethodsLen = buf[pos++];
    pos += compMethodsLen;

    // Extensions Length
    if (pos + 2 > buf.length) return null;
    const extensionsLen = buf.readUInt16BE(pos);
    pos += 2;

    const extensionsEnd = Math.min(buf.length, pos + extensionsLen);
    while (pos + 4 <= extensionsEnd) {
        const extType = buf.readUInt16BE(pos);
        const extLen = buf.readUInt16BE(pos + 2);
        pos += 4;

        // Extension 0x0000 = server_name (SNI)
        if (extType === 0x0000) {
            if (pos + 2 > extensionsEnd) return null;
            const listLen = buf.readUInt16BE(pos);
            let listPos = pos + 2;
            const listEnd = Math.min(extensionsEnd, listPos + listLen);

            while (listPos + 3 <= listEnd) {
                const nameType = buf[listPos++];
                const nameLen = buf.readUInt16BE(listPos);
                listPos += 2;

                if (listPos + nameLen > listEnd) return null;
                // NameType 0x00 = host_name
                if (nameType === 0x00) {
                    const hostname = buf.subarray(listPos, listPos + nameLen).toString('utf8');
                    return { hostname };
                }
                listPos += nameLen;
            }
            return null;
        }
        pos += extLen;
    }

    return null;
}

// === Helper: Build a Synthetic Valid TLS ClientHello Record (No OpenSSL binary needed for CLI test) ===
function buildClientHelloPacket(hostname) {
    const hostBuf = Buffer.from(hostname, 'utf8');

    // ServerName extension (0x0000)
    const sniEntry = Buffer.alloc(1 + 2 + hostBuf.length);
    sniEntry[0] = 0x00; // host_name
    sniEntry.writeUInt16BE(hostBuf.length, 1);
    hostBuf.copy(sniEntry, 3);

    const sniList = Buffer.alloc(2 + sniEntry.length);
    sniList.writeUInt16BE(sniEntry.length, 0);
    sniEntry.copy(sniList, 2);

    const sniExt = Buffer.alloc(4 + sniList.length);
    sniExt.writeUInt16BE(0x0000, 0); // ext_type: server_name
    sniExt.writeUInt16BE(sniList.length, 2);
    sniList.copy(sniExt, 4);

    const extsBlock = Buffer.alloc(2 + sniExt.length);
    extsBlock.writeUInt16BE(sniExt.length, 0);
    sniExt.copy(extsBlock, 2);

    const version = Buffer.from([0x03, 0x03]); // TLS 1.2 legacy_version (used by TLS 1.3 too)
    const random = Buffer.alloc(32, 0xab);
    const sessionId = Buffer.from([0x00]); // len 0
    const cipherSuites = Buffer.from([0x00, 0x02, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    const compression = Buffer.from([0x01, 0x00]); // null compression

    const body = Buffer.concat([version, random, sessionId, cipherSuites, compression, extsBlock]);

    const handshakeHeader = Buffer.alloc(4);
    handshakeHeader[0] = 0x01; // ClientHello
    handshakeHeader.writeUIntBE(body.length, 1, 3);

    const handshakeMsg = Buffer.concat([handshakeHeader, body]);

    const recordHeader = Buffer.alloc(5);
    recordHeader[0] = 0x16; // Handshake
    recordHeader[1] = 0x03;
    recordHeader[2] = 0x01; // TLS 1.0 record layer
    recordHeader.writeUInt16BE(handshakeMsg.length, 3);

    return Buffer.concat([recordHeader, handshakeMsg]);
}

// === Zero-Decryption TLS SNI Passthrough Router ===
class NetPulseSniRouter {
    constructor(routeTable = {}) {
        // hostname -> { id, host, port, connections, bytesRelayed }
        this.routes = new Map();
        for (const [hostname, target] of Object.entries(routeTable)) {
            this.routes.set(hostname.toLowerCase(), {
                hostname: hostname.toLowerCase(),
                id: target.id,
                host: target.host || '127.0.0.1',
                port: target.port,
                connections: 0,
                bytesRelayed: 0
            });
        }
        this.server = null;
        this.metrics = {
            totalConnections: 0,
            sniRouted: 0,
            unknownSniBlocked: 0,
            totalBytesRelayed: 0
        };
    }

    handleClient(clientSocket) {
        this.metrics.totalConnections++;
        let peekBuffer = Buffer.alloc(0);
        let routed = false;

        const onFirstData = (chunk) => {
            if (routed) return;
            peekBuffer = Buffer.concat([peekBuffer, chunk]);

            const result = extractTlsSni(peekBuffer);
            if (result && result.incomplete) {
                return; // Wait for next TCP chunk
            }

            clientSocket.removeListener('data', onFirstData);

            const hostname = result?.hostname?.toLowerCase();
            const target = hostname ? this.routes.get(hostname) : null;

            if (!target) {
                this.metrics.unknownSniBlocked++;
                clientSocket.end(Buffer.from('TLS_ALERT_UNRECOGNIZED_NAME'));
                clientSocket.destroy();
                return;
            }

            routed = true;
            this.metrics.sniRouted++;
            target.connections++;

            const upstream = net.connect(target.port, target.host, () => {
                // Replay the exact untouched ClientHello bytes so end-to-end TLS completes with backend's key!
                upstream.write(peekBuffer);
                target.bytesRelayed += peekBuffer.length;
                this.metrics.totalBytesRelayed += peekBuffer.length;

                clientSocket.on('data', (c) => {
                    target.bytesRelayed += c.length;
                    this.metrics.totalBytesRelayed += c.length;
                });
                upstream.on('data', (c) => {
                    target.bytesRelayed += c.length;
                    this.metrics.totalBytesRelayed += c.length;
                });

                clientSocket.pipe(upstream);
                upstream.pipe(clientSocket);
            });

            upstream.on('error', () => clientSocket.destroy());
            clientSocket.on('error', () => upstream.destroy());
        };

        clientSocket.on('data', onFirstData);
        clientSocket.on('error', () => {});
    }

    start(port = 0) {
        return new Promise((resolve) => {
            this.server = net.createServer((sock) => this.handleClient(sock));
            this.server.listen(port, '127.0.0.1', () => resolve(this.server.address().port));
        });
    }

    stop() {
        if (this.server) this.server.close();
    }
}

// === Simulated Upstream Backend (Verifies untouched ClientHello SNI arrived!) ===
function startEncryptedBackend(id) {
    return new Promise((resolve) => {
        const server = net.createServer((sock) => {
            sock.once('data', (buf) => {
                const parsed = extractTlsSni(buf);
                const reply = Buffer.from(
                    `BACKEND=${id}|RECEIVED_SNI=${parsed?.hostname || 'NONE'}|PASSTHROUGH_BYTES=${buf.length}`
                );
                sock.end(reply);
            });
        });
        server.listen(0, '127.0.0.1', () => resolve({ id, server, port: server.address().port }));
    });
}

function sendSniProbe(routerPort, hostname, fragmentBytes = 0) {
    return new Promise((resolve) => {
        const pkt = buildClientHelloPacket(hostname);
        const socket = net.connect(routerPort, '127.0.0.1', () => {
            if (fragmentBytes > 0) {
                // Intentionally split ClientHello across 2 TCP packets!
                socket.write(pkt.subarray(0, fragmentBytes));
                setTimeout(() => socket.write(pkt.subarray(fragmentBytes)), 10);
            } else {
                socket.write(pkt);
            }
        });
        let raw = '';
        socket.on('data', (c) => (raw += c.toString('utf8')));
        socket.on('end', () => resolve({ raw, sentBytes: pkt.length }));
        socket.on('close', () => resolve({ raw: raw || 'CONNECTION_RESET', sentBytes: pkt.length }));
        socket.on('error', (err) => resolve({ raw: err.message, sentBytes: pkt.length }));
    });
}

// === CLI TLS SNI Passthrough Router Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 24: Running Zero-Dependency TLS/SSL SNI Passthrough Router...\n");

        const apiBackend = await startEncryptedBackend('tls-api-cluster');
        const authBackend = await startEncryptedBackend('tls-auth-vault');
        const grpcBackend = await startEncryptedBackend('tls-grpc-mesh');

        const router = new NetPulseSniRouter({
            'api.netpulse.internal': apiBackend,
            'auth.netpulse.internal': authBackend,
            'grpc.netpulse.internal': grpcBackend
        });
        const routerPort = await router.start(0);

        const tests = [
            { host: 'api.netpulse.internal', frag: 0, label: 'Standard ClientHello' },
            { host: 'auth.netpulse.internal', frag: 18, label: 'Split TCP ClientHello (18B frag)' },
            { host: 'grpc.netpulse.internal', frag: 0, label: 'gRPC mTLS Passthrough' },
            { host: 'evil.attacker.invalid', frag: 0, label: 'Unknown SNI Rejection' }
        ];

        const telemetry = [];
        for (const t of tests) {
            const res = await sendSniProbe(routerPort, t.host, t.frag);
            telemetry.push({
                SNIHostname: t.host,
                Scenario: t.label,
                ClientHelloBytes: `${res.sentBytes}B`,
                RouterAction: res.raw.includes('BACKEND=') ? '✅ Passthrough Routed' : '🛑 Blocked (Unknown SNI)',
                UpstreamReceipt: res.raw
            });
        }

        console.log("TLS ClientHello SNI Extraction & Zero-Decryption Passthrough Telemetry:");
        console.table(telemetry);

        console.log(`\nSNI Router Summary: TotalConns=${router.metrics.totalConnections} | Routed=${router.metrics.sniRouted} | UnknownBlocked=${router.metrics.unknownSniBlocked} | TotalBytesRelayed=${router.metrics.totalBytesRelayed}B`);
        console.log("Insight: Peeking at TLS Extension 0x0000 in the plaintext ClientHello lets an edge router dispatch multi-tenant encrypted traffic verbatim without holding a single backend private key!");

        router.stop();
        apiBackend.server.close();
        authBackend.server.close();
        grpcBackend.server.close();
    })();
}

module.exports = { extractTlsSni, buildClientHelloPacket, NetPulseSniRouter };
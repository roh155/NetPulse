/**
 * NetPulse Day 5: RFC 1928 Binary SOCKS5 Proxy Server
 * Features:
 *  - RFC 1928 binary greeting & auth-method negotiation (0x00 No-Auth & 0x02 User/Pass)
 *  - RFC 1929 Username/Password sub-negotiation with timing-safe credential check
 *  - Multi-ATYP CONNECT parser (0x01 IPv4, 0x03 Domain Name, 0x04 IPv6) + bidirectional TCP relay
 */

const net = require('net');
const crypto = require('crypto');

const SOCKS_VERSION = 0x05;
const AUTH_METHODS = {
    NO_AUTH: 0x00,
    USER_PASS: 0x02,
    NO_ACCEPTABLE: 0xff
};
const CMD = {
    CONNECT: 0x01
};
const ATYP = {
    IPV4: 0x01,
    DOMAIN: 0x03,
    IPV6: 0x04
};
const REP = {
    SUCCEEDED: 0x00,
    GENERAL_FAILURE: 0x01,
    CONN_REFUSED: 0x05,
    CMD_NOT_SUPPORTED: 0x07,
    ATYP_NOT_SUPPORTED: 0x08
};

function timingSafeMatch(inputStr, expectedStr) {
    const a = Buffer.from(inputStr, 'utf8');
    const b = Buffer.from(expectedStr, 'utf8');
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
}

// Buffered stream reader that safely preserves coalesced TCP handshake bytes
class BufferedSocketReader {
    constructor(socket) {
        this.socket = socket;
        this.buffer = Buffer.alloc(0);
        this.closed = false;
        this.error = null;
        this.waiter = null;

        this.onData = (chunk) => {
            this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
            this.flushWaiter();
        };
        this.onError = (err) => {
            this.error = err;
            this.flushWaiter();
        };
        this.onClose = () => {
            this.closed = true;
            this.flushWaiter();
        };

        socket.on('data', this.onData);
        socket.once('error', this.onError);
        socket.once('close', this.onClose);
    }

    flushWaiter() {
        if (!this.waiter) return;
        const { minBytes, resolve, reject } = this.waiter;
        if (this.buffer.length >= minBytes) {
            this.waiter = null;
            const out = this.buffer.subarray(0, minBytes);
            this.buffer = this.buffer.subarray(minBytes);
            resolve(out);
        } else if (this.error) {
            this.waiter = null;
            reject(this.error);
        } else if (this.closed) {
            this.waiter = null;
            reject(new Error('Socket closed unexpectedly during SOCKS5 handshake'));
        }
    }

    readExact(minBytes) {
        if (this.buffer.length >= minBytes) {
            const out = this.buffer.subarray(0, minBytes);
            this.buffer = this.buffer.subarray(minBytes);
            return Promise.resolve(out);
        }
        if (this.error) return Promise.reject(this.error);
        if (this.closed) return Promise.reject(new Error('Socket closed unexpectedly'));

        return new Promise((resolve, reject) => {
            this.waiter = { minBytes, resolve, reject };
        });
    }

    detach() {
        this.socket.off('data', this.onData);
        this.socket.off('error', this.onError);
        this.socket.off('close', this.onClose);
        const leftover = this.buffer;
        this.buffer = Buffer.alloc(0);
        return leftover;
    }
}

class NetPulseSOCKS5Server {
    constructor(options = {}) {
        this.credentials = options.credentials || null;
        this.dnsOverrides = options.dnsOverrides || new Map();
        this.server = null;
        this.metrics = {
            sessionsAccepted: 0,
            authSuccess: 0,
            authFailed: 0,
            bytesRelayed: 0
        };
    }

    buildReply(repCode, bindHost = '127.0.0.1', bindPort = 0) {
        const ipOctets = bindHost.split('.').map(Number);
        const reply = Buffer.alloc(10);
        reply[0] = SOCKS_VERSION;
        reply[1] = repCode;
        reply[2] = 0x00; // RSV
        reply[3] = ATYP.IPV4;
        reply[4] = ipOctets[0] || 127;
        reply[5] = ipOctets[1] || 0;
        reply[6] = ipOctets[2] || 0;
        reply[7] = ipOctets[3] || 1;
        reply.writeUInt16BE(bindPort, 8);
        return reply;
    }

    async handleClient(clientSocket) {
        this.metrics.sessionsAccepted++;
        const reader = new BufferedSocketReader(clientSocket);

        try {
            // === Stage 1: RFC 1928 Greeting & Method Selection ===
            const greetingHeader = await reader.readExact(2);
            if (greetingHeader[0] !== SOCKS_VERSION) {
                reader.detach();
                clientSocket.destroy();
                return;
            }
            const nMethods = greetingHeader[1];
            const methodsBuf = await reader.readExact(nMethods);
            const offeredMethods = [...methodsBuf];

            const requiredMethod = this.credentials ? AUTH_METHODS.USER_PASS : AUTH_METHODS.NO_AUTH;
            if (!offeredMethods.includes(requiredMethod)) {
                reader.detach();
                clientSocket.write(Buffer.from([SOCKS_VERSION, AUTH_METHODS.NO_ACCEPTABLE]));
                clientSocket.destroy();
                return;
            }

            clientSocket.write(Buffer.from([SOCKS_VERSION, requiredMethod]));

            // === Stage 2: RFC 1929 Username/Password Sub-Negotiation ===
            if (requiredMethod === AUTH_METHODS.USER_PASS) {
                const authHeader = await reader.readExact(2);
                const subVer = authHeader[0]; // Must be 0x01
                const uLen = authHeader[1];
                const uName = (await reader.readExact(uLen)).toString('utf8');
                const pLenBuf = await reader.readExact(1);
                const passwd = (await reader.readExact(pLenBuf[0])).toString('utf8');

                const valid =
                    subVer === 0x01 &&
                    timingSafeMatch(uName, this.credentials.username) &&
                    timingSafeMatch(passwd, this.credentials.password);

                if (!valid) {
                    this.metrics.authFailed++;
                    reader.detach();
                    clientSocket.write(Buffer.from([0x01, 0x01]));
                    clientSocket.end();
                    return;
                }

                this.metrics.authSuccess++;
                clientSocket.write(Buffer.from([0x01, 0x00]));
            }

            // === Stage 3: RFC 1928 CONNECT Request Parsing ===
            const reqHeader = await reader.readExact(4);
            const [ver, cmd, , atyp] = reqHeader;

            if (ver !== SOCKS_VERSION || cmd !== CMD.CONNECT) {
                reader.detach();
                clientSocket.write(this.buildReply(REP.CMD_NOT_SUPPORTED));
                clientSocket.destroy();
                return;
            }

            let targetHost;
            if (atyp === ATYP.IPV4) {
                const ipBuf = await reader.readExact(4);
                targetHost = `${ipBuf[0]}.${ipBuf[1]}.${ipBuf[2]}.${ipBuf[3]}`;
            } else if (atyp === ATYP.DOMAIN) {
                const lenBuf = await reader.readExact(1);
                const domainBuf = await reader.readExact(lenBuf[0]);
                const rawDomain = domainBuf.toString('ascii');
                targetHost = this.dnsOverrides.get(rawDomain) || rawDomain;
            } else if (atyp === ATYP.IPV6) {
                const ip6Buf = await reader.readExact(16);
                const groups = [];
                for (let i = 0; i < 16; i += 2) {
                    groups.push(ip6Buf.readUInt16BE(i).toString(16));
                }
                targetHost = groups.join(':');
            } else {
                reader.detach();
                clientSocket.write(this.buildReply(REP.ATYP_NOT_SUPPORTED));
                clientSocket.destroy();
                return;
            }

            const portBuf = await reader.readExact(2);
            const targetPort = portBuf.readUInt16BE(0);
            const pipelinedData = reader.detach();

            // === Stage 4: Dial Upstream Target & Establish Full-Duplex Tunnel ===
            const upstreamSocket = net.connect({ host: targetHost, port: targetPort }, () => {
                const localAddr = upstreamSocket.localAddress || '127.0.0.1';
                const localPort = upstreamSocket.localPort || 0;
                clientSocket.write(this.buildReply(REP.SUCCEEDED, localAddr, localPort));

                if (pipelinedData.length > 0) {
                    this.metrics.bytesRelayed += pipelinedData.length;
                    upstreamSocket.write(pipelinedData);
                }

                clientSocket.on('data', (c) => (this.metrics.bytesRelayed += c.length));
                upstreamSocket.on('data', (c) => (this.metrics.bytesRelayed += c.length));

                clientSocket.pipe(upstreamSocket);
                upstreamSocket.pipe(clientSocket);
            });

            upstreamSocket.once('error', () => {
                if (!clientSocket.destroyed) {
                    clientSocket.write(this.buildReply(REP.CONN_REFUSED));
                    clientSocket.destroy();
                }
            });

            const cleanup = () => {
                clientSocket.destroy();
                upstreamSocket.destroy();
            };
            clientSocket.once('close', cleanup);
            upstreamSocket.once('close', cleanup);
        } catch {
            reader.detach();
            if (!clientSocket.destroyed) clientSocket.destroy();
        }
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

// === SOCKS5 Binary Client Helper for Wire Verification ===
async function runSocks5TunnelClient({ proxyPort, username, password, atyp, targetHost, targetPort, payload }) {
    const t0 = performance.now();
    const sock = net.connect({ host: '127.0.0.1', port: proxyPort });
    await new Promise((res, rej) => {
        sock.once('connect', res);
        sock.once('error', rej);
    });
    const reader = new BufferedSocketReader(sock);

    // 1. Send Greeting
    const methods = username ? [AUTH_METHODS.NO_AUTH, AUTH_METHODS.USER_PASS] : [AUTH_METHODS.NO_AUTH];
    sock.write(Buffer.from([SOCKS_VERSION, methods.length, ...methods]));
    const methodChoice = await reader.readExact(2);

    // 2. Perform RFC 1929 Auth if selected
    if (methodChoice[1] === AUTH_METHODS.USER_PASS) {
        const uBuf = Buffer.from(username, 'utf8');
        const pBuf = Buffer.from(password, 'utf8');
        sock.write(Buffer.concat([
            Buffer.from([0x01, uBuf.length]),
            uBuf,
            Buffer.from([pBuf.length]),
            pBuf
        ]));
        const authRes = await reader.readExact(2);
        if (authRes[1] !== 0x00) {
            reader.detach();
            sock.destroy();
            return {
                ATYP: atyp === ATYP.IPV4 ? '0x01 (IPv4)' : '0x03 (DOMAIN)',
                Target: `${targetHost}:${targetPort}`,
                AuthStatus: '❌ REJECTED (0x01)',
                TunnelReply: 'CONNECTION_CLOSED',
                EchoedPayload: '-',
                TotalRTT: `${(performance.now() - t0).toFixed(2)} ms`
            };
        }
    }

    // 3. Send CONNECT Command
    let addrPart;
    if (atyp === ATYP.IPV4) {
        addrPart = Buffer.from([ATYP.IPV4, ...targetHost.split('.').map(Number)]);
    } else {
        const domBuf = Buffer.from(targetHost, 'ascii');
        addrPart = Buffer.concat([Buffer.from([ATYP.DOMAIN, domBuf.length]), domBuf]);
    }
    const portPart = Buffer.alloc(2);
    portPart.writeUInt16BE(targetPort, 0);

    sock.write(Buffer.concat([Buffer.from([SOCKS_VERSION, CMD.CONNECT, 0x00]), addrPart, portPart]));
    const replyHead = await reader.readExact(10);
    reader.detach();

    if (replyHead[1] !== REP.SUCCEEDED) {
        sock.destroy();
        return {
            ATYP: atyp === ATYP.IPV4 ? '0x01 (IPv4)' : '0x03 (DOMAIN)',
            Target: `${targetHost}:${targetPort}`,
            AuthStatus: '✅ AUTH_OK',
            TunnelReply: `ERR_0x0${replyHead[1]}`,
            EchoedPayload: '-',
            TotalRTT: `${(performance.now() - t0).toFixed(2)} ms`
        };
    }

    // 4. Send Application Payload Through Tunneled TCP Socket
    sock.write(payload);
    const response = await new Promise((resolve) => {
        sock.once('data', (d) => resolve(d.toString('utf8').trim()));
    });
    sock.end();

    return {
        ATYP: atyp === ATYP.IPV4 ? '0x01 (IPv4)' : '0x03 (DOMAIN)',
        Target: `${targetHost}:${targetPort}`,
        AuthStatus: username ? '✅ RFC1929_OK' : 'NO_AUTH',
        TunnelReply: 'SUCCEEDED (0x00)',
        EchoedPayload: response,
        TotalRTT: `${(performance.now() - t0).toFixed(2)} ms`
    };
}

// === CLI Wire Verification ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 5: Running RFC 1928 Binary SOCKS5 Proxy & Tunneling Benchmark...\n");

        const internalService = net.createServer((s) => {
            s.on('data', (chunk) => s.write(`[INTERNAL-DB] ${chunk.toString()}`));
        });
        const targetPort = await new Promise((res) => {
            internalService.listen(0, '127.0.0.1', () => res(internalService.address().port));
        });

        const proxy = new NetPulseSOCKS5Server({
            credentials: { username: 'netpulse_ops', password: 'zero_trust_token_2026' },
            dnsOverrides: new Map([['db.internal.netpulse', '127.0.0.1']])
        });
        const proxyPort = await proxy.start(0);

        const scenarios = [
            await runSocks5TunnelClient({
                proxyPort,
                username: 'netpulse_ops',
                password: 'zero_trust_token_2026',
                atyp: ATYP.IPV4,
                targetHost: '127.0.0.1',
                targetPort,
                payload: 'SELECT * FROM routing_table LIMIT 1;'
            }),
            await runSocks5TunnelClient({
                proxyPort,
                username: 'netpulse_ops',
                password: 'zero_trust_token_2026',
                atyp: ATYP.DOMAIN,
                targetHost: 'db.internal.netpulse',
                targetPort,
                payload: 'COMMIT_TX_9941'
            }),
            await runSocks5TunnelClient({
                proxyPort,
                username: 'netpulse_ops',
                password: 'wrong_password',
                atyp: ATYP.IPV4,
                targetHost: '127.0.0.1',
                targetPort,
                payload: 'DROP TABLE users;'
            })
        ];

        console.log("RFC 1928 SOCKS5 Handshake, RFC 1929 Auth & Bidirectional Tunnel Telemetry:");
        console.table(scenarios);

        console.log(`\nProxy Wire Telemetry: Sessions=${proxy.metrics.sessionsAccepted} | AuthOK=${proxy.metrics.authSuccess} | AuthRejected=${proxy.metrics.authFailed} | BytesRelayed=${proxy.metrics.bytesRelayed}B`);
        console.log("Insight: SOCKS5 operates below L7 HTTP at the binary session layer—negotiating auth and IPv4/Domain/IPv6 targets in ~20 bytes before becoming a zero-overhead full-duplex TCP tunnel!");

        proxy.stop();
        internalService.close();
    })();
}

module.exports = NetPulseSOCKS5Server;
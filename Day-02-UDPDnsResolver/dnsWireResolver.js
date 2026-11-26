/**
 * NetPulse Day 2: Raw UDP DNS Packet Parser & Authoritative Resolver (RFC 1035)
 * Features:
 *  - Zero-dependency RFC 1035 binary header & question section codec
 *  - DNS label compression pointer (0xC00C) in Answer Resource Records
 *  - Authoritative UDP4 server supporting A (IPv4), TXT, and NXDOMAIN responses
 */

const dgram = require('dgram');

const DNS_TYPES = { A: 1, TXT: 16 };
const DNS_CLASS_IN = 1;
const RCODE = { NOERROR: 0, NXDOMAIN: 3 };

// Encode domain name ("api.netpulse.io") into RFC 1035 length-prefixed labels
function encodeDomainLabels(domain) {
    const parts = domain.split('.').filter(Boolean);
    const chunks = [];
    for (const part of parts) {
        const labelBuf = Buffer.from(part, 'ascii');
        const lenBuf = Buffer.from([labelBuf.length]);
        chunks.push(lenBuf, labelBuf);
    }
    chunks.push(Buffer.from([0x00])); // Root null terminator
    return Buffer.concat(chunks);
}

// Decode RFC 1035 domain labels (supports compression pointers 0xC0xx)
function decodeDomainLabels(buf, offset) {
    const labels = [];
    let currentOffset = offset;
    let jumped = false;
    let bytesConsumed = 0;

    while (currentOffset < buf.length) {
        const len = buf[currentOffset];

        // Check top 2 bits (11000000 = 0xC0) for DNS compression pointer
        if ((len & 0xC0) === 0xC0) {
            if (!jumped) bytesConsumed += 2;
            const pointerOffset = ((len & 0x3F) << 8) | buf[currentOffset + 1];
            currentOffset = pointerOffset;
            jumped = true;
            continue;
        }

        if (len === 0) {
            if (!jumped) bytesConsumed += 1;
            break;
        }

        if (!jumped) bytesConsumed += 1 + len;
        labels.push(buf.toString('ascii', currentOffset + 1, currentOffset + 1 + len));
        currentOffset += 1 + len;
    }

    return { domain: labels.join('.'), bytesConsumed };
}

// Build a raw RFC 1035 binary DNS Query packet
function buildDnsQueryPacket(txId, domain, qtype = DNS_TYPES.A) {
    const header = Buffer.alloc(12);
    header.writeUInt16BE(txId, 0);      // Transaction ID
    header.writeUInt16BE(0x0100, 2);    // Flags: Standard Query + Recursion Desired (RD=1)
    header.writeUInt16BE(1, 4);         // QDCOUNT = 1

    const qname = encodeDomainLabels(domain);
    const qmeta = Buffer.alloc(4);
    qmeta.writeUInt16BE(qtype, 0);
    qmeta.writeUInt16BE(DNS_CLASS_IN, 2);

    return Buffer.concat([header, qname, qmeta]);
}

// Parse an incoming raw DNS packet (Query or Response)
function parseDnsPacket(buf) {
    const txId = buf.readUInt16BE(0);
    const flags = buf.readUInt16BE(2);
    const qr = (flags >> 15) & 0x1;
    const rcode = flags & 0x000F;
    const qdCount = buf.readUInt16BE(4);
    const anCount = buf.readUInt16BE(6);

    let offset = 12;
    const questions = [];
    for (let i = 0; i < qdCount; i++) {
        const { domain, bytesConsumed } = decodeDomainLabels(buf, offset);
        offset += bytesConsumed;
        const qtype = buf.readUInt16BE(offset);
        const qclass = buf.readUInt16BE(offset + 2);
        offset += 4;
        questions.push({ domain, qtype, qclass });
    }

    const answers = [];
    for (let i = 0; i < anCount; i++) {
        const { domain, bytesConsumed } = decodeDomainLabels(buf, offset);
        offset += bytesConsumed;
        const type = buf.readUInt16BE(offset);
        const cls = buf.readUInt16BE(offset + 2);
        const ttl = buf.readUInt32BE(offset + 4);
        const rdLength = buf.readUInt16BE(offset + 8);
        offset += 10;

        let rdata = null;
        if (type === DNS_TYPES.A && rdLength === 4) {
            rdata = `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`;
        } else if (type === DNS_TYPES.TXT) {
            const txtLen = buf[offset];
            rdata = buf.toString('utf8', offset + 1, offset + 1 + txtLen);
        }
        offset += rdLength;
        answers.push({ domain, type, cls, ttl, rdata });
    }

    return { txId, qr, rcode, questions, answers };
}

class AuthoritativeDnsServer {
    constructor(zoneRecords) {
        this.zones = zoneRecords;
        this.socket = dgram.createSocket('udp4');
        this.metrics = { queriesProcessed: 0, nxdomainCount: 0 };
    }

    buildResponse(queryBuf, parsedQuery) {
        const question = parsedQuery.questions[0];
        const key = `${question.domain.toLowerCase()}:${question.qtype}`;
        const record = this.zones.get(key);

        const header = Buffer.alloc(12);
        header.writeUInt16BE(parsedQuery.txId, 0);

        // Echo back the original Question section verbatim
        const questionSection = queryBuf.subarray(12);

        if (!record) {
            this.metrics.nxdomainCount++;
            // QR=1 (Response), AA=1 (Authoritative), RD=1, RCODE=3 (NXDOMAIN)
            header.writeUInt16BE(0x8503, 2);
            header.writeUInt16BE(1, 4); // QDCOUNT = 1
            header.writeUInt16BE(0, 6); // ANCOUNT = 0
            return Buffer.concat([header, questionSection]);
        }

        // QR=1, AA=1, RD=1, RCODE=0 (NOERROR)
        header.writeUInt16BE(0x8500, 2);
        header.writeUInt16BE(1, 4); // QDCOUNT = 1
        header.writeUInt16BE(1, 6); // ANCOUNT = 1

        // Build RDATA payload
        let rdataBuf;
        if (question.qtype === DNS_TYPES.A) {
            rdataBuf = Buffer.from(record.value.split('.').map(Number));
        } else if (question.qtype === DNS_TYPES.TXT) {
            const textBytes = Buffer.from(record.value, 'utf8');
            rdataBuf = Buffer.concat([Buffer.from([textBytes.length]), textBytes]);
        }

        // Answer RR using RFC 1035 Compression Pointer 0xC00C (points directly to offset 12 QNAME!)
        const answerHeader = Buffer.alloc(12);
        answerHeader.writeUInt16BE(0xC00C, 0);           // Compressed Name Pointer -> Offset 12
        answerHeader.writeUInt16BE(question.qtype, 2);   // TYPE
        answerHeader.writeUInt16BE(DNS_CLASS_IN, 4);     // CLASS IN
        answerHeader.writeUInt32BE(record.ttl, 6);       // TTL (seconds)
        answerHeader.writeUInt16BE(rdataBuf.length, 10); // RDLENGTH

        return Buffer.concat([header, questionSection, answerHeader, rdataBuf]);
    }

    start(port = 0) {
        return new Promise((resolve) => {
            this.socket.on('message', (msg, rinfo) => {
                this.metrics.queriesProcessed++;
                const parsed = parseDnsPacket(msg);
                const responseBuf = this.buildResponse(msg, parsed);
                this.socket.send(responseBuf, rinfo.port, rinfo.address);
            });
            this.socket.bind(port, '127.0.0.1', () => {
                resolve(this.socket.address().port);
            });
        });
    }

    stop() {
        this.socket.close();
    }
}

// === CLI Wire Verification & Latency Benchmark ===
function sendUdpDnsQuery(serverPort, txId, domain, qtype) {
    return new Promise((resolve) => {
        const client = dgram.createSocket('udp4');
        const packet = buildDnsQueryPacket(txId, domain, qtype);
        const t0 = performance.now();

        client.once('message', (resp) => {
            const rttMs = Number((performance.now() - t0).toFixed(3));
            const parsed = parseDnsPacket(resp);
            client.close();
            resolve({
                TxID: `0x${parsed.txId.toString(16).toUpperCase()}`,
                QueryDomain: domain,
                RecordType: qtype === DNS_TYPES.A ? 'A' : 'TXT',
                RCODE: parsed.rcode === 0 ? 'NOERROR (0)' : 'NXDOMAIN (3)',
                ResolvedAnswer: parsed.answers[0]?.rdata || 'NONE',
                TTL: parsed.answers[0] ? `${parsed.answers[0].ttl}s` : '-',
                WireBytes: `${packet.length}B -> ${resp.length}B`,
                RoundTrip: `${rttMs} ms`
            });
        });

        client.send(packet, serverPort, '127.0.0.1');
    });
}

if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 2: Running Raw UDP DNS Packet Parser & Authoritative Resolver (RFC 1035)...\n");

        const zoneRecords = new Map([
            ['edge.netpulse.io:1', { value: '10.240.12.88', ttl: 300 }],
            ['db-primary.netpulse.io:1', { value: '10.240.18.42', ttl: 60 }],
            ['service-mesh.netpulse.io:16', { value: 'v=mesh1;region=ap-south-1;mtls=strict', ttl: 120 }]
        ]);

        const dnsServer = new AuthoritativeDnsServer(zoneRecords);
        const dnsPort = await dnsServer.start(0);

        const results = await Promise.all([
            sendUdpDnsQuery(dnsPort, 0x1A2B, 'edge.netpulse.io', DNS_TYPES.A),
            sendUdpDnsQuery(dnsPort, 0x3C4D, 'db-primary.netpulse.io', DNS_TYPES.A),
            sendUdpDnsQuery(dnsPort, 0x5E6F, 'service-mesh.netpulse.io', DNS_TYPES.TXT),
            sendUdpDnsQuery(dnsPort, 0x7A8B, 'unknown-node.netpulse.io', DNS_TYPES.A)
        ]);

        console.log("Authoritative UDP DNS Wire Resolution Results (with 0xC00C Label Compression):");
        console.table(results);

        console.log("\nInsight: Packing 12-byte RFC 1035 headers, length-prefixed labels, and 2-byte 0xC00C compression pointers over raw node:dgram UDP sockets resolves service discovery queries in sub-millisecond time inside ~50-byte datagrams!");
        dnsServer.stop();
    })();
}

module.exports = { AuthoritativeDnsServer, buildDnsQueryPacket, parseDnsPacket, DNS_TYPES };
/**
 * NetPulse Day 4: TLS 1.3 Handshake, ALPN Negotiator & X.509 Certificate Inspector
 * Features:
 *  - Pure Node.js ASN.1 DER -> PEM X.509 v3 certificate synthesizer (zero external OpenSSL CLI)
 *  - SNI (Server Name Indication) dynamic SecureContext routing per virtual host
 *  - ALPN (Application-Layer Protocol Negotiation: h2 vs http/1.1) & cipher suite inspection
 */

const tls = require('tls');
const crypto = require('crypto');

// === Pure Node.js ASN.1 DER Helpers for Self-Signed X.509 v3 Cert Generation ===
function derLen(len) {
    if (len < 0x80) return Buffer.from([len]);
    if (len <= 0xff) return Buffer.from([0x81, len]);
    return Buffer.from([0x82, (len >> 8) & 0xff, len & 0xff]);
}

function derTag(tag, content) {
    return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}

function derSeq(items) {
    return derTag(0x30, Buffer.concat(items));
}

function derSet(items) {
    return derTag(0x31, Buffer.concat(items));
}

function derInt(bufOrNum) {
    let b = Buffer.isBuffer(bufOrNum) ? bufOrNum : Buffer.from([bufOrNum]);
    if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0x00]), b]);
    return derTag(0x02, b);
}

function derOid(bytes) {
    return derTag(0x06, Buffer.from(bytes));
}

function derUtf8(str) {
    return derTag(0x0c, Buffer.from(str, 'utf8'));
}

function derUtcTime(date) {
    const pad = (n) => String(n).padStart(2, '0');
    const s =
        String(date.getUTCFullYear()).slice(-2) +
        pad(date.getUTCMonth() + 1) +
        pad(date.getUTCDate()) +
        pad(date.getUTCHours()) +
        pad(date.getUTCMinutes()) +
        pad(date.getUTCSeconds()) +
        'Z';
    return derTag(0x17, Buffer.from(s, 'ascii'));
}

function generateSelfSignedCert(commonName) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const spkiDer = publicKey.export({ type: 'spki', format: 'der' });

    // sha256WithRSAEncryption OID: 1.2.840.113549.1.1.11
    const sigAlg = derSeq([derOid([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]), Buffer.from([0x05, 0x00])]);
    // CommonName (CN) OID: 2.5.4.3
    const dn = derSeq([derSet([derSeq([derOid([0x55, 0x04, 0x03]), derUtf8(commonName)])])]);

    const now = new Date();
    const nextYear = new Date(now.getTime() + 365 * 24 * 3600 * 1000);
    const validity = derSeq([derUtcTime(now), derUtcTime(nextYear)]);
    const serial = derInt(crypto.randomBytes(8));

    const tbsCertificate = derSeq([
        derTag(0xa0, derInt(2)), // X.509 v3
        serial,
        sigAlg,
        dn,
        validity,
        dn,
        spkiDer
    ]);

    const signer = crypto.createSign('SHA256');
    signer.update(tbsCertificate);
    const signature = signer.sign(privateKey);
    const bitStringSig = derTag(0x03, Buffer.concat([Buffer.from([0x00]), signature]));

    const certDer = derSeq([tbsCertificate, sigAlg, bitStringSig]);
    const b64 = certDer.toString('base64').match(/.{1,64}/g).join('\n');
    const certPem = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
    const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });

    return { cert: certPem, key: keyPem };
}

// === TLS 1.3 Edge Gateway with SNI Virtual Hosts & ALPN Negotiation ===
class TLSEdgeInspector {
    constructor(hostCertMap) {
        this.contexts = new Map();
        for (const [hostname, creds] of Object.entries(hostCertMap)) {
            this.contexts.set(hostname, tls.createSecureContext({ key: creds.key, cert: creds.cert }));
        }
        this.defaultCreds = Object.values(hostCertMap)[0];
        this.server = null;
    }

    start(port = 0) {
        return new Promise((resolve) => {
            this.server = tls.createServer(
                {
                    key: this.defaultCreds.key,
                    cert: this.defaultCreds.cert,
                    minVersion: 'TLSv1.3',
                    maxVersion: 'TLSv1.3',
                    ALPNProtocols: ['h2', 'http/1.1'],
                    SNICallback: (servername, cb) => {
                        const ctx = this.contexts.get(servername);
                        if (ctx) cb(null, ctx);
                        else cb(new Error(`Unknown SNI host: ${servername}`));
                    }
                },
                (tlsSocket) => {
                    const cipher = tlsSocket.getCipher();
                    const cert = tlsSocket.getCertificate();
                    const report = {
                        sniHost: tlsSocket.servername,
                        tlsVersion: tlsSocket.getProtocol(),
                        alpnProtocol: tlsSocket.alpnProtocol || 'none',
                        cipherSuite: cipher.name,
                        certSubjectCN: cert.subject?.CN,
                        fingerprint256: cert.fingerprint256.slice(0, 23) + '...'
                    };
                    tlsSocket.end(JSON.stringify(report));
                }
            );

            this.server.listen(port, '127.0.0.1', () => resolve(this.server.address().port));
        });
    }

    stop() {
        if (this.server) this.server.close();
    }
}

// === Client Handshake Probe ===
function probeTlsEndpoint(port, servername, offeredAlpn, trustedCaPem) {
    return new Promise((resolve, reject) => {
        const t0 = performance.now();
        const sock = tls.connect(
            {
                host: '127.0.0.1',
                port,
                servername,
                ALPNProtocols: offeredAlpn,
                ca: [trustedCaPem],
                checkServerIdentity: (host, cert) => {
                    if (cert.subject.CN !== host) {
                        return new Error(`Hostname mismatch: expected ${host}, got ${cert.subject.CN}`);
                    }
                    return undefined;
                }
            },
            () => {
                const handshakeMs = Number((performance.now() - t0).toFixed(2));
                let raw = '';
                sock.setEncoding('utf8');
                sock.on('data', (chunk) => (raw += chunk));
                sock.on('end', () => {
                    const serverTelemetry = JSON.parse(raw);
                    resolve({
                        RequestedSNI: servername,
                        OfferedALPN: offeredAlpn.join(','),
                        NegotiatedALPN: serverTelemetry.alpnProtocol,
                        TLSVersion: serverTelemetry.tlsVersion,
                        CipherSuite: serverTelemetry.cipherSuite,
                        VerifiedCertCN: serverTelemetry.certSubjectCN,
                        HandshakeRTT: `${handshakeMs} ms`
                    });
                });
            }
        );
        sock.once('error', reject);
    });
}

if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 4: Running TLS 1.3 Handshake, SNI Router & ALPN Negotiator...\n");

        const apiCreds = generateSelfSignedCert('api.netpulse.io');
        const meshCreds = generateSelfSignedCert('mesh.netpulse.io');

        const edgeTls = new TLSEdgeInspector({
            'api.netpulse.io': apiCreds,
            'mesh.netpulse.io': meshCreds
        });

        const port = await edgeTls.start(0);

        const probes = [
            await probeTlsEndpoint(port, 'api.netpulse.io', ['h2', 'http/1.1'], apiCreds.cert),
            await probeTlsEndpoint(port, 'mesh.netpulse.io', ['http/1.1'], meshCreds.cert),
            await probeTlsEndpoint(port, 'api.netpulse.io', ['h2'], apiCreds.cert)
        ];

        console.log("TLS 1.3 Handshake, SNI Virtual-Host & ALPN Negotiation Telemetry:");
        console.table(probes);

        console.log("\nInsight: Using SNICallback + ALPNProtocols inside node:tls lets a single edge IP dynamically serve isolated X.509 certificates per domain and negotiate HTTP/2 (h2) vs HTTP/1.1 inside the initial TLS 1.3 1-RTT handshake!");
        edgeTls.stop();
    })();
}

module.exports = { TLSEdgeInspector, generateSelfSignedCert };
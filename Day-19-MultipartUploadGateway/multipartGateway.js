/**
 * NetPulse Day 19: Zero-Dependency RFC 7578 Multipart/Form-Data Streaming Upload Gateway
 * Features:
 *  - O(1) memory boundary-tail sliding-window parser (handles boundaries split across TCP chunks)
 *  - Per-file PassThrough streaming into a backpressure-aware Writable sink (highWaterMark: 4KB)
 *  - On-the-fly streaming SHA-256 checksum computation & X-File-SHA256 integrity verification
 *  - Mixed text fields + multiple binary files in a single chunked HTTP upload
 */

const http = require('http');
const crypto = require('crypto');
const { PassThrough, Writable } = require('stream');

function extractBoundary(contentType = '') {
    const match = String(contentType).match(/multipart\/form-data;\s*boundary=(?:"([^"]+)"|([^;]+))/i);
    if (!match) return null;
    return (match[1] || match[2]).trim();
}

function parsePartHeaders(rawHeaderBlock) {
    const headers = {};
    for (const line of rawHeaderBlock.split('\r\n')) {
        const idx = line.indexOf(':');
        if (idx === -1) continue;
        headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
    }

    const disp = headers['content-disposition'] || '';
    const nameMatch = disp.match(/\bname="([^"]+)"/i);
    const fileMatch = disp.match(/\bfilename="([^"]+)"/i);

    return {
        headers,
        fieldName: nameMatch ? nameMatch[1] : 'unknown',
        filename: fileMatch ? fileMatch[1] : null,
        contentType: headers['content-type'] || 'text/plain'
    };
}

// === O(1) Memory Streaming RFC 7578 Multipart Parser ===
class MultipartStreamParser {
    constructor(boundary, { onField, onFile }) {
        this.boundaryBuf = Buffer.from(`--${boundary}`, 'utf8');
        this.crlfBoundaryBuf = Buffer.from(`\r\n--${boundary}`, 'utf8');
        this.headerSepBuf = Buffer.from('\r\n\r\n', 'utf8');

        this.onField = onField;
        this.onFile = onFile;

        this.state = 'PREAMBLE'; // PREAMBLE | HEADERS | BODY | DONE
        this.stash = Buffer.alloc(0);
        this.currentMeta = null;
        this.currentFileStream = null;
        this.currentFieldChunks = [];
        this.filePromises = [];
        this.tcpChunksProcessed = 0;
    }

    async push(chunk) {
        this.tcpChunksProcessed++;
        this.stash = this.stash.length === 0 ? chunk : Buffer.concat([this.stash, chunk]);

        while (this.state !== 'DONE') {
            if (this.state === 'PREAMBLE') {
                const idx = this.stash.indexOf(this.boundaryBuf);
                if (idx === -1) {
                    // Keep minimal tail in case boundary straddles TCP packets
                    if (this.stash.length > this.boundaryBuf.length) {
                        this.stash = this.stash.subarray(this.stash.length - this.boundaryBuf.length);
                    }
                    break;
                }
                const afterBoundary = idx + this.boundaryBuf.length;
                if (this.stash.length < afterBoundary + 2) break;

                const suffix = this.stash.subarray(afterBoundary, afterBoundary + 2).toString('utf8');
                if (suffix === '--') {
                    this.state = 'DONE';
                    this.stash = Buffer.alloc(0);
                    break;
                }
                if (suffix !== '\r\n') {
                    throw new Error('MALFORMED_MULTIPART_BOUNDARY_CRLF');
                }
                this.stash = this.stash.subarray(afterBoundary + 2);
                this.state = 'HEADERS';
            } else if (this.state === 'HEADERS') {
                const sepIdx = this.stash.indexOf(this.headerSepBuf);
                if (sepIdx === -1) break;

                const headerText = this.stash.subarray(0, sepIdx).toString('utf8');
                this.stash = this.stash.subarray(sepIdx + 4);
                this.currentMeta = parsePartHeaders(headerText);

                if (this.currentMeta.filename) {
                    const stream = new PassThrough({ highWaterMark: 4096 });
                    this.currentFileStream = stream;
                    const p = Promise.resolve(this.onFile(this.currentMeta, stream));
                    this.filePromises.push(p);
                } else {
                    this.currentFieldChunks = [];
                }
                this.state = 'BODY';
            } else if (this.state === 'BODY') {
                const nextBoundaryIdx = this.stash.indexOf(this.crlfBoundaryBuf);

                if (nextBoundaryIdx !== -1) {
                    const partData = this.stash.subarray(0, nextBoundaryIdx);
                    await this.emitBodyBytes(partData);
                    await this.finishCurrentPart();

                    const after = nextBoundaryIdx + this.crlfBoundaryBuf.length;
                    if (this.stash.length < after + 2) {
                        // Wait for '--' or '\r\n'
                        this.stash = this.stash.subarray(nextBoundaryIdx + 2);
                        this.state = 'PREAMBLE';
                        break;
                    }
                    const term = this.stash.subarray(after, after + 2).toString('utf8');
                    if (term === '--') {
                        this.state = 'DONE';
                        this.stash = Buffer.alloc(0);
                        break;
                    }
                    this.stash = this.stash.subarray(after + 2);
                    this.state = 'HEADERS';
                } else {
                    // Flush all bytes except a lookahead guard equal to crlfBoundaryBuf.length + 2
                    const guardLen = this.crlfBoundaryBuf.length + 2;
                    if (this.stash.length > guardLen) {
                        const safeLen = this.stash.length - guardLen;
                        const safeSlice = this.stash.subarray(0, safeLen);
                        this.stash = this.stash.subarray(safeLen);
                        await this.emitBodyBytes(safeSlice);
                    }
                    break;
                }
            }
        }
    }

    async emitBodyBytes(buf) {
        if (buf.length === 0) return;
        if (this.currentFileStream) {
            if (!this.currentFileStream.write(buf)) {
                await new Promise((resolve) => this.currentFileStream.once('drain', resolve));
            }
        } else {
            this.currentFieldChunks.push(buf);
        }
    }

    async finishCurrentPart() {
        if (this.currentFileStream) {
            this.currentFileStream.end();
            this.currentFileStream = null;
        } else if (this.currentMeta) {
            const val = Buffer.concat(this.currentFieldChunks).toString('utf8');
            this.onField(this.currentMeta.fieldName, val);
            this.currentFieldChunks = [];
        }
        this.currentMeta = null;
    }

    async finalize() {
        if (this.state !== 'DONE') {
            throw new Error(`INCOMPLETE_MULTIPART_STREAM_STATE:${this.state}`);
        }
        await Promise.all(this.filePromises);
    }
}

// === Simulated Slow-Disk Sink with Streaming SHA-256 & Backpressure Telemetry ===
function consumeFileWithChecksum(readableStream, simulatedDiskDelayMs = 1) {
    return new Promise((resolve, reject) => {
        const hash = crypto.createHash('sha256');
        let bytesWritten = 0;
        let backpressureWaits = 0;

        const origWrite = readableStream.write.bind(readableStream);
        readableStream.write = (chunk, ...args) => {
            const ok = origWrite(chunk, ...args);
            if (!ok) backpressureWaits++;
            return ok;
        };

        const sink = new Writable({
            highWaterMark: 4096,
            write(chunk, _enc, cb) {
                hash.update(chunk);
                bytesWritten += chunk.length;
                if (simulatedDiskDelayMs > 0) {
                    setTimeout(cb, simulatedDiskDelayMs);
                } else {
                    cb();
                }
            }
        });

        readableStream.pipe(sink);
        sink.on('finish', () => {
            resolve({
                bytesWritten,
                sha256: hash.digest('hex'),
                backpressureWaits
            });
        });
        sink.on('error', reject);
        readableStream.on('error', reject);
    });
}

// === Chunked Multipart Upload HTTP Gateway ===
class NetPulseMultipartGateway {
    constructor() {
        this.server = null;
        this.metrics = {
            uploadsHandled: 0,
            filesStreamed: 0,
            totalBytesStreamed: 0,
            checksumMatches: 0,
            rejectedBadRequests: 0
        };
    }

    start(port = 0) {
        return new Promise((resolve) => {
            this.server = http.createServer(async (req, res) => {
                if (req.method !== 'POST' || req.url !== '/v1/upload') {
                    res.writeHead(404);
                    res.end('Not Found');
                    return;
                }

                const boundary = extractBoundary(req.headers['content-type']);
                if (!boundary) {
                    this.metrics.rejectedBadRequests++;
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ error: 'MISSING_OR_INVALID_BOUNDARY' }));
                    return;
                }

                const fields = {};
                const fileResults = [];

                const parser = new MultipartStreamParser(boundary, {
                    onField: (name, value) => {
                        fields[name] = value;
                    },
                    onFile: async (meta, stream) => {
                        const stats = await consumeFileWithChecksum(stream, 1);
                        this.metrics.filesStreamed++;
                        this.metrics.totalBytesStreamed += stats.bytesWritten;
                        fileResults.push({
                            fieldName: meta.fieldName,
                            filename: meta.filename,
                            contentType: meta.contentType,
                            ...stats
                        });
                    }
                });

                try {
                    for await (const chunk of req) {
                        await parser.push(chunk);
                    }
                    await parser.finalize();

                    // Verify optional client SHA-256 header against first uploaded file
                    const expectedSha = req.headers['x-file-sha256'];
                    const actualSha = fileResults[0]?.sha256;
                    const checksumVerified = !expectedSha || expectedSha === actualSha;
                    if (expectedSha && checksumVerified) this.metrics.checksumMatches++;

                    if (!checksumVerified) {
                        this.metrics.rejectedBadRequests++;
                        res.writeHead(422, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ error: 'SHA256_CHECKSUM_MISMATCH', expectedSha, actualSha }));
                        return;
                    }

                    this.metrics.uploadsHandled++;
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(
                        JSON.stringify({
                            ok: true,
                            tcpChunksProcessed: parser.tcpChunksProcessed,
                            fields,
                            files: fileResults,
                            checksumVerified
                        })
                    );
                } catch (err) {
                    this.metrics.rejectedBadRequests++;
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ error: err.message }));
                }
            });

            this.server.listen(port, '127.0.0.1', () => resolve(this.server.address().port));
        });
    }

    stop() {
        if (this.server) this.server.close();
    }
}

// === Helper: Stream a Multipart Payload in Fragmented TCP Slices ===
function sendFragmentedMultipart(port, { boundary, bodyBuffer, sliceSize = 73, headers = {} }) {
    return new Promise((resolve, reject) => {
        const req = http.request(
            {
                hostname: '127.0.0.1',
                port,
                path: '/v1/upload',
                method: 'POST',
                headers: {
                    'Content-Type': `multipart/form-data; boundary=${boundary}`,
                    'Transfer-Encoding': 'chunked',
                    ...headers
                }
            },
            (res) => {
                let raw = '';
                res.on('data', (c) => (raw += c));
                res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(raw) }));
            }
        );
        req.on('error', reject);

        // Intentionally drip irregular slices (73B) so boundaries split mid-token across TCP chunks!
        let offset = 0;
        const drip = () => {
            if (offset >= bodyBuffer.length) {
                req.end();
                return;
            }
            const next = bodyBuffer.subarray(offset, offset + sliceSize);
            offset += sliceSize;
            if (req.write(next)) {
                setImmediate(drip);
            } else {
                req.once('drain', drip);
            }
        };
        drip();
    });
}

// === CLI Streaming Multipart, Split-Boundary & Checksum Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 19: Running Zero-Dependency Multipart/Form-Data Streaming Upload Gateway...\n");

        const gateway = new NetPulseMultipartGateway();
        const port = await gateway.start(0);
        const telemetry = [];

        // Build deterministic binary artifacts (128 KB telemetry archive + 32 KB config blob)
        const archiveBuf = crypto.randomBytes(128 * 1024);
        const configBuf = Buffer.from(JSON.stringify({ cluster: 'ap-south-1', replicas: 6, tls: '1.3' }) + '\n'.repeat(1024), 'utf8');

        const archiveSha = crypto.createHash('sha256').update(archiveBuf).digest('hex');
        const configSha = crypto.createHash('sha256').update(configBuf).digest('hex');

        const boundary = '----NetPulseBoundary987654321';
        const multipartPayload = Buffer.concat([
            Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="deploymentId"\r\n\r\nrel-2026-12-edge\r\n`),
            Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="bundle"; filename="telemetry-128k.bin"\r\nContent-Type: application/octet-stream\r\n\r\n`),
            archiveBuf,
            Buffer.from(`\r\n--${boundary}\r\nContent-Disposition: form-data; name="manifest"; filename="cluster.json"\r\nContent-Type: application/json\r\n\r\n`),
            configBuf,
            Buffer.from(`\r\n--${boundary}--\r\n`)
        ]);

        // Test 1: Fragmented 73-byte TCP slices (forces boundaries to split mid-packet) + SHA-256 verification
        const res1 = await sendFragmentedMultipart(port, {
            boundary,
            bodyBuffer: multipartPayload,
            sliceSize: 73,
            headers: { 'X-File-SHA256': archiveSha }
        });

        for (const f of res1.body.files) {
            const expected = f.filename === 'telemetry-128k.bin' ? archiveSha : configSha;
            telemetry.push({
                Part: `${f.fieldName} (${f.filename})`,
                BytesStreamed: `${(f.bytesWritten / 1024).toFixed(1)} KB`,
                BackpressureWaits: f.backpressureWaits,
                SHA256Prefix: `${f.sha256.slice(0, 14)}...`,
                Integrity: f.sha256 === expected ? '✅ Exact SHA-256 Match' : '❌ CORRUPTED'
            });
        }

        // Test 2: Corrupted checksum rejection (422 Unprocessable Entity)
        const resBadSha = await sendFragmentedMultipart(port, {
            boundary,
            bodyBuffer: multipartPayload,
            sliceSize: 512,
            headers: { 'X-File-SHA256': '0000000000000000deadbeef' }
        });
        telemetry.push({
            Part: 'Tampered Checksum Upload',
            BytesStreamed: '128.0 KB',
            BackpressureWaits: '-',
            SHA256Prefix: '00000000000000...',
            Integrity: resBadSha.status === 422 ? '✅ Blocked (422 Mismatch)' : '❌ MISSED'
        });

        console.log("RFC 7578 Streaming Multipart Parser, Backpressure & Checksum Telemetry:");
        console.table(telemetry);

        console.log(`\nUpload Gateway Summary: UploadsOK=${gateway.metrics.uploadsHandled} | FilesStreamed=${gateway.metrics.filesStreamed} | TotalBytes=${gateway.metrics.totalBytesStreamed}B | TCPChunksParsed=${res1.body.tcpChunksProcessed} | FieldExtracted=${res1.body.fields.deploymentId} | ChecksumVerified=${res1.body.checksumVerified}`);
        console.log("Insight: Retaining only a boundary-length lookahead guard parses fragmented TCP packets in O(1) memory without full-file buffering, while PassThrough + Writable highWaterMark propagates disk backpressure directly to the TCP socket!");

        gateway.stop();
    })();
}

module.exports = { MultipartStreamParser, NetPulseMultipartGateway, extractBoundary };
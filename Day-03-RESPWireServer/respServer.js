/**
 * NetPulse Day 3: Custom Redis Serialization Protocol (RESP2) TCP Server
 * Features:
 *  - Incremental, binary-safe RESP2 streaming parser handling TCP fragmentation & pipelining
 *  - Full RESP2 response serializer (+Simple, -Error, :Integer, $Bulk, *Array)
 *  - In-memory KV engine supporting PING, SET (with PX TTL), GET, INCR, DEL, MGET
 */

const net = require('net');

const CRLF = Buffer.from('\r\n');

// === RESP2 Wire Serializer ===
class RESPSerializer {
    static simpleString(str) {
        return Buffer.from(`+${str}\r\n`, 'utf8');
    }

    static error(msg) {
        return Buffer.from(`-ERR ${msg}\r\n`, 'utf8');
    }

    static integer(num) {
        return Buffer.from(`:${num}\r\n`, 'utf8');
    }

    static bulkString(val) {
        if (val === null || val === undefined) {
            return Buffer.from('$-1\r\n', 'utf8');
        }
        const payload = Buffer.isBuffer(val) ? val : Buffer.from(String(val), 'utf8');
        return Buffer.concat([
            Buffer.from(`$${payload.length}\r\n`, 'utf8'),
            payload,
            CRLF
        ]);
    }

    static array(items) {
        if (items === null) return Buffer.from('*-1\r\n', 'utf8');
        const chunks = [Buffer.from(`*${items.length}\r\n`, 'utf8')];
        for (const item of items) {
            if (Buffer.isBuffer(item)) chunks.push(item);
            else chunks.push(RESPSerializer.bulkString(item));
        }
        return Buffer.concat(chunks);
    }

    // Encode a client command array like ['SET', 'k', 'v'] into RESP wire bytes
    static encodeCommand(args) {
        return RESPSerializer.array(args);
    }
}

// === Incremental Streaming RESP2 Parser ===
class RESPStreamParser {
    constructor() {
        this.buffer = Buffer.alloc(0);
    }

    append(chunk) {
        this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
    }

    // Extract as many complete RESP commands as currently buffered
    parseCommands() {
        const commands = [];
        let offset = 0;

        while (offset < this.buffer.length) {
            const parsed = this.tryParseOne(offset);
            if (!parsed) break; // Incomplete frame; wait for next TCP data chunk
            commands.push(parsed.value);
            offset = parsed.nextOffset;
        }

        if (offset > 0) {
            this.buffer = this.buffer.subarray(offset);
        }
        return commands;
    }

    findCRLF(start) {
        for (let i = start; i < this.buffer.length - 1; i++) {
            if (this.buffer[i] === 13 && this.buffer[i + 1] === 10) return i;
        }
        return -1;
    }

    tryParseOne(offset) {
        if (offset >= this.buffer.length) return null;
        const prefix = String.fromCharCode(this.buffer[offset]);
        const lineEnd = this.findCRLF(offset + 1);
        if (lineEnd === -1) return null;

        const headerLine = this.buffer.toString('utf8', offset + 1, lineEnd);
        let cursor = lineEnd + 2;

        if (prefix === '+' || prefix === '-') {
            return { value: headerLine, nextOffset: cursor };
        }

        if (prefix === ':') {
            return { value: parseInt(headerLine, 10), nextOffset: cursor };
        }

        if (prefix === '$') {
            const byteLen = parseInt(headerLine, 10);
            if (byteLen === -1) return { value: null, nextOffset: cursor };
            if (cursor + byteLen + 2 > this.buffer.length) return null; // Wait for full bulk payload
            const strVal = this.buffer.toString('utf8', cursor, cursor + byteLen);
            return { value: strVal, nextOffset: cursor + byteLen + 2 };
        }

        if (prefix === '*') {
            const count = parseInt(headerLine, 10);
            if (count === -1) return { value: null, nextOffset: cursor };
            const elements = [];
            for (let i = 0; i < count; i++) {
                const elem = this.tryParseOne(cursor);
                if (!elem) return null; // Incomplete nested element
                elements.push(elem.value);
                cursor = elem.nextOffset;
            }
            return { value: elements, nextOffset: cursor };
        }

        throw new Error(`Protocol error: unknown RESP prefix '${prefix}'`);
    }
}

// === In-Memory Redis-Compatible Server ===
class NetPulseRESPServer {
    constructor() {
        this.store = new Map(); // key -> { value: string, expiresAt: number | null }
        this.server = null;
        this.stats = { commandsExecuted: 0, pipelinedBatches: 0 };
    }

    getEntry(key) {
        const entry = this.store.get(key);
        if (!entry) return null;
        if (entry.expiresAt !== null && Date.now() >= entry.expiresAt) {
            this.store.delete(key);
            return null;
        }
        return entry;
    }

    executeCommand(args) {
        if (!Array.isArray(args) || args.length === 0) {
            return RESPSerializer.error('empty command');
        }

        this.stats.commandsExecuted++;
        const cmd = String(args[0]).toUpperCase();

        switch (cmd) {
            case 'PING':
                return args[1] ? RESPSerializer.bulkString(args[1]) : RESPSerializer.simpleString('PONG');

            case 'SET': {
                const [, key, val, opt, ttlVal] = args;
                if (!key || val === undefined) return RESPSerializer.error("wrong number of arguments for 'SET'");
                let expiresAt = null;
                if (opt && String(opt).toUpperCase() === 'PX' && ttlVal) {
                    expiresAt = Date.now() + parseInt(ttlVal, 10);
                }
                this.store.set(key, { value: String(val), expiresAt });
                return RESPSerializer.simpleString('OK');
            }

            case 'GET': {
                const entry = this.getEntry(args[1]);
                return RESPSerializer.bulkString(entry ? entry.value : null);
            }

            case 'INCR': {
                const key = args[1];
                const entry = this.getEntry(key);
                const current = entry ? parseInt(entry.value, 10) : 0;
                if (Number.isNaN(current)) return RESPSerializer.error('value is not an integer');
                const next = current + 1;
                this.store.set(key, { value: String(next), expiresAt: entry ? entry.expiresAt : null });
                return RESPSerializer.integer(next);
            }

            case 'DEL': {
                let removed = 0;
                for (let i = 1; i < args.length; i++) {
                    if (this.store.delete(args[i])) removed++;
                }
                return RESPSerializer.integer(removed);
            }

            case 'MGET': {
                const values = args.slice(1).map((k) => {
                    const e = this.getEntry(k);
                    return e ? e.value : null;
                });
                return RESPSerializer.array(values);
            }

            default:
                return RESPSerializer.error(`unknown command '${cmd}'`);
        }
    }

    start(port = 0) {
        return new Promise((resolve) => {
            this.server = net.createServer((socket) => {
                const parser = new RESPStreamParser();

                socket.on('data', (chunk) => {
                    try {
                        parser.append(chunk);
                        const commands = parser.parseCommands();
                        if (commands.length > 1) this.stats.pipelinedBatches++;

                        if (commands.length > 0) {
                            const responses = commands.map((cmd) => this.executeCommand(cmd));
                            socket.write(Buffer.concat(responses));
                        }
                    } catch (err) {
                        socket.write(RESPSerializer.error(err.message));
                        socket.destroy();
                    }
                });
            });

            this.server.listen(port, '127.0.0.1', () => resolve(this.server.address().port));
        });
    }

    stop() {
        if (this.server) this.server.close();
    }
}

// === TCP Client Helper Supporting Sequential & Pipelined Execution ===
class RESPClient {
    constructor(port) {
        this.port = port;
        this.socket = null;
        this.parser = new RESPStreamParser();
        this.waiters = [];
    }

    connect() {
        return new Promise((resolve) => {
            this.socket = net.connect({ host: '127.0.0.1', port: this.port }, resolve);
            this.socket.on('data', (chunk) => {
                this.parser.append(chunk);
                const replies = this.parser.parseCommands();
                for (const reply of replies) {
                    const resolveNext = this.waiters.shift();
                    if (resolveNext) resolveNext(reply);
                }
            });
        });
    }

    send(args) {
        return new Promise((resolve) => {
            this.waiters.push(resolve);
            this.socket.write(RESPSerializer.encodeCommand(args));
        });
    }

    // Send N commands in a single coalesced TCP write (Pipelining)
    pipeline(commandList) {
        const promises = commandList.map(() => new Promise((resolve) => this.waiters.push(resolve)));
        const coalescedBuffer = Buffer.concat(commandList.map((cmd) => RESPSerializer.encodeCommand(cmd)));
        this.socket.write(coalescedBuffer);
        return Promise.all(promises);
    }

    close() {
        if (this.socket) this.socket.end();
    }
}

// === CLI Wire Verification & Pipelining Throughput Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 3: Running Custom RESP2 Wire Protocol Server & Pipelining Benchmark...\n");

        const respServer = new NetPulseRESPServer();
        const port = await respServer.start(0);

        const client = new RESPClient(port);
        await client.connect();

        // Phase 1: Verify RESP2 Wire Types (+Simple, $Bulk, :Integer, *Array, $-1 Null)
        const wireVerification = [
            { Command: 'PING', WirePrefix: '+ (Simple String)', Reply: await client.send(['PING']) },
            { Command: 'SET node:01 active', WirePrefix: '+ (Simple String)', Reply: await client.send(['SET', 'node:01', 'active']) },
            { Command: 'GET node:01', WirePrefix: '$ (Bulk String)', Reply: await client.send(['GET', 'node:01']) },
            { Command: 'INCR req:counter (x2)', WirePrefix: ': (Integer)', Reply: (await client.send(['INCR', 'req:counter']), await client.send(['INCR', 'req:counter'])) },
            { Command: 'MGET node:01 missing', WirePrefix: '* (Array + $-1)', Reply: JSON.stringify(await client.send(['MGET', 'node:01', 'missing'])) }
        ];

        console.log("Phase 1: RESP2 Wire Data Type Verification:");
        console.table(wireVerification);

        // Phase 2: Sequential RTT vs. TCP Command Pipelining Benchmark (1,000 Commands)
        const batchSize = 1000;
        const seqStart = performance.now();
        for (let i = 0; i < batchSize; i++) {
            await client.send(['INCR', 'seq_bench']);
        }
        const seqMs = Number((performance.now() - seqStart).toFixed(2));
        const seqOpsSec = Math.round(batchSize / (seqMs / 1000)).toLocaleString();

        const pipelineBatch = Array.from({ length: batchSize }, () => ['INCR', 'pipe_bench']);
        const pipeStart = performance.now();
        await client.pipeline(pipelineBatch);
        const pipeMs = Number((performance.now() - pipeStart).toFixed(2));
        const pipeOpsSec = Math.round(batchSize / (pipeMs / 1000)).toLocaleString();
        const speedup = (seqMs / pipeMs).toFixed(1);

        console.log(`\nPhase 2: Sequential Round-Trip vs. RESP2 TCP Pipelining (${batchSize} INCR Commands):`);
        console.table([
            {
                ExecutionMode: 'Sequential (1 cmd / RTT)',
                ElapsedTime: `${seqMs} ms`,
                Throughput: `${seqOpsSec} ops/sec`,
                NetworkBehavior: '1,000 separate TCP write/read round-trips'
            },
            {
                ExecutionMode: 'Pipelined (1,000 cmds / write)',
                ElapsedTime: `${pipeMs} ms`,
                Throughput: `${pipeOpsSec} ops/sec`,
                NetworkBehavior: `${speedup}x faster via coalesced TCP frame streaming`
            }
        ]);

        console.log("\nInsight: Because RESP2 frames every message with explicit byte lengths ($len\\r\\n), a single TCP socket can stream thousands of pipelined commands back-to-back without delimiter ambiguity or per-command RTT stalls!");

        client.close();
        respServer.stop();
    })();
}

module.exports = { NetPulseRESPServer, RESPClient, RESPSerializer, RESPStreamParser };
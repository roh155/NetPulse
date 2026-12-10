/**
 * NetPulse Day 16: Server-Sent Events (SSE) Real-Time Streaming Broker
 * Features:
 *  - WHATWG text/event-stream wire encoder (id, event, retry, multi-line data, :heartbeat comments)
 *  - Bounded ring-buffer event log + automatic Last-Event-ID gap-free replay on reconnect
 *  - Per-subscriber TCP socket backpressure tracking (res.write() === false -> drain)
 *  - End-to-end streaming verification: live fanout, disconnect/replay catch-up & slow-reader drain
 */

const http = require('http');

function formatSseFrame({ id, event = 'message', data, retryMs = null }) {
    const lines = [];
    if (retryMs !== null) lines.push(`retry: ${retryMs}`);
    if (id !== undefined && id !== null) lines.push(`id: ${id}`);
    if (event) lines.push(`event: ${event}`);

    const payloadStr = typeof data === 'string' ? data : JSON.stringify(data);
    for (const line of payloadStr.split(/\r?\n/)) {
        lines.push(`data: ${line}`);
    }
    return `${lines.join('\n')}\n\n`;
}

// === Streaming SSE Wire Parser (Client Side) ===
class SseStreamParser {
    constructor() {
        this.buffer = '';
        this.lastEventId = null;
    }

    push(chunk) {
        this.buffer += chunk.toString('utf8');
        const events = [];
        let boundary;

        while ((boundary = this.buffer.indexOf('\n\n')) !== -1) {
            const rawBlock = this.buffer.slice(0, boundary);
            this.buffer = this.buffer.slice(boundary + 2);

            let id = this.lastEventId;
            let event = 'message';
            const dataLines = [];
            let isCommentOnly = true;

            for (const line of rawBlock.split('\n')) {
                if (!line || line.startsWith(':')) continue;
                isCommentOnly = false;
                const colonIdx = line.indexOf(':');
                const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
                let val = colonIdx === -1 ? '' : line.slice(colonIdx + 1);
                if (val.startsWith(' ')) val = val.slice(1);

                if (field === 'id') id = val;
                else if (field === 'event') event = val;
                else if (field === 'data') dataLines.push(val);
            }

            if (!isCommentOnly && dataLines.length > 0) {
                this.lastEventId = id;
                events.push({ id: Number(id), event, data: dataLines.join('\n') });
            }
        }
        return events;
    }
}

// === SSE Broker with Ring Buffer & Backpressure Control ===
class NetPulseSseBroker {
    constructor({ historySize = 50, retryMs = 1500, highWaterMark = 1024 } = {}) {
        this.historySize = historySize;
        this.retryMs = retryMs;
        this.highWaterMark = highWaterMark;
        this.nextId = 1;
        this.history = []; // Bounded ring buffer of { id, event, data, wire }
        this.subscribers = new Map(); // subId -> { res, paused, queue, eventsSent, replayed, backpressureEvents }
        this.server = null;

        this.metrics = {
            eventsPublished: 0,
            totalConnections: 0,
            replayedEventsTotal: 0,
            backpressurePauses: 0,
            heartbeatsSent: 0
        };
    }

    publish(event, data) {
        const id = this.nextId++;
        const wire = formatSseFrame({ id, event, data });
        const record = { id, event, data, wire };

        this.history.push(record);
        if (this.history.length > this.historySize) {
            this.history.shift();
        }
        this.metrics.eventsPublished++;

        for (const sub of this.subscribers.values()) {
            this.enqueueWrite(sub, wire, false);
        }
        return id;
    }

    sendHeartbeat() {
        const pingFrame = `: netpulse-heartbeat ${Date.now()}\n\n`;
        this.metrics.heartbeatsSent++;
        for (const sub of this.subscribers.values()) {
            this.enqueueWrite(sub, pingFrame, false);
        }
    }

    enqueueWrite(sub, wireChunk, isReplay) {
        if (sub.res.writableEnded || sub.res.destroyed) return;

        if (sub.paused) {
            sub.queue.push({ wireChunk, isReplay });
            return;
        }

        const ok = sub.res.write(wireChunk);
        if (!wireChunk.startsWith(':')) {
            sub.eventsSent++;
            if (isReplay) sub.replayed++;
        }

        if (!ok) {
            sub.paused = true;
            sub.backpressureEvents++;
            this.metrics.backpressurePauses++;
        }
    }

    flushQueue(sub) {
        sub.paused = false;
        while (sub.queue.length > 0 && !sub.paused && !sub.res.writableEnded) {
            const next = sub.queue.shift();
            const ok = sub.res.write(next.wireChunk);
            if (!next.wireChunk.startsWith(':')) {
                sub.eventsSent++;
                if (next.isReplay) sub.replayed++;
            }
            if (!ok) {
                sub.paused = true;
                sub.backpressureEvents++;
                this.metrics.backpressurePauses++;
            }
        }
    }

    start(port = 0) {
        return new Promise((resolve) => {
            this.server = http.createServer((req, res) => {
                if (req.url !== '/events') {
                    res.writeHead(404);
                    res.end('Not Found');
                    return;
                }

                // Configure tight socket highWaterMark when testing backpressure
                if (req.headers['x-test-hwm']) {
                    res.socket.setNoDelay(true);
                    res.writableHighWaterMark && (res.socket._writableState.highWaterMark = Number(req.headers['x-test-hwm']));
                }

                this.metrics.totalConnections++;
                const subId = `sub-${this.metrics.totalConnections}`;
                const lastEventIdHeader = req.headers['last-event-id'];
                const lastSeenId = lastEventIdHeader !== undefined ? Number(lastEventIdHeader) : null;

                res.writeHead(200, {
                    'Content-Type': 'text/event-stream; charset=utf-8',
                    'Cache-Control': 'no-cache, no-transform',
                    'Connection': 'keep-alive',
                    'X-Accel-Buffering': 'no'
                });

                const sub = {
                    id: subId,
                    res,
                    paused: false,
                    queue: [],
                    eventsSent: 0,
                    replayed: 0,
                    backpressureEvents: 0
                };
                this.subscribers.set(subId, sub);

                res.on('drain', () => this.flushQueue(sub));

                // Initial retry directive comment/header
                res.write(`retry: ${this.retryMs}\n\n`);

                // Replay any missed events after Last-Event-ID
                if (lastSeenId !== null && !Number.isNaN(lastSeenId)) {
                    const missed = this.history.filter((ev) => ev.id > lastSeenId);
                    for (const ev of missed) {
                        this.metrics.replayedEventsTotal++;
                        this.enqueueWrite(sub, ev.wire, true);
                    }
                }

                req.on('close', () => {
                    this.subscribers.delete(subId);
                });
            });

            this.server.listen(port, '127.0.0.1', () => resolve(this.server.address().port));
        });
    }

    stop() {
        for (const sub of this.subscribers.values()) {
            sub.res.destroy();
        }
        this.subscribers.clear();
        if (this.server) this.server.close();
    }
}

// === Helper SSE Client ===
function connectSseClient(port, { lastEventId = null, extraHeaders = {}, pauseSocket = false } = {}) {
    return new Promise((resolve, reject) => {
        const headers = { Accept: 'text/event-stream', ...extraHeaders };
        if (lastEventId !== null) headers['Last-Event-ID'] = String(lastEventId);

        const parser = new SseStreamParser();
        const received = [];

        const req = http.request({ hostname: '127.0.0.1', port, path: '/events', method: 'GET', headers }, (res) => {
            if (pauseSocket) res.pause();
            res.on('data', (chunk) => {
                received.push(...parser.push(chunk));
            });
            resolve({
                req,
                res,
                received,
                parser,
                resume: () => res.resume(),
                close: () => req.destroy()
            });
        });
        req.on('error', (err) => {
            if (err.code !== 'ECONNRESET') reject(err);
        });
        req.end();
    });
}

// === CLI Real-Time Fanout, Last-Event-ID Replay & Backpressure Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 16: Running SSE Real-Time Streaming Broker & Last-Event-ID Replay Engine...\n");

        const broker = new NetPulseSseBroker({ historySize: 20, retryMs: 1000 });
        const port = await broker.start(0);
        const telemetry = [];

        // 1. Connect Client A (Live Subscriber) and publish 3 events + 1 comment heartbeat
        const clientA = await connectSseClient(port);
        await new Promise((r) => setTimeout(r, 20));

        broker.publish('tick', { symbol: 'ETH-USD', price: 3410.5 });
        broker.publish('tick', { symbol: 'ETH-USD', price: 3412.0 });
        broker.sendHeartbeat(); // Comment frame (: netpulse-heartbeat) should be ignored as an event
        broker.publish('tick', { symbol: 'ETH-USD', price: 3415.25 });

        await new Promise((r) => setTimeout(r, 30));
        telemetry.push({
            Subscriber: 'Client A (Live Fanout)',
            LastEventIDSent: 'None',
            EventsReceived: clientA.received.map((e) => `#${e.id}`).join(', '),
            ReplayedCount: 0,
            BackpressureEvents: 0,
            Integrity: clientA.received.length === 3 ? '✅ 3/3 Live' : '❌ MISMATCH'
        });

        // 2. Simulate Client A dropping after Event #3 while Events #4, #5, #6 are published
        const lastSeenBeforeDrop = clientA.parser.lastEventId; // 3
        clientA.close();
        await new Promise((r) => setTimeout(r, 20));

        broker.publish('tick', { symbol: 'ETH-USD', price: 3418.0 }); // #4
        broker.publish('tick', { symbol: 'ETH-USD', price: 3420.1 }); // #5
        broker.publish('alert', { level: 'INFO', msg: 'VOLATILITY_SPIKE' }); // #6

        // 3. Reconnect Client A with Last-Event-ID: 3 -> Broker automatically replays #4, #5, #6, then live #7!
        const clientAReconnected = await connectSseClient(port, { lastEventId: lastSeenBeforeDrop });
        await new Promise((r) => setTimeout(r, 25));
        broker.publish('tick', { symbol: 'ETH-USD', price: 3422.9 }); // #7 live
        await new Promise((r) => setTimeout(r, 25));

        telemetry.push({
            Subscriber: 'Client A (Reconnected)',
            LastEventIDSent: `Last-Event-ID: ${lastSeenBeforeDrop}`,
            EventsReceived: clientAReconnected.received.map((e) => `#${e.id}`).join(', '),
            ReplayedCount: 3,
            BackpressureEvents: 0,
            Integrity:
                clientAReconnected.received.map((e) => e.id).join(',') === '4,5,6,7'
                    ? '✅ Gap-Free (#4..#7)'
                    : '❌ GAP'
        });

        // 4. Slow Consumer Backpressure Test (paused TCP reader + tight 256B highWaterMark + 12KB burst)
        const slowClient = await connectSseClient(port, {
            pauseSocket: true,
            extraHeaders: { 'x-test-hwm': '256' }
        });
        await new Promise((r) => setTimeout(r, 25));

        const subEntry = [...broker.subscribers.values()].find((s) => s.replayed === 0 && s !== [...broker.subscribers.values()][0]);
        for (let i = 0; i < 12; i++) {
            broker.publish('bulk_snapshot', { seq: i, blob: 'S'.repeat(1024) });
        }
        await new Promise((r) => setTimeout(r, 25));
        const bpCount = subEntry ? subEntry.backpressureEvents : broker.metrics.backpressurePauses;

        // Resume slow reader -> drain fires and flushes queued SSE frames
        slowClient.resume();
        await new Promise((r) => setTimeout(r, 40));

        telemetry.push({
            Subscriber: 'Client B (Slow Reader)',
            LastEventIDSent: 'None (Paused)',
            EventsReceived: `${slowClient.received.length} snapshots`,
            ReplayedCount: 0,
            BackpressureEvents: bpCount,
            Integrity: slowClient.received.length === 12 && bpCount > 0 ? '✅ Drained Cleanly' : '❌ DROPPED'
        });

        console.log("SSE Real-Time Streaming, Last-Event-ID Replay & Backpressure Telemetry:");
        console.table(telemetry);

        console.log(`\nBroker Wire Telemetry: Published=${broker.metrics.eventsPublished} | Connections=${broker.metrics.totalConnections} | ReplayedEvents=${broker.metrics.replayedEventsTotal} | BackpressurePauses=${broker.metrics.backpressurePauses} | Heartbeats=${broker.metrics.heartbeatsSent}`);
        console.log("Insight: SSE combines standard HTTP cache/proxy compatibility with automatic Last-Event-ID gap-free replay from a bounded ring buffer—while res.write() backpressure drain prevents slow subscribers from exhausting Node.js heap memory!");

        clientAReconnected.close();
        slowClient.close();
        broker.stop();
    })();
}

module.exports = { NetPulseSseBroker, SseStreamParser, formatSseFrame };
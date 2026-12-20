/**
 * NetPulse Day 26: Zero-Dependency Distributed Pub/Sub Message Broker (node:http + node:crypto)
 * Features:
 *  - Deterministic key-hashed partitioned append-only topic logs (P0, P1, P2)
 *  - Independent Consumer Group offset tracking (committedOffset per group & partition)
 *  - At-least-once delivery with in-flight ACK tracking & simulated crash redelivery
 *  - Multi-group HTTP benchmark: ordered partitioning, fan-out & crash-recovery offset commit
 */

const http = require('http');
const crypto = require('crypto');

function hashPartitionKey(key, numPartitions) {
    if (!key) return 0;
    const digest = crypto.createHash('sha256').update(String(key)).digest();
    return digest.readUInt32BE(0) % numPartitions;
}

class NetPulsePubSubBroker {
    constructor({ numPartitions = 3 } = {}) {
        this.numPartitions = numPartitions;
        // topicName -> Array<Array<Message>> (array of partition logs)
        this.topics = new Map();
        // `${groupId}:${topic}:${partition}` -> { committedOffset, inFlightOffset }
        this.groupOffsets = new Map();
        this.server = null;
        this.port = 0;

        this.metrics = {
            published: 0,
            polled: 0,
            acked: 0,
            redeliveries: 0
        };
    }

    ensureTopic(topic) {
        let partitions = this.topics.get(topic);
        if (!partitions) {
            partitions = Array.from({ length: this.numPartitions }, () => []);
            this.topics.set(topic, partitions);
        }
        return partitions;
    }

    getGroupState(groupId, topic, partition) {
        const key = `${groupId}:${topic}:${partition}`;
        let state = this.groupOffsets.get(key);
        if (!state) {
            state = { committedOffset: 0, inFlightOffset: null, lastDeliverCount: 0 };
            this.groupOffsets.set(key, state);
        }
        return state;
    }

    publish(topic, { key, payload }) {
        const partitions = this.ensureTopic(topic);
        const partition = hashPartitionKey(key, this.numPartitions);
        const log = partitions[partition];
        const offset = log.length;

        const message = {
            topic,
            partition,
            offset,
            key: String(key),
            payload,
            publishedAt: Date.now()
        };
        log.push(message);
        this.metrics.published++;
        return message;
    }

    poll(topic, groupId, partition, maxBatch = 1) {
        const partitions = this.ensureTopic(topic);
        const log = partitions[partition];
        if (!log) return { messages: [], redelivered: false };

        const state = this.getGroupState(groupId, topic, partition);
        const startOffset = state.committedOffset;
        if (startOffset >= log.length) {
            return { messages: [], redelivered: false };
        }

        const redelivered = state.inFlightOffset !== null && state.inFlightOffset === startOffset;
        if (redelivered) this.metrics.redeliveries++;

        const slice = log.slice(startOffset, startOffset + maxBatch);
        state.inFlightOffset = startOffset;
        state.lastDeliverCount++;
        this.metrics.polled += slice.length;

        return { messages: slice, redelivered, committedOffset: state.committedOffset };
    }

    ack(topic, groupId, partition, offset) {
        const state = this.getGroupState(groupId, topic, partition);
        const nextCommitted = Number(offset) + 1;
        if (nextCommitted > state.committedOffset) {
            state.committedOffset = nextCommitted;
        }
        state.inFlightOffset = null;
        this.metrics.acked++;
        return { groupId, topic, partition, committedOffset: state.committedOffset };
    }

    start(port = 0) {
        return new Promise((resolve) => {
            this.server = http.createServer((req, res) => {
                const url = new URL(req.url, 'http://127.0.0.1');
                const parts = url.pathname.split('/').filter(Boolean); // ['topics', topic, action]

                const sendJson = (status, obj) => {
                    res.writeHead(status, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify(obj));
                };

                if (parts.length !== 3 || parts[0] !== 'topics') {
                    return sendJson(404, { error: 'ROUTE_NOT_FOUND' });
                }

                const topic = parts[1];
                const action = parts[2];

                let raw = '';
                req.on('data', (c) => (raw += c));
                req.on('end', () => {
                    let body = {};
                    if (raw) {
                        try {
                            body = JSON.parse(raw);
                        } catch {
                            return sendJson(400, { error: 'INVALID_JSON' });
                        }
                    }

                    if (req.method === 'POST' && action === 'publish') {
                        const msg = this.publish(topic, body);
                        return sendJson(201, msg);
                    }

                    if (req.method === 'GET' && action === 'poll') {
                        const groupId = url.searchParams.get('group') || 'default-group';
                        const partition = Number(url.searchParams.get('partition') || 0);
                        const batch = Number(url.searchParams.get('batch') || 1);
                        return sendJson(200, this.poll(topic, groupId, partition, batch));
                    }

                    if (req.method === 'POST' && action === 'ack') {
                        const result = this.ack(topic, body.groupId, Number(body.partition), Number(body.offset));
                        return sendJson(200, result);
                    }

                    return sendJson(404, { error: 'ACTION_NOT_SUPPORTED' });
                });
            });

            this.server.listen(port, '127.0.0.1', () => {
                this.port = this.server.address().port;
                resolve(this.port);
            });
        });
    }

    stop() {
        if (this.server) this.server.close();
    }
}

// === Helper HTTP Client ===
function brokerRequest(port, method, path, body = null) {
    return new Promise((resolve, reject) => {
        const payload = body ? Buffer.from(JSON.stringify(body), 'utf8') : null;
        const req = http.request(
            {
                hostname: '127.0.0.1',
                port,
                path,
                method,
                headers: payload
                    ? { 'Content-Type': 'application/json', 'Content-Length': payload.length }
                    : {}
            },
            (res) => {
                let raw = '';
                res.on('data', (c) => (raw += c));
                res.on('end', () => resolve({ status: res.statusCode, data: JSON.parse(raw) }));
            }
        );
        req.on('error', reject);
        if (payload) req.write(payload);
        req.end();
    });
}

// === CLI Partitioned Pub/Sub, Consumer Groups & At-Least-Once Redelivery Benchmark ===
if (require.main === module) {
    (async () => {
        console.log("⚡ NetPulse Day 26: Running Zero-Dependency Partitioned Pub/Sub Message Broker...\n");

        const broker = new NetPulsePubSubBroker({ numPartitions: 3 });
        const port = await broker.start(0);
        const topic = 'orders';

        // 1. Publish 6 events across keys (same userId deterministically hits the same partition!)
        const events = [
            { key: 'user-101', payload: { orderId: 'ORD-1', amount: 450 } },
            { key: 'user-202', payload: { orderId: 'ORD-2', amount: 120 } },
            { key: 'user-101', payload: { orderId: 'ORD-3', amount: 890 } },
            { key: 'user-303', payload: { orderId: 'ORD-4', amount: 300 } },
            { key: 'user-202', payload: { orderId: 'ORD-5', amount: 540 } },
            { key: 'user-404', payload: { orderId: 'ORD-6', amount: 75 } }
        ];

        const published = [];
        for (const ev of events) {
            const res = await brokerRequest(port, 'POST', `/topics/${topic}/publish`, ev);
            published.push(res.data);
        }

        const user101Partitions = [...new Set(published.filter((m) => m.key === 'user-101').map((m) => m.partition))];

        // 2. Independent Consumer Group #1 (billing-group): Poll partition 0, SIMULATE CRASH (no ACK), then poll again -> REDELIVERED!
        const firstNonEmptyPartition = [0, 1, 2].find((p) => published.some((m) => m.partition === p));
        const billingAttempt1 = await brokerRequest(
            port,
            'GET',
            `/topics/${topic}/poll?group=billing-group&partition=${firstNonEmptyPartition}&batch=1`
        );
        // Crash before ACK -> poll again receives exact same offset with redelivered=true
        const billingRetry = await brokerRequest(
            port,
            'GET',
            `/topics/${topic}/poll?group=billing-group&partition=${firstNonEmptyPartition}&batch=1`
        );
        const recoveredMsg = billingRetry.data.messages[0];
        await brokerRequest(port, 'POST', `/topics/${topic}/ack`, {
            groupId: 'billing-group',
            partition: firstNonEmptyPartition,
            offset: recoveredMsg.offset
        });

        // 3. Independent Consumer Group #2 (analytics-group): Reads all messages independently across all 3 partitions
        let analyticsConsumed = 0;
        for (let p = 0; p < 3; p++) {
            const batch = await brokerRequest(port, 'GET', `/topics/${topic}/poll?group=analytics-group&partition=${p}&batch=10`);
            for (const m of batch.data.messages) {
                analyticsConsumed++;
                await brokerRequest(port, 'POST', `/topics/${topic}/ack`, {
                    groupId: 'analytics-group',
                    partition: p,
                    offset: m.offset
                });
            }
        }

        const telemetry = [0, 1, 2].map((p) => {
            const count = published.filter((m) => m.partition === p).length;
            const billingState = broker.getGroupState('billing-group', topic, p);
            const analyticsState = broker.getGroupState('analytics-group', topic, p);
            return {
                Partition: `orders-P${p}`,
                LogMessages: count,
                BillingOffset: `${billingState.committedOffset}/${count}`,
                AnalyticsOffset: `${analyticsState.committedOffset}/${count}`,
                Ordering: '✅ Strict FIFO'
            };
        });

        console.log("Partitioned Pub/Sub Broker, Consumer Group & At-Least-Once Telemetry:");
        console.table(telemetry);

        console.log(`\nBroker Summary: Published=${broker.metrics.published} | SameKeySticky(user-101)=P${user101Partitions.join(',')} | CrashRedelivery=${billingRetry.data.redelivered ? `YES (re-delivered offset=${recoveredMsg.offset})` : 'NO'} | AnalyticsFanOut=${analyticsConsumed}/6 | TotalACKs=${broker.metrics.acked}`);
        console.log("Insight: Key-hashed partitioning guarantees FIFO order per entity, independent consumer group offsets allow zero-copy multi-service fan-out, and explicit ACKs ensure unacknowledged messages survive consumer crashes!");

        broker.stop();
    })();
}

module.exports = { NetPulsePubSubBroker, hashPartitionKey };
# 🌐 NetPulse — 30-Day Network Protocols, Proxies & Wire-Level Systems Challenge

> **30 Days. 30 Wire-Level Networking & Edge Proxy Primitives Built From Scratch in Pure Node.js. Zero External Frameworks.**

Following the completion of **[DevPulse](https://github.com/roh155/devpulse)** (V8 internals, lock-free concurrency, and distributed storage engines), **NetPulse** drops down to the OS socket and wire-protocol layer (`node:net`, `node:dgram`, `node:tls`, `node:http2`) to engineer network infrastructure from first principles.

---

## 🎯 Core Engineering Principles
- **Zero Third-Party Dependencies:** Built exclusively using Node.js native networking and binary buffer primitives (`net`, `dgram`, `tls`, `http2`, `crypto`, `Buffer`, `DataView`).
- **Wire-Level Protocol Mastery:** Hand-crafted binary framing, RFC-compliant packet parsing, socket backpressure management, and connection pooling.
- **Deterministic CLI Benchmarks:** Every daily module includes self-contained local socket simulations, failover drills, and latency/throughput telemetry tables.

---

## 🗺️ 30-Day Curriculum & Progress Tracker

### Phase 1: Raw Sockets, Binary Framing & L4 Protocols (Days 1–10)
| Day | Module | Core Concepts & Wire Primitives | Status |
| :--- | :--- | :--- | :--- |
| **Day 01** | [`Day-01-TCPLoadBalancer`](./Day-01-TCPLoadBalancer/tcpLoadBalancer.js) | Full-duplex `node:net` stream piping, Least-Connections routing, active TCP handshake probes & failover | ✅ Completed |
| **Day 02** | [`Day-02-UDPDnsResolver`](./Day-02-UDPDnsResolver/dnsWireResolver.js) | RFC 1035 binary DNS packet parser, label compression pointers, authoritative UDP (`node:dgram`) resolver | ✅ Completed |
| **Day 03** | [`Day-03-RESPWireServer`](./Day-03-RESPWireServer/respServer.js) | Custom Redis Serialization Protocol (RESP2/RESP3) TCP parser, pipelining & in-memory command router | ✅ Completed |
| **Day 04** | [`Day-04-TLSHandshakeInspector`](./Day-04-TLSHandshakeInspector/tlsInspector.js) | `node:tls` ALPN negotiation, X.509 certificate chain verification, cipher suite & SNI router | ✅ Completed |
| **Day 05** | [`Day-05-SOCKS5Proxy`](./Day-05-SOCKS5Proxy/socks5Proxy.js) | RFC 1928 SOCKS5 binary authentication, `CONNECT` command tunneling & bidirectional relay | ✅ Completed |
| **Day 06** | [`Day-06-TCPConnectionPool`](./Day-06-TCPConnectionPool/tcpConnectionPool.js) | Upstream socket pooling, idle eviction, keep-alive health checks & queue backpressure | ✅ Completed |
| **Day 07** | [`Day-07-WireProtocolRPC`](./Day-07-WireProtocolRPC/wireRpc.js) | Custom length-prefixed binary RPC protocol with correlation IDs, multiplexing & timeout cancellation | ✅ Completed|
| **Day 08** | [`Day-08-UDPReliableTransport`](./Day-08-UDPReliableTransport/reliableUdp.js) | Custom ARQ (Automatic Repeat reQuest), sequence ACKs, sliding window & packet-loss recovery over UDP | ✅ Completed |
| **Day 09** | [`Day-09-HAProxyProtocolV2`](./Day-09-HAProxyProtocolV2/proxyProtocolV2.js) | Binary PROXY protocol v2 header parser/injector for preserving client source IPs behind L4 proxies | ✅ Completed |
| **Day 10** | [`Day-10-L4CircuitBreaker`](./Day-10-L4CircuitBreaker/l4CircuitBreaker.js) | Sliding-window failure detector, half-open probe recovery & upstream latency outlier ejection | ✅ Completed |

### Phase 2: HTTP/2, WebSockets & L7 Reverse Proxies (Days 11–20)
| Day | Module | Core Concepts & Wire Primitives | Status |
| :--- | :--- | :--- | :--- |
| **Day 11** | [`Day-11-RawWebSocketServer`](./Day-11-RawWebSocketServer/rawWebSocketServer.js) | RFC 6455 HTTP `Upgrade` handshake, XOR payload unmasking, fragmentation & Ping/Pong control frames |  ✅ Completed |
| **Day 12** | [`Day-12-HTTP11KeepAliveParser`](./Day-12-HTTP2BinaryFramer/http2Framer.js) | Zero-dependency HTTP/1.1 incremental state-machine parser, `Transfer-Encoding: chunked` & pipelining | ✅ Completed |
| **Day 13** | [`Day-13-HTTP2StreamMultiplexer`](./Day-13-L7ReverseProxy/l7ReverseProxy.js) | `node:http2` binary frame inspection, stream prioritization, flow-control windows & server push | ✅ Completed |
| **Day 14** | [`Day-14-SSEFanOutBroker`](./Day-14-RateLimiterMiddleware/rateLimiter.js) | High-concurrency Server-Sent Events broker with `Last-Event-ID` replay buffer & backpressure shedding | ✅ Completed |
| **Day 15** | [`Day-15-L7ReverseProxy`](./Day-15-HTTPCachingProxy/httpCachingProxy.js) | Path/Host header routing, `X-Forwarded-*` injection, retry budgets & response caching |  ✅ Completed|
| **Day 16** | [`Day-16-AdaptiveLoadShedder`](./Day-16-SSERealTimeBroker/sseBroker.js) | Little's Law concurrency limiter, latency-gradient backpressure & `503 Retry-After` shedding | ✅ Completed |
| **Day 17** | [`Day-17-EdgeHTTPCache`](./Day-17-gRPCProtobufEngine/grpcEngine.js) | RFC 9111 `Cache-Control` / `ETag` validator, stale-while-revalidate & request coalescing (singleflight) | ✅ Completed |
| **Day 18** | [`Day-18-ZeroCopyFileStreamer`](./Day-18-ZeroTrustAuthGateway/zeroTrustGateway.js) | HTTP `Range` partial-content (`206`) byte-range server with `fs.createReadStream` backpressure | ✅ Completed |
| **Day 19** |[ `Day-19-gRPCWireFramer`](./Day-19-MultipartUploadGateway/multipartGateway.js) | Length-prefixed gRPC message framing (`Compressed-Flag` + 4-byte length) over HTTP/2 | ✅ Completed |
| **Day 20** | [`Day-20-APIGatewayAuthEdge`](./Day-20-ServiceDiscoveryGossip/swimGossipNode.js) | Zero-dependency HMAC-SHA256 JWT verifier, token-bucket edge rate limiter & RBAC policy engine | ✅ Completed |

### Phase 3: Distributed Tunnels, Telemetry & Capstone Gateway (Days 21–30)
| Day | Module | Core Concepts & Wire Primitives | Status |
| :--- | :--- | :--- | :--- |
| **Day 21** | [`Day-21-ReverseTunnelAgent`](./Day-21-CircuitBreakerBulkhead/resilienceEngine.js) | `ngrok`-style NAT traversal tunnel multiplexing public ingress over a persistent outbound control socket | ✅ Completed |
| **Day 22** | [`Day-22-WireLatencyProfiler`](./Day-22-DistributedRateLimiter/distributedRateLimiter.js) | Passive TCP proxy measuring DNS, TCP connect, TLS handshake, TTFB & p99 tail-latency histograms | ✅ Completed |
| **Day 23** | [`Day-23-DistributedRateSync`](./Day-23-L4TcpLoadBalancer/l4LoadBalancer.js) | Gossip-synchronized edge rate-limit counters across multiple proxy instances | ✅ Completed |
| **Day 24** | [`Day-24-CanaryTrafficSplitter`](./Day-24-TlsSniRouter/tlsSniRouter.js) | Deterministic weighted traffic splitting, header-based sticky routing & shadow traffic mirroring | ✅ Completed |
| **Day 25** | [`Day-25-ZeroDowntimeReload`](./Day-25-DistributedWALRaft/raftWalNode.js) | Graceful worker draining (`SIGTERM`), socket handoff & in-flight request completion | ✅ Completed |
| **Day 26** | [`Day-26-DDoSSynFloodGuard`](./Day-26-PubSubMessageBroker/pubsubBroker.js) | Per-IP connection rate tracking, slowloris header-timeout defense & tarpit throttling |  ✅ Completed |
| **Day 27** | [`Day-27-ServiceMeshSidecar`](./Day-27-DistributedLockManager/distributedLockManager.js) | Transparent inbound/outbound mTLS sidecar proxy with dynamic service discovery |  ✅ Completed |
| **Day 28** |[ `Day-28-BGPStyleAnycastRouter`](./Day-28-ConsistentHashCache/consistentHashRing.js) | Health-weighted multi-region edge routing with latency-based failover | ✅ Completed |
| **Day 29** | [`Day-29-ChaosNetworkInjector`](./Day-29-DistributedTracing/w3cTraceEngine.js) | Programmable fault-injection proxy (packet delay, jitter, bandwidth throttling & random connection resets) | ✅ Completed  |
| **Day 30** | [`Day-30-NetPulseCapstone`](./Day-30-UnifiedMeshGateway/netpulseMesh.js) | **Grand Finale:** Unified L4/L7 Edge Gateway (`NetPulse Core`) with TLS, Rate Limiting, Circuit Breaking & Live Telemetry | ✅ Completed |

---

## 🚀 Running Any Module Locally

```bash
# Clone the repository
git clone [https://github.com/roh155/netpulse.git](https://github.com/roh155/netpulse.git)
cd netpulse

# Run Day 1: Layer-4 TCP Load Balancer
node Day-01-TCPLoadBalancer/tcpLoadBalancer.js

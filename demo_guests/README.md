# Demo guests

Small native guests used for demos and smoke tests, separate from Linux container workloads. They run at CPL3 and reach the outside world only through the network and file service, which owns the network connections and relays request bytes to them.

- [main.rs](main.rs) — Entry point for the demo guests.
- [http_service.rs](http_service.rs) — Plain-text HTTP responder for `GET /` and `/echo/<token>`.
- [udp_ping.rs](udp_ping.rs) — Replies "pong" to UDP "ping" requests; diagnostic builds also test memory mapping and EPT faults.

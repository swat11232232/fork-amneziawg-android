# HYDRA multiplexing and WPACK header compression

Two opt-in layers inside the WireGuard transport payload, implemented in
the Rust engine (`src/hydra.rs`, `src/wpack.rs`, wired in `src/engine.rs`):

```
TUN IP packet
  -> WPACK compress headers        (optional, wpack=on)
  -> HYDRA stream mux/coalesce     (optional, hydra=on; wpack implies hydra)
  -> WireGuard transport packet    (Tunn::encapsulate, as before)
  -> UDP send_to, one per datagram (Titanium-paced)
```

The old syscall-level UDP batching in the engine's send path is gone.
Coalescing now happens in HYDRA, before encryption, where one datagram
carries many small IP packets behind a single AEAD tag — saving both the
syscall and the per-packet WireGuard transport header/tag.

## Configuration

In the `[Interface]` section, on **both** ends of the tunnel (like every
AmneziaWG parameter, these must match on peer and server):

```ini
Hydra = on
Wpack = on
```

`Wpack = on` implies `Hydra = on`. Both default to off, which is the
stock AmneziaWG wire format. A peer without HYDRA would deliver HYDRA
datagrams to its TUN as invalid protocol-253 packets and drop them, so
enabling this on one side only breaks that tunnel — by design there is no
fallback probing, because WireGuard has no negotiation channel and a stock
peer never answers.

## HYDRA (HTTP/3-like multiplexing)

Modelled on QUIC (RFC 9000) streams and HTTP/3 (RFC 9114) framing:

| HYDRA | Origin |
| --- | --- |
| Frame = type/length varints + payload | RFC 9114 §7.2 |
| DATA / SETTINGS / GOAWAY control frames | RFC 9114 §4.2, §7.2.4 |
| Stream ids, low bits = initiator/direction | RFC 9000 §2.1 |
| Per-stream + connection flow-control windows | RFC 9000 §4 |
| Varint encoding | RFC 9000 §16 |
| Packing frames of many streams into one datagram | RFC 9000 §12.2 coalescing |

Differences forced by the underlay:

* **Unreliable messages, not reliable streams.** QUIC retransmits, so a
  receiver can wait for a hole to fill. WireGuard/UDP drops whole packets
  and never retransmits data. A HYDRA message is delivered only when all
  of its fragments arrived; a lost fragment abandons that one message.
  Other streams — and the next message on the same stream — are never
  blocked behind the hole (the head-of-line property HTTP/3 exists to
  remove). This matches RFC 9221 datagram semantics; TCP above retransmits.
* **Streams are per-flow, unidirectional.** A TUN packet's 5-tuple picks
  its stream; ids step by 4 through the client-bidi space. Scheduling is
  strict priority (ICMP/DNS/SYN first, bulk last — a local RFC 9218-style
  heuristic) with round-robin inside a priority.
* **20-byte header shaped like an IPv4 header.** `awgtun` only releases
  transport payloads that look like IP packets to the TUN. HYDRA's header
  satisfies that check (`0x45`, total-length = datagram length) while
  carrying the `HYDR` magic, a datagram sequence, frame count, priority
  and an RFC 1071 header checksum in the remaining fields. The engine
  ignores the pseudo source address and re-checks AllowedIPs on the real
  IP source after demultiplexing.

Flow control: both sides advertise an initial connection window
(256 KiB) and per-stream window (64 KiB) in SETTINGS; consuming half a
window earns a fresh absolute credit (`WINDOW_UPDATE` /
`MAX_STREAM_DATA`). Queues and reassembly buffers are hard-capped;
overflow drops packets instead of growing memory.

## WPACK (QPACK-like header compression)

Modelled on QPACK (RFC 9204), applied to IP header fields instead of
HTTP field lines, *inside* WireGuard where the plaintext is (ciphertext
is incompressible). Payload bytes always pass through literally — only
the repeating L3/L4 header fields are compressed:

| WPACK | QPACK analogue |
| --- | --- |
| Static table of (protocol, dst port) pairs | Static table, RFC 9204 App. A |
| Dynamic table of flow templates, FIFO eviction, entry size = stable + 32 | §3.2 |
| Absolute indexes, relative references | §3.2.6 |
| Prefixed integers | RFC 7541 §5.1 via RFC 9204 §4.1.1 |
| Insert count per frame (Required Insert Count) | §4.5.1.1 |
| STATIC_REF = literal with name reference | §4.5.4 |

Adaptations: QPACK may block streams until inserts arrive over its
reliable encoder stream; WPACK packets referencing a lost insert are
dropped (same loss class the underlay causes) and the encoder re-literals
an entry after 64 indexed uses so damage is bounded. Huffman coding is
not ported — IP fields are fixed-width binary. Volatile per-packet fields
(IP id/TTL, TCP seq/ack/flags/window, checksums) travel as a literal
delta; checksums are recomputed on decode. Anything WPACK cannot win on
(unparseable, fragmented, or smaller than its own framing) travels as a
`RAW` frame, so enabling WPACK never corrupts exotic traffic.

Typical effect: a TCP ACK or a small DNS/QUIC packet drops from
40–80 bytes of headers to a 1–3 byte indexed reference plus its delta,
and bulk packets save the full L3/L4 header minus a few bytes.

## Security notes

* Both layers sit inside the WireGuard AEAD envelope: no new plaintext
  fingerprint on the wire, packet sizes only shrink.
* Decoders bound every allocation (dynamic table capacity, reassembly
  cap, queue cap) and reject truncated/overflowing varints and prefixed
  integers; malformed datagrams are dropped, never panicked on.
* HYDRA/WPACK state is per peer and keyed by nothing secret — the AEAD
  already authenticates every datagram before demultiplexing.

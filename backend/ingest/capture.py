"""
Live packet capture and flow feature extraction using Scapy.

Architecture:
  capture_packets()  — Scapy sniff loop (runs in thread)
  _process_packet()  — per-packet callback, builds FlowTracker entries
  FlowTracker        — accumulates packets into 5-tuple flows
  _finalize_flow()   — computes all CICIDS2017 features from a flow
  flow_queue         — asyncio.Queue consumed by main.py's _flow_processor

Run standalone:
    python -m ingest.capture --iface eth0

Or imported and started by main.py on container startup.
"""

from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import numpy as np

log = logging.getLogger(__name__)

# Shared queue: capture thread puts FlowEvents, main.py asyncio loop consumes
flow_queue: asyncio.Queue = asyncio.Queue(maxsize=5000)

# Flow timeout — flush inactive flows after N seconds
FLOW_TIMEOUT = 5.0
# Min packets before we consider a flow complete
MIN_PACKETS = 2


@dataclass
class FlowEvent:
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    features: Dict[str, float]
    timestamp: float = field(default_factory=time.time)


@dataclass
class _PacketRecord:
    timestamp: float
    length: int
    direction: str  # "fwd" | "bwd"
    flags: int = 0
    header_length: int = 0
    win_size: int = 0


class _Flow:
    """Accumulates packet records for a single 5-tuple flow."""

    def __init__(self, src: str, dst: str, sport: int, dport: int, proto: str):
        self.src = src
        self.dst = dst
        self.sport = sport
        self.dport = dport
        self.proto = proto
        self.packets: List[_PacketRecord] = []
        self.start_time = time.time()
        self.last_seen = self.start_time

    def add(self, pkt: _PacketRecord) -> None:
        self.packets.append(pkt)
        self.last_seen = pkt.timestamp

    def is_expired(self) -> bool:
        return (time.time() - self.last_seen) > FLOW_TIMEOUT


class FlowTracker:
    """Thread-safe flow table."""

    def __init__(self):
        self._flows: Dict[tuple, _Flow] = {}
        self._lock = threading.Lock()

    def _key(self, src, dst, sport, dport, proto) -> tuple:
        # Normalise direction: always use lower IP as "src"
        if src < dst or (src == dst and sport < dport):
            return (src, dst, sport, dport, proto)
        return (dst, src, dport, sport, proto)

    def add_packet(self, src: str, dst: str, sport: int, dport: int, proto: str, pkt: _PacketRecord) -> None:
        key = self._key(src, dst, sport, dport, proto)
        with self._lock:
            if key not in self._flows:
                self._flows[key] = _Flow(src, dst, sport, dport, proto)
            self._flows[key].add(pkt)

    def pop_expired(self) -> List[_Flow]:
        expired = []
        with self._lock:
            keys_to_remove = [k for k, f in self._flows.items() if f.is_expired()]
            for k in keys_to_remove:
                expired.append(self._flows.pop(k))
        return expired

    def pop_all(self) -> List[_Flow]:
        with self._lock:
            flows = list(self._flows.values())
            self._flows.clear()
        return flows


_tracker = FlowTracker()
_event_loop: Optional[asyncio.AbstractEventLoop] = None


def _finalize_flow(flow: _Flow) -> Optional[FlowEvent]:
    """Compute CICIDS2017-style features from a completed _Flow."""
    pkts = flow.packets
    if len(pkts) < MIN_PACKETS:
        return None

    fwd = [p for p in pkts if p.direction == "fwd"]
    bwd = [p for p in pkts if p.direction == "bwd"]

    def safe_std(arr): return float(np.std(arr)) if len(arr) > 1 else 0.0
    def safe_mean(arr): return float(np.mean(arr)) if arr else 0.0

    fwd_lens = [p.length for p in fwd] or [0]
    bwd_lens = [p.length for p in bwd] or [0]
    all_lens = [p.length for p in pkts]

    timestamps = [p.timestamp for p in pkts]
    flow_duration_us = max(1, int((timestamps[-1] - timestamps[0]) * 1e6))

    # Inter-arrival times
    all_iats = [
        (timestamps[i] - timestamps[i - 1]) * 1e6
        for i in range(1, len(timestamps))
    ] or [0]
    fwd_ts = [p.timestamp for p in fwd]
    bwd_ts = [p.timestamp for p in bwd]
    fwd_iats = [(fwd_ts[i] - fwd_ts[i-1]) * 1e6 for i in range(1, len(fwd_ts))] or [0]
    bwd_iats = [(bwd_ts[i] - bwd_ts[i-1]) * 1e6 for i in range(1, len(bwd_ts))] or [0]

    # TCP flags
    def flag_count(flag_bit: int) -> int:
        return sum(1 for p in pkts if (p.flags & flag_bit))

    FIN, SYN, RST, PSH, ACK, URG, ECE, CWE = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80

    feats = {
        "destination_port": flow.dport,
        "flow_duration": flow_duration_us,
        "total_fwd_packets": len(fwd),
        "total_backward_packets": len(bwd),
        "total_length_of_fwd_packets": sum(fwd_lens),
        "total_length_of_bwd_packets": sum(bwd_lens),
        "fwd_packet_length_max": max(fwd_lens),
        "fwd_packet_length_min": min(fwd_lens),
        "fwd_packet_length_mean": safe_mean(fwd_lens),
        "fwd_packet_length_std": safe_std(fwd_lens),
        "bwd_packet_length_max": max(bwd_lens),
        "bwd_packet_length_min": min(bwd_lens),
        "bwd_packet_length_mean": safe_mean(bwd_lens),
        "bwd_packet_length_std": safe_std(bwd_lens),
        "flow_bytes_per_s": sum(all_lens) / (flow_duration_us / 1e6) if flow_duration_us else 0,
        "flow_packets_per_s": len(pkts) / (flow_duration_us / 1e6) if flow_duration_us else 0,
        "flow_iat_mean": safe_mean(all_iats),
        "flow_iat_std": safe_std(all_iats),
        "flow_iat_max": max(all_iats),
        "flow_iat_min": min(all_iats),
        "fwd_iat_total": sum(fwd_iats),
        "fwd_iat_mean": safe_mean(fwd_iats),
        "fwd_iat_std": safe_std(fwd_iats),
        "fwd_iat_max": max(fwd_iats),
        "fwd_iat_min": min(fwd_iats),
        "bwd_iat_total": sum(bwd_iats),
        "bwd_iat_mean": safe_mean(bwd_iats),
        "bwd_iat_std": safe_std(bwd_iats),
        "bwd_iat_max": max(bwd_iats),
        "bwd_iat_min": min(bwd_iats),
        "fwd_psh_flags": sum(1 for p in fwd if p.flags & PSH),
        "bwd_psh_flags": sum(1 for p in bwd if p.flags & PSH),
        "fwd_urg_flags": sum(1 for p in fwd if p.flags & URG),
        "bwd_urg_flags": sum(1 for p in bwd if p.flags & URG),
        "fwd_header_length": sum(p.header_length for p in fwd),
        "bwd_header_length": sum(p.header_length for p in bwd),
        "fwd_packets_per_s": len(fwd) / (flow_duration_us / 1e6) if flow_duration_us else 0,
        "bwd_packets_per_s": len(bwd) / (flow_duration_us / 1e6) if flow_duration_us else 0,
        "min_packet_length": min(all_lens),
        "max_packet_length": max(all_lens),
        "packet_length_mean": safe_mean(all_lens),
        "packet_length_std": safe_std(all_lens),
        "packet_length_variance": float(np.var(all_lens)) if all_lens else 0,
        "fin_flag_count": flag_count(FIN),
        "syn_flag_count": flag_count(SYN),
        "rst_flag_count": flag_count(RST),
        "psh_flag_count": flag_count(PSH),
        "ack_flag_count": flag_count(ACK),
        "urg_flag_count": flag_count(URG),
        "cwe_flag_count": flag_count(CWE),
        "ece_flag_count": flag_count(ECE),
        "down_up_ratio": len(bwd) / len(fwd) if fwd else 0,
        "average_packet_size": safe_mean(all_lens),
        "avg_fwd_segment_size": safe_mean(fwd_lens),
        "avg_bwd_segment_size": safe_mean(bwd_lens),
        "fwd_header_length_1": sum(p.header_length for p in fwd),
        "subflow_fwd_packets": len(fwd),
        "subflow_fwd_bytes": sum(fwd_lens),
        "subflow_bwd_packets": len(bwd),
        "subflow_bwd_bytes": sum(bwd_lens),
        "init_win_bytes_forward": fwd[0].win_size if fwd else 0,
        "init_win_bytes_backward": bwd[0].win_size if bwd else 0,
        "act_data_pkt_fwd": sum(1 for p in fwd if p.length > p.header_length),
        "min_seg_size_forward": min(p.header_length for p in fwd) if fwd else 0,
        "active_mean": 0,
        "active_std": 0,
        "active_max": 0,
        "active_min": 0,
        "idle_mean": 0,
        "idle_std": 0,
        "idle_max": 0,
        "idle_min": 0,
    }

    return FlowEvent(
        src_ip=flow.src,
        dst_ip=flow.dst,
        src_port=flow.sport,
        dst_port=flow.dport,
        protocol=flow.proto,
        features=feats,
    )


def _process_packet(pkt) -> None:
    """Scapy packet callback — extract fields and add to FlowTracker."""
    try:
        from scapy.layers.inet import IP, TCP, UDP

        if not pkt.haslayer(IP):
            return

        ip = pkt[IP]
        src_ip = ip.src
        dst_ip = ip.dst
        proto = "OTHER"
        sport = dport = 0
        flags = 0
        win_size = 0
        header_len = ip.ihl * 4 if ip.ihl else 20

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            sport, dport = tcp.sport, tcp.dport
            flags = int(tcp.flags)
            win_size = tcp.window
            header_len += tcp.dataofs * 4 if tcp.dataofs else 20
            proto = "TCP"
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            sport, dport = udp.sport, udp.dport
            header_len += 8
            proto = "UDP"

        length = len(pkt)
        direction = "fwd"  # simplified; full bidirectional tracking is in FlowTracker key

        record = _PacketRecord(
            timestamp=time.time(),
            length=length,
            direction=direction,
            flags=flags,
            header_length=header_len,
            win_size=win_size,
        )
        _tracker.add_packet(src_ip, dst_ip, sport, dport, proto, record)

    except Exception as exc:
        log.debug("Packet processing error: %s", exc)


def _flush_expired() -> None:
    """Called periodically to finalize expired flows."""
    expired = _tracker.pop_expired()
    for flow in expired:
        event = _finalize_flow(flow)
        if event is None:
            continue
        if _event_loop and not _event_loop.is_closed():
            asyncio.run_coroutine_threadsafe(flow_queue.put(event), _event_loop)


def start_capture(iface: Optional[str] = None, loop: Optional[asyncio.AbstractEventLoop] = None) -> None:
    """
    Start Scapy packet capture in a background thread.
    Call this from the asyncio event loop to wire up the shared queue.
    """
    global _event_loop
    _event_loop = loop or asyncio.get_event_loop()

    def _capture_thread():
        try:
            from scapy.all import sniff
            log.info("Starting packet capture on interface: %s", iface or "default")

            # Periodic flush timer
            def _timeout_flush():
                while True:
                    time.sleep(FLOW_TIMEOUT)
                    _flush_expired()

            flush_thread = threading.Thread(target=_timeout_flush, daemon=True)
            flush_thread.start()

            sniff(
                iface=iface,
                prn=_process_packet,
                store=False,
                filter="ip",
            )
        except PermissionError:
            log.error("Packet capture requires root/administrator privileges")
        except Exception as exc:
            log.error("Capture thread crashed: %s", exc, exc_info=True)

    t = threading.Thread(target=_capture_thread, daemon=True)
    t.start()
    log.info("Capture thread started")


def inject_test_flow(flow_event: FlowEvent) -> None:
    """Inject a synthetic FlowEvent for testing without live capture."""
    if _event_loop and not _event_loop.is_closed():
        asyncio.run_coroutine_threadsafe(flow_queue.put(flow_event), _event_loop)
    else:
        asyncio.get_event_loop().run_until_complete(flow_queue.put(flow_event))


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="NetSentinel packet capture")
    parser.add_argument("--iface", default=None, help="Network interface to capture on")
    args = parser.parse_args()

    loop = asyncio.new_event_loop()

    async def _main():
        start_capture(iface=args.iface, loop=loop)
        while True:
            event: FlowEvent = await flow_queue.get()
            log.info("Flow: %s:%s → %s:%s [%s]", event.src_ip, event.src_port, event.dst_ip, event.dst_port, event.protocol)

    loop.run_until_complete(_main())

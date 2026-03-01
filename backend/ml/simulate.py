"""
Simulate network traffic for testing without live Scapy capture or CICIDS2017.
Injects synthetic FlowEvents directly into the shared queue.

Usage:
    python -m ml.simulate
"""

import asyncio
import random
import time
from ingest.capture import FlowEvent, inject_test_flow
from ml.features import FEATURE_COLUMNS

ATTACK_PROFILES = {
    "DoS Hulk": {
        "flow_duration": (100, 5000),
        "total_fwd_packets": (500, 2000),
        "flow_bytes_per_s": (1e6, 10e6),
        "syn_flag_count": (0, 1),
    },
    "PortScan": {
        "flow_duration": (50, 500),
        "total_fwd_packets": (1, 3),
        "syn_flag_count": (1, 1),
        "rst_flag_count": (1, 1),
    },
    "DDoS": {
        "flow_duration": (200, 1000),
        "total_fwd_packets": (1000, 5000),
        "flow_bytes_per_s": (5e6, 50e6),
    },
    "BENIGN": {
        "flow_duration": (10000, 100000),
        "total_fwd_packets": (5, 50),
        "flow_bytes_per_s": (1000, 100000),
    },
}

ATTACKER_IPS = ["185.220.101.1", "45.95.147.23", "192.168.1.100", "10.0.0.99"]
VICTIM_IPS = ["192.168.1.10", "10.0.0.1", "172.16.0.5"]


def make_flow(attack_type: str) -> FlowEvent:
    profile = ATTACK_PROFILES.get(attack_type, ATTACK_PROFILES["BENIGN"])
    features = {}
    for col in FEATURE_COLUMNS:
        if col in profile:
            lo, hi = profile[col]
            features[col] = random.uniform(lo, hi)
        else:
            features[col] = random.uniform(0, 100)

    return FlowEvent(
        src_ip=random.choice(ATTACKER_IPS if attack_type != "BENIGN" else VICTIM_IPS),
        dst_ip=random.choice(VICTIM_IPS),
        src_port=random.randint(1024, 65535),
        dst_port=random.choice([80, 443, 22, 3306, 8080]),
        protocol=random.choice(["TCP", "UDP"]),
        features=features,
        timestamp=time.time(),
    )


async def simulate(rate_per_sec: float = 2.0, attack_ratio: float = 0.15) -> None:
    print(f"Simulating traffic at {rate_per_sec}/s ({attack_ratio:.0%} attacks)")
    interval = 1.0 / rate_per_sec
    loop = asyncio.get_event_loop()

    from ingest.capture import flow_queue, _event_loop
    import ingest.capture as cap
    cap._event_loop = loop

    while True:
        if random.random() < attack_ratio:
            attack_type = random.choice(["DoS Hulk", "PortScan", "DDoS"])
        else:
            attack_type = "BENIGN"

        flow = make_flow(attack_type)
        await flow_queue.put(flow)
        await asyncio.sleep(interval)


if __name__ == "__main__":
    asyncio.run(simulate())

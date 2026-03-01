"""
Feature extraction and engineering for CICIDS2017 network traffic data.

CICIDS2017 column names use spaces and special chars — this module
normalises them and selects the best discriminating features.
"""

from __future__ import annotations

import re
from typing import Dict, List

import numpy as np
import pandas as pd

# ── Canonical feature set ────────────────────────────────────────────────────
# Subset of CICIDS2017 columns that generalise well and are reproducible
# from live packet flows (computed by capture.py).
FEATURE_COLUMNS: List[str] = [
    "destination_port",
    "flow_duration",
    "total_fwd_packets",
    "total_backward_packets",
    "total_length_of_fwd_packets",
    "total_length_of_bwd_packets",
    "fwd_packet_length_max",
    "fwd_packet_length_min",
    "fwd_packet_length_mean",
    "fwd_packet_length_std",
    "bwd_packet_length_max",
    "bwd_packet_length_min",
    "bwd_packet_length_mean",
    "bwd_packet_length_std",
    "flow_bytes_per_s",
    "flow_packets_per_s",
    "flow_iat_mean",
    "flow_iat_std",
    "flow_iat_max",
    "flow_iat_min",
    "fwd_iat_total",
    "fwd_iat_mean",
    "fwd_iat_std",
    "fwd_iat_max",
    "fwd_iat_min",
    "bwd_iat_total",
    "bwd_iat_mean",
    "bwd_iat_std",
    "bwd_iat_max",
    "bwd_iat_min",
    "fwd_psh_flags",
    "bwd_psh_flags",
    "fwd_urg_flags",
    "bwd_urg_flags",
    "fwd_header_length",
    "bwd_header_length",
    "fwd_packets_per_s",
    "bwd_packets_per_s",
    "min_packet_length",
    "max_packet_length",
    "packet_length_mean",
    "packet_length_std",
    "packet_length_variance",
    "fin_flag_count",
    "syn_flag_count",
    "rst_flag_count",
    "psh_flag_count",
    "ack_flag_count",
    "urg_flag_count",
    "cwe_flag_count",
    "ece_flag_count",
    "down_up_ratio",
    "average_packet_size",
    "avg_fwd_segment_size",
    "avg_bwd_segment_size",
    "fwd_header_length_1",
    "subflow_fwd_packets",
    "subflow_fwd_bytes",
    "subflow_bwd_packets",
    "subflow_bwd_bytes",
    "init_win_bytes_forward",
    "init_win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "active_mean",
    "active_std",
    "active_max",
    "active_min",
    "idle_mean",
    "idle_std",
    "idle_max",
    "idle_min",
]

# Map from CICIDS2017 raw column name → normalised name
_CICIDS_RAW_MAP: Dict[str, str] = {
    " Destination Port": "destination_port",
    " Flow Duration": "flow_duration",
    " Total Fwd Packets": "total_fwd_packets",
    " Total Backward Packets": "total_backward_packets",
    " Total Length of Fwd Packets": "total_length_of_fwd_packets",
    " Total Length of Bwd Packets": "total_length_of_bwd_packets",
    " Fwd Packet Length Max": "fwd_packet_length_max",
    " Fwd Packet Length Min": "fwd_packet_length_min",
    " Fwd Packet Length Mean": "fwd_packet_length_mean",
    " Fwd Packet Length Std": "fwd_packet_length_std",
    " Bwd Packet Length Max": "bwd_packet_length_max",
    " Bwd Packet Length Min": "bwd_packet_length_min",
    " Bwd Packet Length Mean": "bwd_packet_length_mean",
    " Bwd Packet Length Std": "bwd_packet_length_std",
    "Flow Bytes/s": "flow_bytes_per_s",
    " Flow Packets/s": "flow_packets_per_s",
    " Flow IAT Mean": "flow_iat_mean",
    " Flow IAT Std": "flow_iat_std",
    " Flow IAT Max": "flow_iat_max",
    " Flow IAT Min": "flow_iat_min",
    " Fwd IAT Total": "fwd_iat_total",
    " Fwd IAT Mean": "fwd_iat_mean",
    " Fwd IAT Std": "fwd_iat_std",
    " Fwd IAT Max": "fwd_iat_max",
    " Fwd IAT Min": "fwd_iat_min",
    " Bwd IAT Total": "bwd_iat_total",
    " Bwd IAT Mean": "bwd_iat_mean",
    " Bwd IAT Std": "bwd_iat_std",
    " Bwd IAT Max": "bwd_iat_max",
    " Bwd IAT Min": "bwd_iat_min",
    " Fwd PSH Flags": "fwd_psh_flags",
    " Bwd PSH Flags": "bwd_psh_flags",
    " Fwd URG Flags": "fwd_urg_flags",
    " Bwd URG Flags": "bwd_urg_flags",
    " Fwd Header Length": "fwd_header_length",
    " Bwd Header Length": "bwd_header_length",
    " Fwd Packets/s": "fwd_packets_per_s",
    " Bwd Packets/s": "bwd_packets_per_s",
    " Min Packet Length": "min_packet_length",
    " Max Packet Length": "max_packet_length",
    " Packet Length Mean": "packet_length_mean",
    " Packet Length Std": "packet_length_std",
    " Packet Length Variance": "packet_length_variance",
    " FIN Flag Count": "fin_flag_count",
    " SYN Flag Count": "syn_flag_count",
    " RST Flag Count": "rst_flag_count",
    " PSH Flag Count": "psh_flag_count",
    " ACK Flag Count": "ack_flag_count",
    " URG Flag Count": "urg_flag_count",
    " CWE Flag Count": "cwe_flag_count",
    " ECE Flag Count": "ece_flag_count",
    " Down/Up Ratio": "down_up_ratio",
    " Average Packet Size": "average_packet_size",
    " Avg Fwd Segment Size": "avg_fwd_segment_size",
    " Avg Bwd Segment Size": "avg_bwd_segment_size",
    " Fwd Header Length.1": "fwd_header_length_1",
    " Subflow Fwd Packets": "subflow_fwd_packets",
    " Subflow Fwd Bytes": "subflow_fwd_bytes",
    " Subflow Bwd Packets": "subflow_bwd_packets",
    " Subflow Bwd Bytes": "subflow_bwd_bytes",
    " Init_Win_bytes_forward": "init_win_bytes_forward",
    " Init_Win_bytes_backward": "init_win_bytes_backward",
    " act_data_pkt_fwd": "act_data_pkt_fwd",
    " min_seg_size_forward": "min_seg_size_forward",
    " Active Mean": "active_mean",
    " Active Std": "active_std",
    " Active Max": "active_max",
    " Active Min": "active_min",
    " Idle Mean": "idle_mean",
    " Idle Std": "idle_std",
    " Idle Max": "idle_max",
    " Idle Min": "idle_min",
}


def normalise_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Rename CICIDS2017 raw column names to snake_case normalised names."""
    df = df.rename(columns=_CICIDS_RAW_MAP)
    # Fallback: strip leading/trailing spaces and lowercase remaining
    df.columns = [
        re.sub(r"\s+", "_", c.strip()).lower() if c not in FEATURE_COLUMNS else c
        for c in df.columns
    ]
    return df


def clean_dataset(df: pd.DataFrame) -> pd.DataFrame:
    """Drop NaN/Inf rows and clip extreme outliers."""
    df = df.replace([np.inf, -np.inf], np.nan)
    existing = [col for col in FEATURE_COLUMNS if col in df.columns]
    df = df.dropna(subset=existing)
    # Clip numeric columns to 1st-99th percentile to reduce outlier noise
    for col in FEATURE_COLUMNS:
        if col in df.columns:
            lo = df[col].quantile(0.01)
            hi = df[col].quantile(0.99)
            df[col] = df[col].clip(lo, hi)
    return df


def extract_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Select and return only the canonical feature columns.
    Missing columns are filled with 0.
    """
    result = pd.DataFrame()
    for col in FEATURE_COLUMNS:
        result[col] = df[col] if col in df.columns else 0.0
    return result.astype(float)


def flow_dict_to_features(flow: Dict) -> np.ndarray:
    """
    Convert a single flow dict (from /predict or capture.py) into a
    feature vector aligned with FEATURE_COLUMNS.
    """
    row = {col: float(flow.get(col, 0.0)) for col in FEATURE_COLUMNS}
    return np.array([list(row.values())], dtype=np.float32)

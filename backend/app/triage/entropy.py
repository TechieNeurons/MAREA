"""
Shannon Entropy Calculator for MAREA Deterministic Triage.
Identifies packed, compressed, or encrypted buffers and binary sections.
"""

from __future__ import annotations

import math
from typing import Any, Dict, List


def calculate_entropy(data: bytes) -> float:
    """
    Computes Shannon entropy of arbitrary byte sequence.
    Returns float value between 0.0 (completely uniform/constant) and 8.0 (completely random).
    """
    if not data:
        return 0.0

    length = len(data)
    byte_counts = [0] * 256
    for b in data:
        byte_counts[b] += 1

    entropy = 0.0
    for count in byte_counts:
        if count > 0:
            p = count / length
            entropy -= p * math.log2(p)

    return round(entropy, 4)


def sliding_window_entropy(
    data: bytes,
    window_size: int = 1024,
    step: int = 512,
    high_threshold: float = 7.0,
) -> Dict[str, Any]:
    """
    Calculates sliding window entropy across binary data to isolate
    packed/encrypted sections or embedded encrypted blobs.
    """
    if not data:
        return {
            "overall_entropy": 0.0,
            "is_high_entropy": False,
            "high_entropy_regions_count": 0,
            "high_entropy_regions": [],
            "samples_count": 0,
        }

    overall = calculate_entropy(data)
    data_len = len(data)

    if data_len <= window_size:
        is_high = overall >= high_threshold
        regions = (
            [{"offset": 0, "size": data_len, "entropy": overall}]
            if is_high
            else []
        )
        return {
            "overall_entropy": overall,
            "is_high_entropy": is_high,
            "high_entropy_regions_count": len(regions),
            "high_entropy_regions": regions,
            "samples_count": 1,
        }

    high_regions: List[Dict[str, Any]] = []
    current_high_start: int | None = None
    current_high_max_entropy: float = 0.0
    sample_count = 0

    for offset in range(0, data_len - window_size + 1, step):
        sample_count += 1
        window = data[offset : offset + window_size]
        win_entropy = calculate_entropy(window)

        if win_entropy >= high_threshold:
            if current_high_start is None:
                current_high_start = offset
                current_high_max_entropy = win_entropy
            else:
                current_high_max_entropy = max(current_high_max_entropy, win_entropy)
        else:
            if current_high_start is not None:
                high_regions.append({
                    "offset": current_high_start,
                    "size": offset + window_size - current_high_start,
                    "max_entropy": current_high_max_entropy,
                })
                current_high_start = None
                current_high_max_entropy = 0.0

    if current_high_start is not None:
        high_regions.append({
            "offset": current_high_start,
            "size": data_len - current_high_start,
            "max_entropy": current_high_max_entropy,
        })

    return {
        "overall_entropy": overall,
        "is_high_entropy": overall >= high_threshold,
        "high_entropy_regions_count": len(high_regions),
        "high_entropy_regions": high_regions[:50],  # Cap to prevent unbounded response
        "samples_count": sample_count,
    }

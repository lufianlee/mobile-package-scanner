from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(s: str) -> float:
    """Shannon entropy of a string in bits per character."""
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_high_entropy(s: str, threshold: float = 5.0, min_length: int = 20) -> bool:
    """Cheap pre-filter for likely-secret strings."""
    if len(s) < min_length:
        return False
    # ignore obviously-non-secret-looking strings (lots of whitespace, very repetitive)
    if " " in s or "\t" in s:
        return False
    return shannon_entropy(s) >= threshold

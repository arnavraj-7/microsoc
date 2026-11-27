"""Character vocabulary: printable ASCII, with PAD=0 and UNK=1."""

from __future__ import annotations

import string

MAX_LEN = 256
PAD, UNK = 0, 1
_CHARS = string.printable  # 100 chars
_INDEX = {c: i + 2 for i, c in enumerate(_CHARS)}
VOCAB_SIZE = len(_CHARS) + 2


def encode(text: str, max_len: int = MAX_LEN) -> list[int]:
    """Lower-case, truncate and map characters to ids, padded to ``max_len``."""
    ids = [_INDEX.get(c, UNK) for c in text.lower()[:max_len]]
    return ids + [PAD] * (max_len - len(ids))

"""Character vocabulary: printable ASCII, with PAD=0 and UNK=1.

Neural networks work on numbers, so every character becomes an id. Used by ``train.py`` and by
``infer.py``, so training and live use encode text in exactly the same way. Working on characters
instead of words means disguised words like ``un/**/ion`` can still be read piece by piece.
"""

from __future__ import annotations

import string

MAX_LEN = 256  # characters the model reads; the rest is cut off (the rules still see the whole payload)
PAD, UNK = 0, 1  # PAD fills up short texts, UNK stands for any character outside the list
_CHARS = string.printable  # 100 chars
_INDEX = {c: i + 2 for i, c in enumerate(_CHARS)}  # + 2 because ids 0 and 1 are taken
VOCAB_SIZE = len(_CHARS) + 2


def encode(text: str, max_len: int = MAX_LEN) -> list[int]:
    """Lower-case, truncate and map characters to ids, padded to ``max_len``."""
    ids = [_INDEX.get(c, UNK) for c in text.lower()[:max_len]]
    return ids + [PAD] * (max_len - len(ids))

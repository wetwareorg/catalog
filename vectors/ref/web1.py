"""Minimal zero-dependency canonical `web1` parser and Q30 `exact_forward` evaluator.

Byte-identical to `wetwareorg/web` `ref/web.py` (§2–§3) and `ref/deep.py` (§16).
Uses Python stdlib integer arithmetic only so normative spec checks need no numpy.
"""

from __future__ import annotations

import functools
import hashlib
import struct

MAGIC = b"web1"
ACT_SINE = 1
DTYPE_F16 = 1
MAX_BYTES = 64 * 1024
LEVELS = 256
EXACT_Q = 30
WEIGHT_Q = 24
SINE_BITS = 16
PI = 314159265358979323846264338327950288419716939937510582097494459
PI_SCALE = 10**62
TURN = (2**98 * PI_SCALE + PI) // (2 * PI)
HALF_MASK64 = (1 << 64) - 1

# Hand-set BT.601 RGB -> luma web1 stage (34 bytes; identical to web/samples/luma.web).
LUMA_WEB1 = bytes.fromhex(
    "776562310101000300010001000101010001c91cb2204c170000003c000000540000"
)


class WebRefusal(ValueError):
    """Canonical `web1` refusal carrying a contract refusal code."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def _shapes(d_in: int, d_out: int, hidden: int) -> list[tuple[int, ...]]:
    return [
        (d_in, hidden),
        (hidden,),
        (hidden, hidden),
        (hidden,),
        (hidden, d_out),
        (d_out,),
    ]


def _f16_bits_to_q24(bits: int) -> int:
    """Decode IEEE-754 binary16 bits directly to exact integer scaled by 2^24.

    Refuses NaN, infinity, and negative zero as `bad_weight`.
    """
    sign = (bits >> 15) & 1
    exp = (bits >> 10) & 0x1F
    frac = bits & 0x3FF
    if exp == 0x1F:
        raise WebRefusal("bad_weight", "NaN or infinity")
    if exp == 0:
        if frac == 0:
            if sign:
                raise WebRefusal("bad_weight", "negative zero")
            return 0
        # Subnormal: (-1)^sign * frac * 2^-24 -> scaled by 2^24 is exact integer (-1)^sign * frac
        val = frac
    else:
        # Normal: (-1)^sign * (1024 + frac) * 2^(exp - 25)
        # Scaled by 2^24: (1024 + frac) * 2^(exp - 1)
        val = (1024 + frac) << (exp - 1)
    return -val if sign else val


def unpack(blob: bytes) -> dict:
    """Validate and unpack canonical `web1` bytes to exact Q24 integer weights."""
    if not isinstance(blob, (bytes, bytearray)):
        raise WebRefusal("bad_weight", "pin must be bytes")
    raw = bytes(blob)
    if len(raw) > MAX_BYTES:
        raise WebRefusal("too_large", f"{len(raw)} bytes")
    if len(raw) < 8:
        raise WebRefusal("truncated")
    if raw[:4] != MAGIC:
        raise WebRefusal("bad_magic")
    act, omega0, d_in = struct.unpack_from("<BHB", raw, 4)
    if act != ACT_SINE or not 1 <= omega0 <= 255 or d_in not in (1, 2, 3):
        raise WebRefusal("bad_header", "activation, omega0, or rank")
    header_len = 12 + 2 * d_in
    if len(raw) < header_len:
        raise WebRefusal("truncated")
    grid = struct.unpack_from("<" + "H" * d_in, raw, 8)
    d_out, hidden, dtype = struct.unpack_from("<BHB", raw, 8 + 2 * d_in)
    if min(grid) < 2 or d_out not in (1, 3) or not 1 <= hidden <= 256 or dtype != DTYPE_F16:
        raise WebRefusal("bad_header", "grid, channels, width, or dtype")
    pos = header_len
    params_q24: list[list] = []
    for shape in _shapes(d_in, d_out, hidden):
        count = shape[0] if len(shape) == 1 else shape[0] * shape[1]
        end = pos + 2 * count
        if end > len(raw):
            raise WebRefusal("truncated")
        bits_tuple = struct.unpack_from(f"<{count}H", raw, pos)
        vals = [_f16_bits_to_q24(bits) for bits in bits_tuple]
        if len(shape) == 2:
            rows, cols = shape
            params_q24.append([vals[r * cols : (r + 1) * cols] for r in range(rows)])
        else:
            params_q24.append(vals)
        pos = end
    if pos != len(raw):
        raise WebRefusal("trailing_bytes")
    return {
        "grid": tuple(grid),
        "d_out": d_out,
        "hidden": hidden,
        "omega0": omega0,
        "params_q24": params_q24,
    }


def root(blob: bytes) -> bytes:
    return hashlib.sha256(blob).digest()


def _rdiv(a: int, b: int) -> int:
    q, r = divmod(a, b)
    return q + (1 if (2 * r > b or (2 * r == b and q % 2 == 1)) else 0)


@functools.cache
def _quarter_sin(k: int) -> int:
    p = 200
    x = (2 * PI * k << p) // (PI_SCALE << SINE_BITS)
    s, term, j = 0, x, 1
    while term:
        s += term
        term = -term * x * x // (((j + 1) * (j + 2)) << (2 * p))
        j += 2
    return (s + (1 << (p - EXACT_Q - 1))) >> (p - EXACT_Q)


def _sine_at(k: int) -> int:
    n = 1 << SINE_BITS
    m = k % n
    q = n >> 2
    h = n >> 1
    if m <= q:
        return _quarter_sin(m)
    if m <= h:
        return _quarter_sin(h - m)
    if m <= 3 * q:
        return -_quarter_sin(m - h)
    return -_quarter_sin(n - m)


@functools.cache
def sine_table() -> tuple[int, ...]:
    n = 1 << SINE_BITS
    return tuple(_sine_at(k) for k in range(n + 1))


@functools.cache
def exact_axis(n: int) -> tuple[int, ...]:
    return tuple(_rdiv((2 * i - (n - 1)) << EXACT_Q, n - 1) for i in range(n))


def exact_sin_scalar(z: int) -> int:
    a = -z if z < 0 else z
    ph = ((a * TURN) >> 64) & HALF_MASK64
    if z < 0:
        ph = (-ph) & HALF_MASK64
    idx = ph >> (64 - SINE_BITS)
    frac = (ph >> (32 - SINE_BITS)) & 0xFFFFFFFF
    s0 = _sine_at(idx)
    s1 = _sine_at(idx + 1)
    return s0 + (((s1 - s0) * frac) >> 32)


def _exact_matmul_vec(h: list[int], w: list[list[int]]) -> list[int]:
    cols = len(w[0])
    half = 1 << (WEIGHT_Q - 1)
    mask = (1 << WEIGHT_Q) - 1
    out = [0] * cols
    for c in range(cols):
        hi_sum = 0
        lo_sum = 0
        for r, hv in enumerate(h):
            wv = w[r][c]
            hi_sum += hv * (wv >> WEIGHT_Q)
            lo_sum += hv * (wv & mask)
        out[c] = hi_sum + ((lo_sum + half) >> WEIGHT_Q)
    return out


def _exact_level_scalar(y: int) -> int:
    n = (y + (1 << EXACT_Q)) * 255
    q = n >> (EXACT_Q + 1)
    r = n & ((1 << (EXACT_Q + 1)) - 1)
    half = 1 << EXACT_Q
    v = q + (1 if (r > half or (r == half and (q & 1) == 1)) else 0)
    return 0 if v < 0 else (255 if v > 255 else v)


def apply_stage_unpacked(w: dict, src_levels: bytes) -> bytes:
    """Evaluate an already-unpacked canonical `web1` stage over flat row-major uint8 source levels."""
    if not isinstance(src_levels, (bytes, bytearray)):
        raise WebRefusal("bad_stage", "source levels must be bytes")
    d_in = len(w["grid"])
    if w["grid"] != (LEVELS,) * d_in:
        raise WebRefusal("bad_stage", f"stage grid {w['grid']} must be {(LEVELS,) * d_in}")
    if not src_levels or len(src_levels) % d_in != 0:
        raise WebRefusal("bad_stage", f"source levels length {len(src_levels)} not divisible by {d_in}")
    axis = exact_axis(LEVELS)
    W1, b1, W2, b2, W3, b3 = w["params_q24"]
    omega0 = w["omega0"]
    shift = EXACT_Q - WEIGHT_Q
    b1s = [v << shift for v in b1]
    b2s = [v << shift for v in b2]
    b3s = [v << shift for v in b3]
    out = bytearray((len(src_levels) // d_in) * w["d_out"])
    pos = 0
    for i in range(0, len(src_levels), d_in):
        x = [axis[src_levels[i + k]] for k in range(d_in)]
        z1 = _exact_matmul_vec(x, W1)
        h1 = [exact_sin_scalar(omega0 * (z1[j] + b1s[j])) for j in range(len(b1s))]
        z2 = _exact_matmul_vec(h1, W2)
        h2 = [exact_sin_scalar(z2[j] + b2s[j]) for j in range(len(b2s))]
        y = _exact_matmul_vec(h2, W3)
        for j in range(len(b3s)):
            out[pos] = _exact_level_scalar(y[j] + b3s[j])
            pos += 1
    return bytes(out)


def apply_stage(blob: bytes, src_levels: bytes) -> bytes:
    """Evaluate a canonical `web1` stage over flat row-major uint8 source levels."""
    return apply_stage_unpacked(unpack(blob), src_levels)

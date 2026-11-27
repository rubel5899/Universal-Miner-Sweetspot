"""Dependency-free QR Code encoder used by the console's phone card.

The card encodes a dynamic URL, so a pre-built image is not possible.  An
earlier implementation used OpenCV, which is an optional package that is not
bundled into the frozen single-file EXE, so the QR code never appeared.  This
module implements the small slice of ISO/IEC 18004 needed here -- byte mode,
error-correction level L -- using only the standard library, so it works both
from source and inside the EXE.
"""

from typing import List, Sequence

# Error-correction level L: codewords per block and block count by version
# (index 0 is unused).  Versions 1-10 cover far more than any console URL.
_ECC_PER_BLOCK = (-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18)
_NUM_BLOCKS = (-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4)
_MAX_VERSION = 10
_ECL_FORMAT_BITS = 0b01  # level L


def _gf_mul(x: int, y: int) -> int:
    """Multiply two numbers in GF(2^8) with the QR primitive polynomial."""
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_divisor(degree: int) -> List[int]:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for i in range(degree):
            result[i] = _gf_mul(result[i], root)
            if i + 1 < degree:
                result[i] ^= result[i + 1]
        root = _gf_mul(root, 0x02)
    return result


def _rs_remainder(data: Sequence[int], divisor: Sequence[int]) -> List[int]:
    result = [0] * len(divisor)
    for value in data:
        factor = value ^ result.pop(0)
        result.append(0)
        for i in range(len(divisor)):
            result[i] ^= _gf_mul(divisor[i], factor)
    return result


def _raw_modules(ver: int) -> int:
    result = (16 * ver + 128) * ver + 64
    if ver >= 2:
        num_align = ver // 7 + 2
        result -= (25 * num_align - 10) * num_align - 55
        if ver >= 7:
            result -= 36
    return result


def _data_codewords(ver: int) -> int:
    return _raw_modules(ver) // 8 - _ECC_PER_BLOCK[ver] * _NUM_BLOCKS[ver]


def _byte_mode_bits(text: str, ver: int) -> List[bool]:
    data = text.encode("utf-8")
    bits: List[bool] = []

    def append(value: int, length: int) -> None:
        for i in range(length - 1, -1, -1):
            bits.append(bool((value >> i) & 1))

    append(0b0100, 4)  # byte mode indicator
    append(len(data), 8 if ver < 10 else 16)  # character count
    for value in data:
        append(value, 8)
    return bits


def _codewords(bits: Sequence[bool], ver: int) -> List[int]:
    num_data = _data_codewords(ver)
    num_blocks = _NUM_BLOCKS[ver]
    ecc_len = _ECC_PER_BLOCK[ver]

    data_words: List[int] = []
    for start in range(0, len(bits), 8):
        value = 0
        for offset in range(8):
            value = (value << 1) | int(start + offset < len(bits) and bits[start + offset])
        data_words.append(value)
    pad = 0xEC
    while len(data_words) < num_data:
        data_words.append(pad)
        pad = 0x11 if pad == 0xEC else 0xEC

    blocks: List[List[int]] = []
    index = 0
    short = num_data // num_blocks
    long_blocks = num_data % num_blocks
    for i in range(num_blocks):
        length = short + (1 if i >= num_blocks - long_blocks else 0)
        blocks.append(data_words[index:index + length])
        index += length
    divisor = _rs_divisor(ecc_len)
    ecc_blocks = [_rs_remainder(block, divisor) for block in blocks]

    result: List[int] = []
    for i in range(max(len(block) for block in blocks)):
        for block in blocks:
            if i < len(block):
                result.append(block[i])
    for i in range(ecc_len):
        for ecc in ecc_blocks:
            result.append(ecc[i])
    return result


def _draw_functions(matrix: List[List[bool]], func: List[List[bool]], ver: int) -> None:
    size = len(matrix)

    # Timing patterns.
    for i in range(size):
        matrix[6][i] = matrix[i][6] = i % 2 == 0
        func[6][i] = func[i][6] = True

    # Finder patterns plus their separators.
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                x, y = cx + dx, cy + dy
                if 0 <= x < size and 0 <= y < size:
                    dist = max(abs(dx), abs(dy))
                    matrix[y][x] = dist != 2 and dist != 4
                    func[y][x] = True

    # Alignment patterns.
    if ver >= 2:
        num_align = ver // 7 + 2
        step = 26 if ver == 32 else ((ver * 4 + num_align * 2 + 1) // (num_align * 2 - 2)) * 2
        positions = [size - 7 - (num_align - 1 - i) * step for i in range(num_align)]
        corners = {(0, 0), (0, num_align - 1), (num_align - 1, 0)}
        for i in range(num_align):
            for j in range(num_align):
                if (i, j) in corners:
                    continue
                cx, cy = positions[i], positions[j]
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        matrix[cy + dy][cx + dx] = max(abs(dx), abs(dy)) != 1
                        func[cy + dy][cx + dx] = True

    # Reserve the format-information area and set the permanent dark module.
    for i in range(9):
        if i != 6:
            matrix[i][8] = matrix[8][i] = False
            func[i][8] = func[8][i] = True
    for i in range(8):
        matrix[size - 1 - i][8] = matrix[8][size - 1 - i] = False
        func[size - 1 - i][8] = func[8][size - 1 - i] = True
    matrix[size - 8][8] = True
    func[size - 8][8] = True

    # Version information (versions 7 and up).
    if ver >= 7:
        remainder = ver
        for _ in range(12):
            remainder = (remainder >> 1) ^ (0x1F25 if remainder & 1 else 0)
        bits = (ver << 12) | remainder
        for i in range(18):
            x, y = size - 11 + i % 3, i // 3
            matrix[y][x] = bool((bits >> i) & 1)
            func[y][x] = True


def _draw_codewords(matrix: List[List[bool]], func: List[List[bool]], words: Sequence[int]) -> None:
    size = len(matrix)
    index = 0
    right = size - 1
    while right >= 1:
        if right == 6:  # step around the vertical timing pattern
            right = 5
        upward = ((right + 1) & 2) == 0
        for step in range(size):
            y = size - 1 - step if upward else step
            for x in (right, right - 1):
                if not func[y][x]:
                    if index < len(words) * 8:
                        matrix[y][x] = bool((words[index // 8] >> (7 - index % 8)) & 1)
                        index += 1
                    else:
                        matrix[y][x] = False
        right -= 2


def _draw_format(matrix: List[List[bool]], mask: int) -> None:
    size = len(matrix)
    data = (_ECL_FORMAT_BITS << 3) | mask
    remainder = data
    for _ in range(10):
        remainder = (remainder << 1) ^ ((remainder >> 9) * 0x537)
    bits = ((data << 10) | remainder) ^ 0x5412

    for i in range(6):
        matrix[i][8] = bool((bits >> i) & 1)
    matrix[7][8] = bool((bits >> 6) & 1)
    matrix[8][8] = bool((bits >> 7) & 1)
    matrix[8][7] = bool((bits >> 8) & 1)
    for i in range(9, 15):
        matrix[8][14 - i] = bool((bits >> i) & 1)

    for i in range(8):
        matrix[8][size - 1 - i] = bool((bits >> i) & 1)
    for i in range(8, 15):
        matrix[size - 15 + i][8] = bool((bits >> i) & 1)
    matrix[size - 8][8] = True


def _mask_bit(mask: int, x: int, y: int) -> bool:
    if mask == 0:
        return (x + y) % 2 == 0
    if mask == 1:
        return y % 2 == 0
    if mask == 2:
        return x % 3 == 0
    if mask == 3:
        return (x + y) % 3 == 0
    if mask == 4:
        return (y // 2 + x // 3) % 2 == 0
    if mask == 5:
        return (x * y) % 2 + (x * y) % 3 == 0
    if mask == 6:
        return ((x * y) % 2 + (x * y) % 3) % 2 == 0
    return ((x + y) % 2 + (x * y) % 3) % 2 == 0


_FINDER_A = [True, False, True, True, True, False, True, False, False, False, False]
_FINDER_B = [False, False, False, False, True, False, True, True, True, False, True]


def _penalty(matrix: List[List[bool]]) -> int:
    size = len(matrix)
    score = 0

    for line in list(matrix) + [[matrix[y][x] for y in range(size)] for x in range(size)]:
        color, run = line[0], 0
        for value in line:
            if value == color:
                run += 1
            else:
                if run >= 5:
                    score += 3 + run - 5
                color, run = value, 1
        if run >= 5:
            score += 3 + run - 5
        for i in range(size - 10):
            if line[i:i + 11] == _FINDER_A or line[i:i + 11] == _FINDER_B:
                score += 40

    for y in range(size - 1):
        for x in range(size - 1):
            if matrix[y][x] == matrix[y][x + 1] == matrix[y + 1][x] == matrix[y + 1][x + 1]:
                score += 3

    dark = sum(sum(row) for row in matrix)
    score += abs(dark * 100 // (size * size) - 50) // 5 * 10
    return score


def matrix_for(text: str) -> List[List[bool]]:
    """Return the QR module matrix for *text*, or an empty list if too long."""
    data_len = len(text.encode("utf-8"))
    version = next(
        (v for v in range(1, _MAX_VERSION + 1)
         if data_len * 8 <= _data_codewords(v) * 8 - 4 - (8 if v < 10 else 16)),
        None,
    )
    if version is None:
        return []

    words = _codewords(_byte_mode_bits(text, version), version)
    size = version * 4 + 17
    matrix: List[List[bool]] = [[False] * size for _ in range(size)]
    func: List[List[bool]] = [[False] * size for _ in range(size)]
    _draw_functions(matrix, func, version)
    _draw_codewords(matrix, func, words)

    best: List[List[bool]] = []
    best_score = -1
    for mask in range(8):
        candidate = [row[:] for row in matrix]
        for y in range(size):
            for x in range(size):
                if not func[y][x] and _mask_bit(mask, x, y):
                    candidate[y][x] = not candidate[y][x]
        _draw_format(candidate, mask)
        score = _penalty(candidate)
        if best_score < 0 or score < best_score:
            best, best_score = candidate, score
    return best

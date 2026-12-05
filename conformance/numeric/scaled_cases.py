"""Additional Decimal and Quantity executions for the shared numeric IVM oracle."""
from random import Random

INT, DEC, QTY = 17, 18, 16
INPUT = 0x200000
MIN = -(1 << 511)
MAX = (1 << 511) - 1


def populate(add):
    """Add monetary-domain, signed-limit, rounding, register-order and canonicality cases."""
    # Each operand gets the same 160-byte stride on both implementations.
    def word(value):
        return INT, value, 0

    def emit(op, values, *, scale=None, rounding=0, mode=0, edits=None):
        args = [0] * 6
        operands = list(values)
        for i in range(len(operands)):
            args[i] = INPUT + 160 * i
        if scale is not None:
            index = len(operands)
            args[index] = INPUT + 160 * index
            operands.append(word(scale))
        if op in (0x30, 0x50):
            args[4] = rounding
        else:
            if op == 0x2F or scale is not None:
                args[3] = rounding
            args[4] = mode
        for i, value in (edits or {}).items():
            args[i] = value
        add(op, operands=operands, args=args)

    # Nominal conversions preserve the canonical mantissa and scale. Only the
    # two fallible conversions to Quantity interpret mode/reserved registers.
    for value in (MIN, -129, 0, 128, 1 << 64, MAX):
        emit(0x20, [word(value)], edits={1: 99, 2: 100, 3: 101, 4: 102, 5: 103})
        for mode in (0, 1):
            emit(0x40, [word(value)], mode=mode)
            emit(0x41, [(DEC, value, 0 if value == 0 else 28)], mode=mode)
        emit(0x42, [(QTY, abs(value) if value != MIN else MAX, 0)],
             edits={1: 99, 2: 100, 3: 101, 4: 102, 5: 103})

    for op, kind in [(op, DEC) for op in range(0x27, 0x2D)] + [
            (op, QTY) for op in range(0x4A, 0x50)]:
        for lhs, ls, rhs, rs in (
            (0, 0, 1, 28), (MAX, 28, MAX, 0), (MAX - 1, 0, MAX, 28),
            (1 << 60, 0, 1, 1), (1 << 448, 28, (1 << 447) + 1, 27),
            (1, 28, 1, 28), (123456789, 1, 1234567891, 2),
        ):
            emit(op, [(kind, lhs, ls), (kind, rhs, rs)], edits={2: 42, 3: 43, 4: 44})
        if kind == DEC:
            emit(op, [(DEC, MIN, 28), (DEC, MIN + 1, 0)])

    for mode in (0, 1):
        for value, scale in [(MIN, 0), (MIN, 28), (-7, 28), (MAX, 0), (0, 0)]:
            emit(0x21, [(DEC, value, scale)], mode=mode)
        for op, kind, other in [
            (0x22, DEC, DEC), (0x23, DEC, DEC), (0x24, DEC, DEC),
            (0x43, QTY, QTY), (0x44, QTY, QTY), (0x45, QTY, DEC),
        ]:
            for l, ls, r, rs in [
                (125, 2, 75, 2), (1, 28, 1, 28), (0, 0, MAX, 28),
                (MAX, 0, 1, 0), (MAX, 0, MAX, 28), (MAX, 1, MAX, 1),
                # 2^500 * 5^28 crosses signed512 before normalization.
                (1 << 500, 28, 5**28, 0),
            ]:
                emit(op, [(kind, l, ls), (other, r, rs)], mode=mode)
            if other == DEC:
                emit(op, [(kind, MAX, 0), (DEC, MIN, 0)], mode=mode)
                emit(op, [(kind, 5, 1), (DEC, -2, 0)], mode=mode)

    # Classification observes Euclidean divisions, then successive trials of 2
    # and 5 including non-divisible trials. Termination past digit 28 and
    # repeating quotients have different faults. Zero cancels every denominator.
    for op, kind, other in [(0x25, DEC, DEC), (0x46, QTY, DEC), (0x48, QTY, QTY)]:
        for n, ns, d, ds in [
            (0, 0, 0, 0), (0, 0, MAX, 28), (1, 0, 3, 0), (1, 0, 40, 0),
            (1, 0, 1 << 28, 0), (1, 0, 1 << 29, 0), (1, 0, 3 << 29, 0),
            (5**28, 0, 5**29, 0), (1, 0, 5**29, 0), (1, 1, 2, 28),
            (MAX, 0, 1, 28), (MAX, 28, MAX, 0), (1 << 510, 0, 1 << 509, 0),
            (7540113804746346429, 0, 4660046610375530309, 0),
        ]:
            for mode in (0, 1):
                emit(op, [(kind, n, ns), (other, d, ds)], mode=mode)
        if other == DEC:
            for mode in (0, 1):
                emit(op, [(kind, 1, 0), (DEC, -1, 0)], mode=mode)

    # All six signed direction/tie decisions, both quotient parities, exact
    # divisions, zero on truncation, and scale selection after multiplication.
    for rounding in range(7):
        for mantissa in [-25, -15, -5, 5, 15, 25]:
            emit(0x2F, [(DEC, mantissa, 1)], rounding=rounding)
        for op, kind, other in [(0x26, DEC, DEC), (0x47, QTY, DEC), (0x49, QTY, QTY)]:
            for n, d in [(5, 2), (3, 2), (1, 3), (2, 3), (3, 1)]:
                emit(op, [(kind, n, 0), (other, d, 0)], scale=0, rounding=rounding)
            if other == DEC:
                emit(op, [(kind, 5, 0), (DEC, -2, 0)], scale=0, rounding=rounding, mode=1)
        for op, kind in [(0x30, DEC), (0x50, QTY)]:
            emit(op, [(kind, MAX, 0), (DEC, MAX, 0), (DEC, MAX, 0)], scale=0, rounding=rounding)
            emit(op, [(kind, 1, 28), (DEC, 1, 28), (DEC, 2, 0)], scale=0, rounding=rounding)
            emit(op, [(kind, MAX, 0), (DEC, MAX, 0), (DEC, 1, 28)], scale=28, rounding=rounding)
            emit(op, [(kind, 3, 1), (DEC, -5, 0), (DEC, 1, 0)], scale=0, rounding=rounding)

    for op in (0x2D, 0x2E, 0x2F):
        for x, s in [(MIN, 0), (MIN, 28), (-7, 1), (0, 0), (MAX, 19), (MAX, 20), (MAX, 28)]:
            emit(op, [(DEC, x, s)], mode=1)
    for op, kind, other in [(0x26, DEC, DEC), (0x47, QTY, DEC), (0x49, QTY, QTY)]:
        for scale in (-1, 29, MAX):
            for rounding, mode in [(0, 0), (0, 1), (7, 1), (7, 2), (1, 2)]:
                emit(op, [(kind, 1, 0), (other, 0, 0)], scale=scale, rounding=rounding, mode=mode)
        emit(op, [(kind, MAX, 0), (other, 1, 28)], scale=28, mode=1)
        emit(op, [(kind, 1, 28), (other, MAX, 0)], scale=0, rounding=1)
    for op, kind in [(0x30, DEC), (0x50, QTY)]:
        values = [(kind, 7, 0), (DEC, 1, 0), (DEC, 0, 0)]
        emit(op, values, scale=29, rounding=7)
        emit(op, values, scale=1, rounding=7)
        emit(op, values, scale=1, edits={0: 0, 5: 1})
        emit(op, values, scale=1, edits={2: 0})
        emit(op, values, scale=1, edits={3: 0})
        emit(op, values, scale=1, edits={5: 1})

    # Boundary cases are more readable with the hand-selected values above.
    # These fixed-seed full-width cases also vary limb counts in long division.
    rng = Random(0xDEC128)
    for op, kind, other in [
        (0x22, DEC, DEC), (0x24, DEC, DEC), (0x25, DEC, DEC), (0x26, DEC, DEC),
        (0x43, QTY, QTY), (0x45, QTY, DEC), (0x46, QTY, DEC), (0x49, QTY, QTY),
    ]:
        for _ in range(5):
            l = rng.getrandbits(rng.choice((63, 129, 255, 381, 510))) | 1
            r = rng.getrandbits(rng.choice((63, 129, 255))) | 1
            ls, rs = rng.randrange(29), rng.randrange(29)
            emit(op, [(kind, l, ls), (other, r, rs)], mode=1,
                 scale=rng.randrange(29) if op in (0x26, 0x49) else None)

    # A nonzero scale excludes multiples of ten, including negative mantissas.
    # Cross both signs and the byte/limb boundaries where sign-extension changes.
    for bits in (8, 64, 128, 256, 512):
        base = ((1 << (bits - 2)) // 10) * 10
        for op, kind, signs in ((0x27, DEC, (-1, 1)), (0x4a, QTY, (1,))):
            for sign in signs:
                for offset in (0, 2, 5, 10):
                    emit(op, [(kind, sign * (base + offset), 28), (kind, 1, 1)])

"""Closed integer interval sets; never enumerate individual ports."""

ALL = ((0, 65535),)
EPHEMERAL = ((1024, 65535),)
# A non-port protocol has one logical candidate, rendered with no port numbers.
PORTLESS = ((0, 0),)


def union(*sets):
    merged = []
    for first, last in sorted(interval for items in sets for interval in items):
        if merged and first <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(last, merged[-1][1]))
        else:
            merged.append((first, last))
    return tuple(merged)


def intersect(a, b):
    common = []
    i = j = 0
    while i < len(a) and j < len(b):
        lo, hi = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if lo <= hi:
            common.append((lo, hi))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return tuple(common)


def subtract(a, b):
    rest = []
    j = 0
    for lo, hi in a:
        while j < len(b) and b[j][1] < lo:
            j += 1
        while j < len(b) and b[j][0] <= hi:
            if lo < b[j][0]:
                rest.append((lo, b[j][0] - 1))
            lo = max(lo, b[j][1] + 1)
            if lo > hi:
                break
            j += 1
        if lo <= hi:
            rest.append((lo, hi))
    return tuple(rest)


def bounds(lo, hi):
    if type(lo) is int and type(hi) is int and 0 <= lo <= hi <= 65535:
        return ((lo, hi),)
    return None


def render(items):
    return [list(interval) for interval in items]

"""Sets of IP addresses, kept as sorted lists of (first, last) numbers for IPv4 and IPv6."""
import ipaddress

FAMILIES = (4, 6)
LAST = {4: 2**32 - 1, 6: 2**128 - 1}
NOBODY = {4: [], 6: []}
EVERYBODY = {family: [(0, last)] for family, last in LAST.items()}
# The most addresses that still count as selected ranges: as many as an IPv4 /8 or an IPv6 /32.
# Amazon S3 draws its line for public bucket policies at the same sizes.
MOST_SELECTED = {4: 2**24, 6: 2**96}


def of(cidrs):
    found = {4: [], 6: []}
    for cidr in cidrs:
        network = ipaddress.ip_network(cidr.strip(), strict=False)
        found[network.version].append((int(network.network_address), int(network.broadcast_address)))
    return union(found)


def union(*sets):
    merged = {}
    for family in FAMILIES:
        merged[family] = []
        for first, last in sorted(bounds for item in sets for bounds in item[family]):
            if merged[family] and first <= merged[family][-1][1] + 1:
                merged[family][-1] = (merged[family][-1][0], max(last, merged[family][-1][1]))
            else:
                merged[family].append((first, last))
    return merged


def complement(item):
    rest = {}
    for family in FAMILIES:
        rest[family], start = [], 0
        for first, last in union(item)[family]:
            if first > start:
                rest[family].append((start, first - 1))
            start = last + 1
        if start <= LAST[family]:
            rest[family].append((start, LAST[family]))
    return rest


def intersection(a, b):
    return complement(union(complement(a), complement(b)))


def is_broad(item):
    """Whether these are so many addresses that they are not a selection any more."""
    return any(sum(last - first + 1 for first, last in union(item)[family]) > MOST_SELECTED[family]
               for family in FAMILIES)

#!/usr/bin/env python3
"""Build 16 Surge RULE-SET files from DLC + Loyalsoldier geoip + Sukka lists.

Local build only. Outputs to dist/.
"""
import datetime
import ipaddress
import os
import re
import sys
from collections import Counter, defaultdict

BASE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(BASE, "src")
DLC_DATA = os.path.join(SRC, "dlc", "data")
GEOIP_DAT = os.path.join(SRC, "geoip.dat")
SUKKA = os.path.join(SRC, "sukka")
DIST = os.path.join(BASE, "dist")
BUILD_DATE = datetime.date.today().isoformat()

ANOMALIES = []

# ---------------------------------------------------------------- DLC parsing

class Entry:
    __slots__ = ("kind", "value", "attrs", "affils")

    def __init__(self, kind, value, attrs, affils):
        self.kind = kind          # 'suffix' | 'full' | 'keyword' | 'regexp'
        self.value = value
        self.attrs = attrs        # frozenset of attribute names, e.g. {'cn'}, {'!cn'}
        self.affils = affils      # frozenset of affiliation target names

    def key(self):
        return (self.kind, self.value, self.attrs)


class Include:
    __slots__ = ("target", "req", "forbid")

    def __init__(self, target, req, forbid):
        self.target = target
        self.req = req            # attributes the entry must have
        self.forbid = forbid      # attributes the entry must NOT have


def parse_dlc_file(path):
    """Parse one DLC data file into a list of Entry / Include items."""
    items = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            toks = line.split()
            body = toks[0]
            rest = toks[1:]
            mods = []
            for t in rest:
                if t.startswith("@") or t.startswith("&"):
                    mods.append(t)
                else:
                    body += " " + t  # e.g. a regexp containing spaces
            attrs, affils, req, forbid = set(), set(), set(), set()
            is_include = body.lower().startswith("include:")
            for t in mods:
                if t.startswith("&"):
                    affils.add(t[1:].lower())
                elif t.startswith("@-"):
                    forbid.add(t[2:])
                elif t.startswith("@"):
                    if is_include:
                        req.add(t[1:])
                    else:
                        attrs.add(t[1:])
            low = body.lower()
            if is_include:
                items.append(Include(low[len("include:"):], frozenset(req), frozenset(forbid)))
            elif low.startswith("domain:"):
                # legacy v2ray prefix, suffix semantics (3 entries in DLC)
                items.append(Entry("suffix", body[7:].lower(), frozenset(attrs), frozenset(affils)))
            elif low.startswith("full:"):
                items.append(Entry("full", body[5:].lower(), frozenset(attrs), frozenset(affils)))
            elif low.startswith("keyword:"):
                items.append(Entry("keyword", body[8:].lower(), frozenset(attrs), frozenset(affils)))
            elif low.startswith("regexp:"):
                items.append(Entry("regexp", body[7:], frozenset(attrs), frozenset(affils)))
            else:
                items.append(Entry("suffix", body.lower(), frozenset(attrs), frozenset(affils)))
    return items


FILES = {}          # name -> items
DIRECT = {}         # name -> [Entry] written directly in that file

for fn in sorted(os.listdir(DLC_DATA)):
    p = os.path.join(DLC_DATA, fn)
    if os.path.isfile(p):
        FILES[fn] = parse_dlc_file(p)
        DIRECT[fn] = [it for it in FILES[fn] if isinstance(it, Entry)]

_expand_cache = {}
_expand_stack = set()


def expand(name):
    """Fully expand a DLC category (recursive, cycle-safe, deduped)."""
    if name in _expand_cache:
        return _expand_cache[name]
    if name not in FILES:
        ANOMALIES.append(f"include target missing: {name}")
        return []
    if name in _expand_stack:
        ANOMALIES.append(f"include cycle at: {name}")
        return []
    _expand_stack.add(name)
    out, seen = [], set()
    for it in FILES[name]:
        if isinstance(it, Entry):
            cand = [it]
        else:
            sub = expand(it.target)
            cand = [e for e in sub
                    if it.req <= e.attrs and not (it.forbid & e.attrs)]
        for e in cand:
            k = e.key()
            if k not in seen:
                seen.add(k)
                out.append(e)
    _expand_stack.discard(name)
    _expand_cache[name] = out
    return out


def affiliation_entries(target):
    """Entries across ALL files carrying &target, plus data/target itself."""
    out, seen = [], set()
    for name, entries in DIRECT.items():
        for e in entries:
            if target in e.affils and e.key() not in seen:
                seen.add(e.key())
                out.append(e)
    if target in FILES:
        for e in expand(target):
            if e.key() not in seen:
                seen.add(e.key())
                out.append(e)
    return out


def attr_subset(entries, attr):
    return [e for e in entries if attr in e.attrs]

# ---------------------------------------------------------------- geoip.dat

def _read_varint(buf, pos):
    result = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


def _iter_fields(buf):
    pos = 0
    while pos < len(buf):
        tag, pos = _read_varint(buf, pos)
        field, wire = tag >> 3, tag & 7
        if wire == 0:
            val, pos = _read_varint(buf, pos)
            yield field, val
        elif wire == 2:
            ln, pos = _read_varint(buf, pos)
            yield field, buf[pos:pos + ln]
            pos += ln
        elif wire == 5:
            yield field, buf[pos:pos + 4]
            pos += 4
        elif wire == 1:
            yield field, buf[pos:pos + 8]
            pos += 8
        else:
            raise ValueError(f"bad wire type {wire}")


def load_geoip(path):
    """Return {CODE: [(ip_bytes, prefix), ...]} from a v2ray geoip.dat."""
    with open(path, "rb") as f:
        data = f.read()
    out = {}
    for field, val in _iter_fields(data):
        if field != 1:
            continue
        code, cidrs = None, []
        for ef, ev in _iter_fields(val):
            if ef == 1:
                code = ev.decode("utf-8", "replace").upper()
            elif ef == 2:
                ipb, prefix = None, 0
                for cf, cv in _iter_fields(ev):
                    if cf == 1:
                        ipb = bytes(cv)
                    elif cf == 2:
                        prefix = cv
                if ipb is not None:
                    cidrs.append((ipb, prefix))
        if code:
            out[code] = cidrs
    return out


def cidr_lines(cidrs):
    """Convert [(ip_bytes, prefix)] to sorted Line list of IP-CIDR/IP-CIDR6."""
    v4, v6 = [], []
    for ipb, prefix in cidrs:
        if len(ipb) == 4:
            net = ipaddress.IPv4Network((int.from_bytes(ipb, "big"), prefix), strict=False)
            v4.append(net)
        elif len(ipb) == 16:
            net = ipaddress.IPv6Network((int.from_bytes(ipb, "big"), prefix), strict=False)
            v6.append(net)
    lines = []
    for net in sorted(set(v4), key=lambda n: (int(n.network_address), n.prefixlen)):
        lines.append(Line("IP-CIDR", str(net)))
    for net in sorted(set(v6), key=lambda n: (int(n.network_address), n.prefixlen)):
        lines.append(Line("IP-CIDR6", str(net)))
    return lines

# ---------------------------------------------------------------- lines

class Line:
    __slots__ = ("type", "value", "rest", "raw")

    def __init__(self, type_, value, rest=""):
        self.type = type_
        self.value = value
        self.rest = rest                      # extra fields, e.g. "" normally
        self.raw = type_ + "," + value + (("," + rest) if rest else "")

    def key(self):
        return (self.type, self.value, self.rest)


KIND2TYPE = {"suffix": "DOMAIN-SUFFIX", "full": "DOMAIN", "keyword": "DOMAIN-KEYWORD"}


def convert_entries(entries):
    """DLC entries -> (lines, regexp_patterns_dropped)."""
    lines, losses, seen = [], [], set()
    for e in entries:
        if e.kind == "regexp":
            losses.append(e.value)
            continue
        ln = Line(KIND2TYPE[e.kind], e.value)
        if ln.key() not in seen:
            seen.add(ln.key())
            lines.append(ln)
    return lines, losses


def parse_sukka_line(raw):
    raw = raw.strip()
    if not raw or raw.startswith("#"):
        return None
    parts = [p.strip() for p in raw.split(",")]
    parts = [p for p in parts if p != "no-resolve"]   # never carry no-resolve
    if not parts:
        return None
    if parts[0] == "URL-REGEX":
        return Line("URL-REGEX", ",".join(parts[1:]))
    if len(parts) < 2:
        return Line(parts[0], "")
    return Line(parts[0], parts[1], ",".join(parts[2:]))


def load_sukka(filename):
    lines = []
    with open(os.path.join(SUKKA, filename), encoding="utf-8", errors="replace") as f:
        for raw in f:
            ln = parse_sukka_line(raw)
            if ln is not None:
                lines.append(ln)
    return lines


def load_sukka_domainset(filename):
    """Sukka domainset: '.example.com' -> DOMAIN-SUFFIX, bare -> DOMAIN."""
    lines = []
    with open(os.path.join(SUKKA, filename), encoding="utf-8", errors="replace") as f:
        for raw in f:
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("."):
                lines.append(Line("DOMAIN-SUFFIX", s[1:]))
            else:
                lines.append(Line("DOMAIN", s))
    return lines

# ---------------------------------------------------------------- set algebra

def parents_of(domain):
    """All parent suffixes of a domain, including itself."""
    parts = domain.split(".")
    return [".".join(parts[i:]) for i in range(len(parts))]


def cleanup(lines):
    """Dedupe; drop DOMAIN covered by a suffix; drop suffix covered by parent suffix."""
    seen, out = set(), []
    for ln in lines:
        if ln.key() not in seen:
            seen.add(ln.key())
            out.append(ln)
    suffix_vals = {ln.value for ln in out if ln.type == "DOMAIN-SUFFIX" and not ln.rest}
    kept = []
    for ln in out:
        if ln.rest:
            kept.append(ln)
            continue
        if ln.type == "DOMAIN":
            if any(p in suffix_vals for p in parents_of(ln.value)):
                continue
        elif ln.type == "DOMAIN-SUFFIX":
            if any(p in suffix_vals for p in parents_of(ln.value)[1:]):
                continue
        kept.append(ln)
    return kept


GROUP_ORDER = {"DOMAIN-SUFFIX": 0, "DOMAIN": 1, "DOMAIN-KEYWORD": 2,
               "DOMAIN-WILDCARD": 3, "URL-REGEX": 4, "USER-AGENT": 5,
               "PROCESS-NAME": 6, "IP-CIDR": 7, "IP-CIDR6": 8}


def _ip_sort_key(ln):
    try:
        net = ipaddress.ip_network(ln.value)
        return (int(net.network_address), net.prefixlen)
    except ValueError:
        return (0, 0)


def order_lines(lines):
    def key(ln):
        g = GROUP_ORDER.get(ln.type, 9)
        if ln.type in ("IP-CIDR", "IP-CIDR6"):
            return (g, _ip_sort_key(ln), ln.raw)
        return (g, ln.value, ln.raw)
    return sorted(lines, key=key)


def subtract(target, subtractor):
    """Entry-level difference; a subtractor DOMAIN-SUFFIX also removes
    covered DOMAIN / narrower DOMAIN-SUFFIX entries in the target."""
    sub_keys = {(ln.type, ln.value) for ln in subtractor}
    sub_suffixes = {ln.value for ln in subtractor if ln.type == "DOMAIN-SUFFIX"}
    kept, removed = [], 0
    for ln in target:
        hit = (ln.type, ln.value) in sub_keys
        if not hit and ln.type in ("DOMAIN", "DOMAIN-SUFFIX"):
            hit = any(p in sub_suffixes for p in parents_of(ln.value))
        if hit:
            removed += 1
        else:
            kept.append(ln)
    return kept, removed

# ---------------------------------------------------------------- relations

class SetIndex:
    def __init__(self, lines):
        self.lines = lines
        self.keys = {(ln.type, ln.value) for ln in lines}
        self.suffixes = {ln.value for ln in lines if ln.type == "DOMAIN-SUFFIX"}
        self.domains = {ln.value for ln in lines if ln.type == "DOMAIN"}
        # every parent (incl. self) of every domain/suffix in the set:
        # lets a suffix test "does anything in the set live under me?" in O(1)
        self.parent_set = set()
        for v in self.suffixes | self.domains:
            self.parent_set.update(parents_of(v))
        self.nets = []
        for ln in lines:
            if ln.type in ("IP-CIDR", "IP-CIDR6"):
                try:
                    self.nets.append(ipaddress.ip_network(ln.value))
                except ValueError:
                    pass


def entry_hits(ln, idx):
    """Does entry ln intersect SetIndex idx (exact, suffix-coverage, IP overlap)?"""
    if (ln.type, ln.value) in idx.keys:
        return True
    if ln.type == "DOMAIN":
        if any(p in idx.suffixes for p in parents_of(ln.value)):
            return True
    elif ln.type == "DOMAIN-SUFFIX":
        if any(p in idx.suffixes for p in parents_of(ln.value)):
            return True
        # a DOMAIN or narrower DOMAIN-SUFFIX in idx that falls under this suffix
        if ln.value in idx.parent_set:
            return True
    elif ln.type in ("IP-CIDR", "IP-CIDR6"):
        try:
            net = ipaddress.ip_network(ln.value)
        except ValueError:
            return False
        return any(net.overlaps(o) for o in idx.nets if o.version == net.version)
    return False


_INDEX_CACHE = {}


def get_index(name, lines):
    if name not in _INDEX_CACHE:
        _INDEX_CACHE[name] = SetIndex(lines)
    return _INDEX_CACHE[name]


def overlap_counts(a_lines, b_lines, ia=None, ib=None):
    ia = ia or SetIndex(a_lines)
    ib = ib or SetIndex(b_lines)
    a_hit = sum(1 for ln in a_lines if entry_hits(ln, ib))
    b_hit = sum(1 for ln in b_lines if entry_hits(ln, ia))
    return a_hit, b_hit


def classify(a_hit, a_total, b_hit, b_total):
    if a_hit == 0 and b_hit == 0:
        return "disjoint"
    if a_hit == a_total and b_hit == b_total:
        return "equivalent-coverage"
    if a_hit == a_total:
        return "A subset of B"
    if b_hit == b_total:
        return "B subset of A"
    return "partial-overlap"

# ---------------------------------------------------------------- build sets

SETS_META = {}   # name -> dict(sources=str, losses=[patterns])
FINAL = {}       # name -> [Line] final output lines (before header)
REPORT = {"removed": {}, "notes": []}


def reg(name, lines, sources, losses=()):
    SETS_META[name] = {"sources": sources, "losses": list(losses)}
    FINAL[name] = lines


def build_sets(geoip):
    # 1-3: simple DLC categories
    for name, cat in (("douyin", "douyin"),
                      ("crypto", "category-cryptocurrency"),
                      ("tiktok", "tiktok")):
        lines, losses = convert_entries(expand(cat))
        reg(name, cleanup(lines),
            f"v2fly/domain-list-community data/{cat} (MIT)", losses)

    # 4: Sukka cdn (domainset + non_ip)
    reg("cdn", cleanup(load_sukka_domainset("domainset_cdn.conf")
                       + load_sukka("non_ip_cdn.conf")),
        "Sukka ruleset.skk.moe List/domainset/cdn.conf + List/non_ip/cdn.conf (AGPL-3.0)")

    # 5: AI !cn
    lines, losses = convert_entries(expand("category-ai-!cn"))
    reg("ai-!cn", cleanup(lines),
        "v2fly/domain-list-community data/category-ai-!cn (MIT)", losses)

    # 6: Sukka apple_cdn
    reg("apple-cdn", cleanup(load_sukka_domainset("domainset_apple_cdn.conf")),
        "Sukka ruleset.skk.moe List/domainset/apple_cdn.conf (AGPL-3.0)")

    # 8: apple-cn. DLC data contains NO '&' affiliation tokens anywhere
    # (verified by full scan), so the affiliation-built category is empty;
    # the China-specific Apple entries are the @cn attribute subset of the
    # expanded apple category (same mechanism as microsoft@cn, and matching
    # MetaCubeX's apple@cn variant).
    aff = affiliation_entries("apple-cn")
    apple_all = expand("apple")
    cn_entries = attr_subset(apple_all, "cn")
    seen = {e.key() for e in cn_entries}
    for e in aff:
        if e.key() not in seen:
            seen.add(e.key())
            cn_entries.append(e)
    lines8, losses8 = convert_entries(cn_entries)
    lines8 = cleanup(lines8)
    reg("apple-cn", lines8,
        "v2fly/domain-list-community data/apple, @cn attribute subset (MIT)", losses8)
    REPORT["notes"].append(
        f"apple-cn: affiliation entries found: {len(aff)}; @cn-subset entries: {len(cn_entries)}")

    # 7: apple minus apple-cn
    lines7, losses7 = convert_entries(apple_all)
    lines7, rm = subtract(lines7, lines8)
    REPORT["removed"]["apple (minus apple-cn)"] = rm
    reg("apple", cleanup(lines7),
        "v2fly/domain-list-community data/apple (MIT), minus apple-cn", losses7)

    # 9: Sukka microsoft_cdn verbatim
    reg("microsoft-cdn", cleanup(load_sukka("non_ip_microsoft_cdn.conf")),
        "Sukka ruleset.skk.moe List/non_ip/microsoft_cdn.conf (AGPL-3.0)")

    # 10: microsoft @cn subset; 11: microsoft minus that subset
    ms_all = expand("microsoft")
    lines10, losses10 = convert_entries(attr_subset(ms_all, "cn"))
    lines10 = cleanup(lines10)
    reg("microsoft-cn", lines10,
        "v2fly/domain-list-community data/microsoft, @cn attribute subset (MIT)", losses10)
    lines11, losses11 = convert_entries(ms_all)
    lines11, rm = subtract(lines11, lines10)
    REPORT["removed"]["microsoft (minus microsoft-cn)"] = rm
    reg("microsoft", cleanup(lines11),
        "v2fly/domain-list-community data/microsoft (MIT), minus microsoft-cn", losses11)

    # 12: Sukka download (domainset + non_ip)
    reg("download", cleanup(load_sukka_domainset("domainset_download.conf")
                            + load_sukka("non_ip_download.conf")),
        "Sukka ruleset.skk.moe List/domainset/download.conf + List/non_ip/download.conf (AGPL-3.0)")

    # 13: Sukka stream (non_ip + ip), minus anything under tiktok's domains
    stream = load_sukka("non_ip_stream.conf") + load_sukka("ip_stream.conf")
    tik = FINAL["tiktok"]
    tik_suffixes = {ln.value for ln in tik if ln.type == "DOMAIN-SUFFIX"}
    tik_domains = {ln.value for ln in tik if ln.type == "DOMAIN"}
    kept, removed13 = [], []
    for ln in stream:
        drop = False
        if ln.type in ("DOMAIN", "DOMAIN-SUFFIX"):
            drop = (ln.value in tik_domains
                    or any(p in tik_suffixes for p in parents_of(ln.value)))
        elif ln.type == "DOMAIN-KEYWORD":
            drop = any(ln.value in v for v in tik_suffixes | tik_domains)
        if drop:
            removed13.append(ln.raw)
        else:
            kept.append(ln)
    REPORT["removed"]["streaming (tiktok domains)"] = len(removed13)
    REPORT["notes"].append("streaming removals: " + ("; ".join(removed13) if removed13 else "none"))
    reg("streaming", cleanup(kept),
        "Sukka ruleset.skk.moe List/non_ip/stream.conf + List/ip/stream.conf (AGPL-3.0), "
        "minus TikTok domains")

    # union of domain entries of sets 1-13 (for subtraction from 14/15)
    order13 = ["douyin", "crypto", "tiktok", "cdn", "ai-!cn", "apple-cdn",
               "apple", "apple-cn", "microsoft-cdn", "microsoft-cn",
               "microsoft", "download", "streaming"]
    union13 = [ln for n in order13 for ln in FINAL[n]
               if ln.type.startswith("DOMAIN") or ln.type == "URL-REGEX"]

    # 14: geolocation-!cn minus union of 1-13
    lines14, losses14 = convert_entries(expand("geolocation-!cn"))
    lines14, rm = subtract(lines14, union13)
    REPORT["removed"]["geolocation-!cn (minus sets 1-13)"] = rm
    reg("geolocation-!cn", cleanup(lines14),
        "v2fly/domain-list-community data/geolocation-!cn (MIT), minus sets 1-13", losses14)

    # 15: geolocation-cn minus union of 1-13, plus geoip CN tail
    lines15, losses15 = convert_entries(expand("geolocation-cn"))
    lines15, rm = subtract(lines15, union13)
    REPORT["removed"]["geolocation-cn (minus sets 1-13)"] = rm
    lines15 = lines15 + cidr_lines(geoip.get("CN", []))
    reg("geolocation-cn", cleanup(lines15),
        "v2fly/domain-list-community data/geolocation-cn (MIT), minus sets 1-13; "
        "IP tail: Loyalsoldier/v2ray-rules-dat geoip.dat category CN (CC BY-SA 4.0)", losses15)

    # 16: lan = DLC private + geoip PRIVATE
    lines16, losses16 = convert_entries(expand("private"))
    lines16 = lines16 + cidr_lines(geoip.get("PRIVATE", []))
    reg("lan", cleanup(lines16),
        "v2fly/domain-list-community data/private (MIT); "
        "IP tail: Loyalsoldier/v2ray-rules-dat geoip.dat category PRIVATE (CC BY-SA 4.0)", losses16)

# ---------------------------------------------------------------- output

DISPLAY_ORDER = ["lan", "douyin", "crypto", "tiktok", "cdn", "ai-!cn",
                 "apple-cn", "apple-cdn", "apple", "microsoft-cdn",
                 "microsoft-cn", "microsoft", "download", "streaming",
                 "geolocation-!cn", "geolocation-cn"]
FILENAMES = {n: n + ".list" for n in DISPLAY_ORDER}


def write_outputs():
    os.makedirs(DIST, exist_ok=True)
    for name in DISPLAY_ORDER:
        lines = order_lines(FINAL[name])
        FINAL[name] = lines
        counts = Counter(ln.type for ln in lines)
        cnt = ", ".join(f"{t}: {counts[t]}" for t in
                        sorted(counts, key=lambda t: GROUP_ORDER.get(t, 9)))
        losses = SETS_META[name]["losses"]
        hdr = [f"# {name} — Surge RULE-SET (personal-routing-rules)",
               f"# Sources: {SETS_META[name]['sources']}",
               f"# Built: {BUILD_DATE}",
               f"# Entries: {len(lines)} ({cnt})"]
        if losses:
            hdr.append(f"# Regexp entries dropped (not representable in Surge): "
                       f"{len(set(losses))} — see LOSSES.md")
        hdr.append("# Note: this file sets no per-rule flags; add flags such as "
                   "the resolution flag on the RULE-SET reference line if wanted.")
        with open(os.path.join(DIST, FILENAMES[name]), "w", encoding="utf-8") as f:
            f.write("\n".join(hdr) + "\n")
            for ln in lines:
                f.write(ln.raw + "\n")

    # LOSSES.md
    with open(os.path.join(DIST, "LOSSES.md"), "w", encoding="utf-8") as f:
        f.write("# Dropped regexp entries\n\n")
        f.write("DLC `regexp:` entries have no Surge rule-type equivalent and were "
                "dropped during conversion. Grouped by output set.\n")
        any_loss = False
        for name in DISPLAY_ORDER:
            losses = sorted(set(SETS_META[name]["losses"]))
            if not losses:
                continue
            any_loss = True
            f.write(f"\n## {name} ({len(losses)})\n\n")
            for p in losses:
                f.write(f"- `regexp:{p}`\n")
        if not any_loss:
            f.write("\n(none)\n")


def write_relations():
    names = DISPLAY_ORDER
    rows = []
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            ah, bh = overlap_counts(FINAL[a], FINAL[b],
                                    get_index(a, FINAL[a]), get_index(b, FINAL[b]))
            cls = classify(ah, len(FINAL[a]), bh, len(FINAL[b]))
            rows.append((a, b, ah, bh, cls))
    with open(os.path.join(DIST, "RELATIONS.md"), "w", encoding="utf-8") as f:
        f.write("# Pairwise relationships between the 16 sets\n\n")
        f.write(f"Computed from the actual output files on {BUILD_DATE}. Two entries "
                "count as intersecting when they are identical, when one domain is "
                "covered by the other's DOMAIN-SUFFIX, or when two IP networks "
                "overlap. `A→B` = entries of A that intersect B.\n\n")
        f.write("| Set A | Set B | A→B | B→A | Class |\n|---|---|---|---|---|\n")
        for a, b, ah, bh, cls in rows:
            f.write(f"| {a} | {b} | {ah}/{len(FINAL[a])} | {bh}/{len(FINAL[b])} | {cls} |\n")
        f.write("\n## Notable\n\n")
        for a, b, ah, bh, cls in rows:
            if cls != "disjoint":
                f.write(f"- **{a} × {b}**: {cls} (A→B {ah}, B→A {bh}).\n")
    return rows


README_TEMPLATE = """# personal-routing-rules

Surge RULE-SET files converted from the most upstream public sources, for
personal use. One set per app/scene; domain and IP rules live in the same
file where a dedicated IP set exists upstream. `no-resolve` is never set
inside the files — add it on the RULE-SET reference line in your profile
if you want it.

Built {date} by `build.py`; regenerated from upstream on each build.

## The 16 sets

| # | File | Contents | Sources |
|---|---|---|---|
| 1 | lan.list | LAN / private-use domains + private IP ranges | DLC `private`; geoip `PRIVATE` |
| 2 | douyin.list | Douyin （中国版抖音） domains | DLC `douyin` |
| 3 | crypto.list | Cryptocurrency exchange domains | DLC `category-cryptocurrency` |
| 4 | tiktok.list | TikTok domains | DLC `tiktok` |
| 5 | cdn.list | Static CDN domains | Sukka `cdn` (domainset + non_ip) |
| 6 | ai-!cn.list | Non-CN AI services | DLC `category-ai-!cn` |
| 7 | apple-cn.list | Apple services specific to mainland China | DLC `apple` @cn subset |
| 8 | apple-cdn.list | Apple CDN domains | Sukka `apple_cdn` |
| 9 | apple.list | Apple services (rest of the world) | DLC `apple` minus apple-cn |
| 10 | microsoft-cdn.list | Microsoft CDN domains | Sukka `microsoft_cdn` |
| 11 | microsoft-cn.list | Microsoft services with mainland-China presence | DLC `microsoft` @cn subset |
| 12 | microsoft.list | Microsoft services (rest) | DLC `microsoft` minus microsoft-cn |
| 13 | download.list | Download services | Sukka `download` (domainset + non_ip) |
| 14 | streaming.list | Overseas streaming (incl. IPs), TikTok excluded | Sukka `stream` (non_ip + ip) |
| 15 | geolocation-!cn.list | Everything non-CN not already covered by sets 1-13 | DLC `geolocation-!cn` minus 1-13 |
| 16 | geolocation-cn.list | Everything CN not already covered, incl. CN IPs | DLC `geolocation-cn` minus 1-13 + geoip `CN` |

## How the sets relate (containment & overlap)

The full pairwise matrix is in [RELATIONS.md](RELATIONS.md); the design
rules behind it:

**Disjoint by construction** (the direction set difference can guarantee):

- No entry of `apple` is identical to, or covered by a DOMAIN-SUFFIX of,
  `apple-cn` — and likewise for `microsoft` vs `microsoft-cn`. The `-cn`
  set is carved out of the main set by set difference, the same
  construction Sukka uses for his Apple lists.
- No entry of `geolocation-!cn` / `geolocation-cn` is identical to, or
  covered by, any domain entry of sets 1-13: those were all subtracted.

**Overlaps that remain, and why order still matters:**

- The reverse direction cannot be emptied by construction: the carved-out
  sets' hosts still sit *under* the main sets' broad DOMAIN-SUFFIX
  entries (e.g. an apple-cn host under `apple.com` in `apple`), and the
  aggregates keep broad suffixes that cover narrower entries of the app
  sets. Set difference only removes entries equal to, or covered by, the
  subtracted set — never the reverse. Surge is first-match, so the
  specific sets must stay above the sets they were carved out of, and
  above the two geolocation aggregates: a request hits its app set first,
  and the broader set only catches what is left. This is why the
  recommended order below is not cosmetic.
- `apple` (DLC) and `apple-cdn` (Sukka) come from different upstreams and
  overlap partially; `apple-cn` is likewise disjoint from `apple` but may
  overlap `apple-cdn`. Keep apple-cn / apple-cdn above apple.
- Sukka-sourced sets (cdn, download, streaming) may overlap DLC-sourced
  sets on individual domains; again, first match wins, so keep the order.

## Recommended [Rule] order

```
RULE-SET,https://raw.githubusercontent.com/EthanChewCN/personal-routing-rules/main/lan.list,<policy>
RULE-SET,...,douyin.list,<policy>
RULE-SET,...,crypto.list,<policy>
RULE-SET,...,tiktok.list,<policy>
RULE-SET,...,cdn.list,<policy>
RULE-SET,...,ai-!cn.list,<policy>
RULE-SET,...,apple-cn.list,<policy>
RULE-SET,...,apple-cdn.list,<policy>
RULE-SET,...,apple.list,<policy>
RULE-SET,...,microsoft-cdn.list,<policy>
RULE-SET,...,microsoft-cn.list,<policy>
RULE-SET,...,microsoft.list,<policy>
RULE-SET,...,download.list,<policy>
RULE-SET,...,streaming.list,<policy>
RULE-SET,...,geolocation-!cn.list,<policy>
RULE-SET,...,geolocation-cn.list,<policy>
```

## Known losses

DLC `regexp:` entries cannot be represented in Surge (URL-REGEX matches
URLs, not domains, and is not interchangeable). They are dropped during
conversion and listed in [LOSSES.md](LOSSES.md).

## Licenses & attribution

- Domain data: [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) — MIT License.
- IP data: [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) `geoip.dat` — CC BY-SA 4.0.
- Sukka lists: [SukkaW/Surge](https://github.com/SukkaW/Surge) via ruleset.skk.moe — AGPL-3.0.
"""


def write_readme():
    with open(os.path.join(DIST, "README.md"), "w", encoding="utf-8") as f:
        f.write(README_TEMPLATE.replace("{date}", BUILD_DATE))

# ---------------------------------------------------------------- verify

DOMAIN_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?"
                       r"(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$")


def verify():
    problems = []
    for name in DISPLAY_ORDER:
        for ln in FINAL[name]:
            if "no-resolve" in ln.raw:
                problems.append(f"{name}: no-resolve present: {ln.raw}")
            t, v = ln.type, ln.value
            if t in ("DOMAIN", "DOMAIN-SUFFIX"):
                if not DOMAIN_RE.match(v):
                    problems.append(f"{name}: bad domain value: {ln.raw}")
            elif t == "DOMAIN-KEYWORD":
                # substring match: any non-empty string without comma/space is valid
                if not v or "," in v or " " in v:
                    problems.append(f"{name}: bad keyword value: {ln.raw}")
            elif t == "DOMAIN-WILDCARD":
                if not v or "," in v or " " in v:
                    problems.append(f"{name}: bad wildcard: {ln.raw}")
            elif t == "URL-REGEX":
                if not v:
                    problems.append(f"{name}: empty URL-REGEX")
            elif t in ("IP-CIDR", "IP-CIDR6"):
                try:
                    net = ipaddress.ip_network(v)
                    if (t == "IP-CIDR") != (net.version == 4):
                        problems.append(f"{name}: IP family mismatch: {ln.raw}")
                except ValueError:
                    problems.append(f"{name}: bad CIDR: {ln.raw}")
            elif t in ("USER-AGENT", "PROCESS-NAME"):
                if not v:
                    problems.append(f"{name}: empty value: {ln.raw}")
            else:
                problems.append(f"{name}: unknown rule type: {ln.raw}")
    # Required disjointness, decomposed. The construction guarantees one
    # direction: no entry of a subtracted set (apple, microsoft, the two
    # geolocation aggregates) is identical to, or covered by a DOMAIN-SUFFIX
    # of, the set that was subtracted from it. The reverse direction cannot
    # be empty by construction (the carved-out set's hosts live under the
    # main set's broad suffixes) and is reported as residual overlap, which
    # the recommended rule order resolves (specific set first).
    checks = []
    for a, b in (("apple", "apple-cn"), ("microsoft", "microsoft-cn")):
        ia, ib = get_index(a, FINAL[a]), get_index(b, FINAL[b])
        fwd = decompose_hits(FINAL[a], ib)   # must be exact=0, covered=0
        rev = decompose_hits(FINAL[b], ia)
        checks.append((f"{a} minus {b}", fwd, rev))
    first13 = ["douyin", "crypto", "tiktok", "cdn", "ai-!cn",
               "apple-cdn", "apple", "apple-cn", "microsoft-cdn",
               "microsoft-cn", "microsoft", "download", "streaming"]
    union13 = [ln for n in first13 for ln in FINAL[n]]
    uidx = SetIndex(union13)
    for agg in ("geolocation-!cn", "geolocation-cn"):
        fwd = decompose_hits(FINAL[agg], uidx)
        rev = decompose_hits(union13, get_index(agg, FINAL[agg]))
        checks.append((f"{agg} minus sets1-13", fwd, rev))
    for label, fwd, rev in checks:
        if fwd["exact"] or fwd["covered-by-suffix"] or fwd["ip-overlap"]:
            problems.append(f"disjointness violated ({label}): {fwd}")
    return problems, checks


def decompose_hits(lines, idx):
    """Classify how `lines` intersect idx: exact / covered-by-idx-suffix /
    ancestor-of-an-idx-entry / ip-overlap."""
    cats = {"exact": 0, "covered-by-suffix": 0, "ancestor": 0, "ip-overlap": 0}
    for ln in lines:
        if not entry_hits(ln, idx):
            continue
        if (ln.type, ln.value) in idx.keys:
            cats["exact"] += 1
        elif ln.type in ("DOMAIN", "DOMAIN-SUFFIX") and \
                any(p in idx.suffixes for p in parents_of(ln.value)):
            cats["covered-by-suffix"] += 1
        elif ln.type in ("IP-CIDR", "IP-CIDR6"):
            cats["ip-overlap"] += 1
        else:
            cats["ancestor"] += 1
    return cats


def main():
    geoip = load_geoip(GEOIP_DAT)
    print(f"geoip categories: {len(geoip)}; CN cidrs: {len(geoip.get('CN', []))}, "
          f"PRIVATE cidrs: {len(geoip.get('PRIVATE', []))}")
    build_sets(geoip)
    write_outputs()
    rows = write_relations()
    write_readme()
    problems, checks = verify()

    print("\n== per-set line counts ==")
    for name in DISPLAY_ORDER:
        c = Counter(ln.type for ln in FINAL[name])
        print(f"{name:18s} {len(FINAL[name]):6d}  {dict(c)}")
    print("\n== removed by subtraction ==")
    for k, v in REPORT["removed"].items():
        print(f"{k}: {v}")
    print("\n== notes ==")
    for n in REPORT["notes"]:
        print("-", n)
    print("\n== anomalies ==")
    for a in sorted(set(ANOMALIES)):
        print("-", a)
    if not ANOMALIES:
        print("(none)")
    print("\n== verification ==")
    if problems:
        for p in problems[:40]:
            print("FAIL:", p)
        print(f"total problems: {len(problems)}")
    else:
        print("all line shapes valid; no no-resolve anywhere")
    for label, fwd, rev in checks:
        print(f"disjointness {label}: subtracted-side {fwd} | subtractor-side {rev}")
    non_disjoint = [(a, b, cls) for a, b, ah, bh, cls in rows if cls != "disjoint"]
    print(f"\nnon-disjoint pairs: {len(non_disjoint)} / {len(rows)}")
    for a, b, cls in non_disjoint:
        print(f"  {a} x {b}: {cls}")


if __name__ == "__main__":
    main()

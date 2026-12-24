#!/usr/bin/env python3
"""Build 16 Surge RULE-SET files from DLC + Loyalsoldier geoip + Sukka lists
+ SynlenceRule overlays, plus a dedicated WeChat / WeChat Work set.

Local build only. Outputs to dist/.
"""
import datetime
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict

BASE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(BASE, "src")
DLC_DATA = os.path.join(SRC, "dlc", "data")
GEOIP_DAT = os.path.join(SRC, "geoip.dat")
SUKKA = os.path.join(SRC, "sukka")
SERVICE_IPS = os.path.join(SRC, "service-ips")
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

# ---------------------------------------------------------------- service IPs
#
# geolocation-!cn gets an IP tail built from officially published service
# ranges. Inputs live in src/service-ips/ (fetched by the workflow, or by
# hand for a local run); a missing input aborts the build loudly rather
# than silently shipping a partial tail.

def _nets_from_strings(strs):
    nets = []
    for s in strs:
        if s and s.strip():
            nets.append(ipaddress.ip_network(s.strip(), strict=False))
    return nets


def _collapse(nets):
    out = []
    for ver in (4, 6):
        out.extend(ipaddress.collapse_addresses(
            [n for n in nets if n.version == ver]))
    return out


def load_service_ips():
    """{label: [network]} parsed from src/service-ips/."""
    if not os.path.isdir(SERVICE_IPS):
        sys.exit(f"error: {SERVICE_IPS} missing — fetch the official "
                 "service IP ranges first (see README.md)")

    def need(fn):
        p = os.path.join(SERVICE_IPS, fn)
        if not os.path.isfile(p):
            sys.exit(f"error: {p} missing — fetch the official service "
                     "IP ranges first (see README.md)")
        return p

    def text_lines(fn):
        with open(need(fn), encoding="utf-8") as f:
            return [ln.strip() for ln in f
                    if ln.strip() and not ln.strip().startswith("#")]

    def js(fn):
        with open(need(fn), encoding="utf-8") as f:
            return json.load(f)

    srcs = {}
    srcs["Telegram (core.telegram.org/resources/cidr.txt)"] = \
        _nets_from_strings(text_lines("telegram.txt"))
    aws = js("aws-ip-ranges.json")
    srcs["Amazon CloudFront (ip-ranges.amazonaws.com, service=CLOUDFRONT)"] = \
        _nets_from_strings(
            [p["ip_prefix"] for p in aws.get("prefixes", [])
             if p.get("service") == "CLOUDFRONT"]
            + [p["ipv6_prefix"] for p in aws.get("ipv6_prefixes", [])
               if p.get("service") == "CLOUDFRONT"])
    goog = js("goog.json")
    srcs["Google (gstatic.com/ipranges/goog.json)"] = _nets_from_strings(
        [p.get("ipv4Prefix") or p.get("ipv6Prefix")
         for p in goog.get("prefixes", [])])
    fastly = js("fastly.json")
    srcs["Fastly (api.fastly.com/public-ip-list)"] = _nets_from_strings(
        fastly.get("addresses", []) + fastly.get("ipv6_addresses", []))
    srcs["Cloudflare (cloudflare.com/ips-v4 + ips-v6)"] = \
        _nets_from_strings(text_lines("cloudflare-v4.txt")
                           + text_lines("cloudflare-v6.txt"))
    # Meta publishes no single list; its official docs point to AS32934,
    # so the tail uses that ASN's announced prefixes from a public BGP
    # source (a cached bgpview response if present, else RIPEstat).
    bgp = os.path.join(SERVICE_IPS, "meta-bgpview.json")
    ripe = os.path.join(SERVICE_IPS, "meta-ripestat.json")
    if os.path.isfile(bgp):
        d = js("meta-bgpview.json")["data"]
        meta = _nets_from_strings(
            [p["prefix"] for p in d.get("ipv4_prefixes", [])]
            + [p["prefix"] for p in d.get("ipv6_prefixes", [])])
    elif os.path.isfile(ripe):
        d = js("meta-ripestat.json")["data"]
        meta = _nets_from_strings(
            [p["prefix"] for p in d.get("prefixes", [])])
    else:
        sys.exit("error: no AS32934 prefix file in "
                 f"{SERVICE_IPS} (meta-bgpview.json / meta-ripestat.json)")
    srcs["AS32934 announced prefixes (Meta per its official docs)"] = meta
    return srcs


def _covers(outer, inner):
    return (int(outer.network_address) <= int(inner.network_address)
            and int(inner.broadcast_address) <= int(outer.broadcast_address))


def nets_difference(nets, subs):
    """True CIDR difference nets − subs. Overlapping CIDRs always nest,
    so each pair is disjoint, fully covered, or split via
    address_exclude — partial overlaps are split, never skipped."""
    out = list(nets)
    for s in subs:
        nxt = []
        for n in out:
            if n.version != s.version or not n.overlaps(s):
                nxt.append(n)
            elif _covers(s, n):
                pass                      # fully subtracted
            else:                         # s strictly inside n: split
                nxt.extend(n.address_exclude(s))
        out = nxt
    return out


def _first_overlap(a_nets, b_nets):
    """First (a, b) pair of CIDRs that overlap, or None. Interval sweep
    per address family, so it stays fast against the 5k+ geoip CN set."""
    for ver in (4, 6):
        ev = []
        for tag, nets in ((0, a_nets), (1, b_nets)):
            for n in nets:
                if n.version == ver:
                    ev.append((int(n.network_address),
                               int(n.broadcast_address), tag, str(n)))
        ev.sort()
        hi, hi_tag, hi_net = -1, None, None
        for lo, hi_e, tag, s in ev:
            if lo <= hi and tag != hi_tag:
                return (hi_net, s)
            if hi_e > hi:
                hi, hi_tag, hi_net = hi_e, tag, s
    return None


def geoip_networks(geoip, code):
    nets = []
    for ipb, prefix in geoip.get(code, []):
        cls = ipaddress.IPv4Network if len(ipb) == 4 else ipaddress.IPv6Network
        nets.append(cls((int.from_bytes(ipb, "big"), prefix), strict=False))
    return nets


def build_service_tail(geoip):
    """Official service ranges as the IP tail of geolocation-!cn:
    union of the sources, minus geoip CN and PRIVATE, minus every IP
    range already carried by the sets above it (lan, streaming and the
    ai-!cn tail). Returns (lines, {label: (raw, after CN/PRIVATE,
    after above-sets)}). Requires FINAL['lan'], FINAL['streaming'] and
    FINAL['ai-!cn'] to be registered."""
    srcs = load_service_ips()
    cn_priv = geoip_networks(geoip, "CN") + geoip_networks(geoip, "PRIVATE")
    above = [ipaddress.ip_network(ln.value)
             for name in ("lan", "streaming", "ai-!cn") for ln in FINAL[name]
             if ln.type in ("IP-CIDR", "IP-CIDR6")]
    stages, tail = {}, []
    for label, nets in srcs.items():
        raw = _collapse(nets)
        step1 = _collapse(nets_difference(raw, cn_priv))
        step2 = _collapse(nets_difference(step1, above))
        stages[label] = (len(raw), len(step1), len(step2))
        tail.extend(step2)
    lines = []
    for net in _collapse(tail):
        lines.append(Line("IP-CIDR" if net.version == 4 else "IP-CIDR6",
                          str(net)))
    return lines, stages


def load_openai_voice():
    """OpenAI's official ChatGPT Voice IP list
    (openai.com/chatgpt-voice.json, cached in src/service-ips/)."""
    p = os.path.join(SERVICE_IPS, "openai-voice.json")
    if not os.path.isfile(p):
        sys.exit(f"error: {p} missing — fetch the official ChatGPT "
                 "Voice IP list first (see README.md)")
    with open(p, encoding="utf-8") as f:
        d = json.load(f)
    return _nets_from_strings(
        [e.get("ipv4Prefix") or e.get("ipv6Prefix")
         for e in d.get("prefixes", [])])


def load_asn_prefixes(fn, label):
    """Announced prefixes of an ASN from a cached RIPEstat
    announced-prefixes response in src/service-ips/."""
    p = os.path.join(SERVICE_IPS, fn)
    if not os.path.isfile(p):
        sys.exit(f"error: {p} missing — fetch the {label} announced "
                 "prefixes first (see README.md)")
    with open(p, encoding="utf-8") as f:
        d = json.load(f)
    return _nets_from_strings(
        [e["prefix"] for e in d.get("data", {}).get("prefixes", [])])


def build_ai_tail(geoip):
    """IP tail of ai-!cn, two halves under the same discipline (minus
    geoip CN and PRIVATE, minus lan's IP ranges — the only IP-carrying
    set above ai-!cn): OpenAI's ChatGPT Voice list, and the announced
    prefixes of AS399358, which belongs to Anthropic (Claude) — the
    ASN Sukka's ip/ai.conf cites; Anthropic publishes no IP list.
    Returns (lines, {label: (raw, after CN/PRIVATE, after lan)}).
    Requires FINAL['lan'] to be registered."""
    cn_priv = geoip_networks(geoip, "CN") + geoip_networks(geoip, "PRIVATE")
    above = [ipaddress.ip_network(ln.value) for ln in FINAL["lan"]
             if ln.type in ("IP-CIDR", "IP-CIDR6")]
    halves = {
        "OpenAI ChatGPT Voice (openai.com/chatgpt-voice.json)":
            load_openai_voice(),
        "Anthropic (Claude), AS399358 announced prefixes":
            load_asn_prefixes("anthropic-as399358.json", "AS399358"),
    }
    stages, tail = {}, []
    for label, nets in halves.items():
        raw = _collapse(nets)
        step1 = _collapse(nets_difference(raw, cn_priv))
        step2 = _collapse(nets_difference(step1, above))
        stages[label] = (len(raw), len(step1), len(step2))
        tail.extend(step2)
    lines = [Line("IP-CIDR" if n.version == 4 else "IP-CIDR6", str(n))
             for n in _collapse(tail)]
    return lines, stages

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

# ---------------------------------------------------------------- regexp -> wildcard
#
# Surge has no host-regexp rule type. A DLC `regexp:` entry may be turned
# into a DOMAIN-WILDCARD line ONLY when the glob provably matches exactly
# the same hostname set. Strict grammar for the pattern body:
#   literal chars, \. (and other escaped punctuation), .*  -> *
#   .+ -> ?*   (one-or-more: '?' takes the first char, '*' the rest)
# Anchors ^...$ are required. The prefix group (^|\.) means "the bare
# domain OR any subdomain of it" — one glob cannot express that ('*foo'
# would also match 'xfoo'), so it blocks conversion unless the body starts
# with .* (then the subdomain case is already a subset of the bare case).
# Character classes, alternation/groups, quantifiers on literals, \d \S
# \w and friends all block conversion. Every conversion is additionally
# proven by sample agreement (below) before it is accepted.

def _glob_match(glob, s):
    """Surge DOMAIN-WILDCARD semantics: '*' any run of chars, '?' one char."""
    rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c)
                 for c in glob)
    return re.fullmatch(rx, s, re.IGNORECASE) is not None


def _class_reason(body, i):
    """Reason string for a character class at body[i] == '[', including a
    trailing quantifier if present."""
    j = body.find("]", i)
    if j == -1:
        return "unterminated character class"
    cls, q, k = body[i:j + 1], "", j + 1
    if k < len(body) and body[k] in "+*?":
        q = body[k]
    elif k < len(body) and body[k] == "{":
        e = body.find("}", k)
        if e != -1:
            q = body[k:e + 1]
    return f"character class {cls}{q}"


def _group_reason(body, i):
    """Reason string for a group at body[i] == '(', including quantifier."""
    depth, j = 0, i
    while j < len(body):
        if body[j] == "\\":
            j += 2
            continue
        if body[j] == "(":
            depth += 1
        elif body[j] == ")":
            depth -= 1
            if depth == 0:
                break
        j += 1
    if j >= len(body):
        return "unterminated group"
    grp, q, k = body[i:j + 1], "", j + 1
    if k < len(body) and body[k] in "+*?":
        q = body[k]
    elif k < len(body) and body[k] == "{":
        e = body.find("}", k)
        if e != -1:
            q = body[k:e + 1]
    kind = "alternation group" if "|" in grp else "group"
    return f"{kind} {grp}{q}"


def _scan_body(body):
    """Tokenize a regexp body under the strict grammar.
    Returns (tokens, None) or (None, first blocking reason).
    Tokens: ('lit', ch) | ('star',) | ('plusany',)."""
    tokens, last_lit = [], None
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c == "\\":
            if i + 1 >= n:
                return None, "trailing backslash"
            d = body[i + 1]
            if d == ".":
                tokens.append(("lit", ".")); last_lit = "."; i += 2; continue
            if d.isalnum():
                q, j = "", i + 2
                if j < n and body[j] in "+*?":
                    q = body[j]
                elif j < n and body[j] == "{":
                    e = body.find("}", j)
                    if e != -1:
                        q = body[j:e + 1]
                return None, f"escape \\{d}{q}"
            if d in "*?,":
                return None, f"escaped glob metachar \\{d} cannot be expressed"
            tokens.append(("lit", d)); last_lit = d; i += 2; continue
        if c == ".":
            if i + 1 < n and body[i + 1] == "*":
                tokens.append(("star",)); last_lit = None; i += 2; continue
            if i + 1 < n and body[i + 1] == "+":
                tokens.append(("plusany",)); last_lit = None; i += 2; continue
            return None, "unescaped '.' (any-char)"
        if c == "[":
            return None, _class_reason(body, i)
        if c == "(":
            return None, _group_reason(body, i)
        if c in "+*?":
            who = f" on literal '{last_lit}'" if last_lit else ""
            return None, f"quantifier '{c}'{who}"
        if c == "{":
            e = body.find("}", i)
            return None, f"quantifier {body[i:e + 1] if e != -1 else '{...}'}"
        if c in "^$":
            return None, f"stray anchor '{c}'"
        if c == "|":
            return None, "alternation '|'"
        if c == ")":
            return None, "unmatched ')'"
        if c in ", ":
            return None, "character not allowed in a rule value"
        tokens.append(("lit", c)); last_lit = c; i += 1
    return tokens, None


def _token_samples(tokens):
    """Positive hostnames generated from the parsed tokens."""
    opts = []
    for t in tokens:
        if t[0] == "lit":
            opts.append([t[1]])
        elif t[0] == "star":
            opts.append(["", "a", "www", "a.b", "x-y_z", "srv01"])
        else:  # plusany
            opts.append(["a", "cdn", "a.b-c", "0", "srv-01", "x.y.z"])
    base = [o[0] for o in opts]
    samples = {"".join(base), "".join(base).upper()}
    for pos, o in enumerate(opts):
        for alt in o[1:]:
            v = list(base); v[pos] = alt
            samples.add("".join(v))
    samples.add("".join(o[-1] for o in opts))
    return sorted(samples)


def _negative_samples(positives):
    negs = set()
    for s in positives:
        if len(s) > 1:
            negs.add(s[1:])
            negs.add(s[:-1])
        for pos in {0, len(s) // 2, len(s) - 1}:
            if 0 <= pos < len(s):
                negs.add(s[:pos] + "q" + s[pos + 1:])
                negs.add(s[:pos] + s[pos + 1:])
        negs.add(s + "x")
        negs.add("z" + s)
    return sorted(negs)


def analyze_regexp(pattern):
    """(glob, None) if the DLC regexp is provably equivalent to a single
    DOMAIN-WILDCARD glob, else (None, blocking reason)."""
    body = pattern
    prefix_group = False
    if body.startswith("(^|\\.)"):
        prefix_group = True
        body = body[len("(^|\\.)"):]
    start_anchor = body.startswith("^")
    if start_anchor:
        body = body[1:]
    end_anchor = body.endswith("$")
    if end_anchor:
        body = body[:-1]
    tokens, blocker = _scan_body(body)
    if blocker:
        return None, blocker
    if prefix_group:
        if not end_anchor:
            return None, "unanchored pattern (no trailing $)"
        if not (tokens and tokens[0][0] == "star"):
            return None, ("prefix group (^|\\.) — 'bare domain or any "
                          "subdomain' needs two globs, one rule holds one")
    elif not (start_anchor and end_anchor):
        return None, "unanchored pattern (needs ^...$ for a provable match)"
    glob = "".join(t[1] if t[0] == "lit" else "*" if t[0] == "star" else "?*"
                   for t in tokens)
    # Mechanical proof: regexp (fullmatch) and glob must agree on every
    # generated sample, with at least 6 positives and 6 negatives tested.
    pos = _token_samples(tokens)
    pool = pos + _negative_samples(pos)
    n_pos = n_neg = 0
    for s in pool:
        r = re.fullmatch(pattern, s, re.IGNORECASE) is not None
        if r != _glob_match(glob, s):
            return None, f"sample equivalence check failed on {s!r}"
        if r:
            n_pos += 1
        else:
            n_neg += 1
    if n_pos < 6 or n_neg < 6:
        return None, ("too few samples to verify equivalence "
                      f"({n_pos} positive, {n_neg} negative)")
    return glob, None


def regexp_to_wildcard(pattern):
    """DOMAIN-WILDCARD glob provably equivalent to the regexp, or None."""
    glob, _ = analyze_regexp(pattern)
    return glob


def convert_entries(entries):
    """DLC entries -> (lines, losses, converted).
    losses: [(pattern, blocking reason)]; converted: [(pattern, glob)]."""
    lines, losses, converted, seen = [], [], [], set()
    conv_seen, loss_seen = set(), set()
    for e in entries:
        if e.kind == "regexp":
            glob, reason = analyze_regexp(e.value)
            if glob is not None:
                if e.value not in conv_seen:
                    conv_seen.add(e.value)
                    converted.append((e.value, glob))
                ln = Line("DOMAIN-WILDCARD", glob)
                if ln.key() not in seen:
                    seen.add(ln.key())
                    lines.append(ln)
            elif e.value not in loss_seen:
                loss_seen.add(e.value)
                losses.append((e.value, reason))
            continue
        ln = Line(KIND2TYPE[e.kind], e.value)
        if ln.key() not in seen:
            seen.add(ln.key())
            lines.append(ln)
    return lines, losses, converted

# ---------------------------------------------------------------- regexp -> JS (SCRIPT rules)
#
# Patterns that cannot become DOMAIN-WILDCARD lines take a second route:
# they are shipped in regexp-rules.js and evaluated by Surge rule scripts
# (SCRIPT rules), which run the original patterns in JavaScript RegExp
# against $request.hostname. JavaScript accepts almost everything RE2
# accepts, but a few constructs differ or are missing; analyze_js()
# classifies each pattern:
#   * verbatim — compiles in JS with identical hostname semantics;
#   * leading "(?i)" — stripped; equivalence is restored by lowercasing
#     the hostname in the script and lowercasing the pattern's literal
#     and character-class letters here (escape letters keep their case:
#     \S, \W, \D change meaning if lowercased);
#   * "(?P<name>" — rewritten to JS syntax "(?<name>" (pure syntax; the
#     group matches identically);
#   * "\A" / "\z" — rewritten to "^" / "$" (identical in the non-multiline
#     mode both engines use by default);
#   * anything else exotic (POSIX classes [[:alpha:]], \p{...} unicode
#     properties, \x{...} hex escapes, inline flag groups, backslash-digit
#     octal/backreference ambiguity) — excluded; the entry stays in
#     LOSSES.md as "JS RegExp incompatible: <construct>".

def _js_lower_literals(p):
    """Lowercase ASCII letters of a regex that are literals or character-
    class contents, leaving escape sequences and (?P<name> openers
    untouched. Used after stripping a leading (?i)."""
    out = []
    i, n = 0, len(p)
    while i < n:
        c = p[i]
        if c == "\\" and i + 1 < n:
            out.append(p[i:i + 2])
            i += 2
            continue
        if c == "(" and p.startswith("(?P<", i):
            e = p.find(">", i + 4)
            if e != -1:
                out.append(p[i:e + 1])
                i = e + 1
                continue
        out.append(c.lower() if "A" <= c <= "Z" else c)
        i += 1
    return "".join(out)


def analyze_js(pattern):
    """(js_pattern, note) if the DLC (RE2) regexp can run in JavaScript
    RegExp with identical hostname-matching semantics, else
    (None, construct) naming the incompatible construct.
    note is '' for verbatim patterns, else describes the rewrite."""
    p = pattern
    notes = []
    if p.startswith("(?i)"):
        p = _js_lower_literals(p[len("(?i)"):])
        notes.append("leading (?i) stripped; pattern literals lowercased, "
                     "script lowercases the hostname")
    out = []
    i, n = 0, len(p)
    in_class = False
    while i < n:
        c = p[i]
        if c == "\\" and i + 1 < n:
            d = p[i + 1]
            if d in "pP":
                return None, f"unicode property escape \\{d}"
            if d == "x" and i + 2 < n and p[i + 2] == "{":
                return None, "hex escape \\x{...}"
            if d == "A":
                if in_class:
                    return None, "anchor escape \\A inside character class"
                out.append("^")
                notes.append("\\A rewritten to ^")
                i += 2
                continue
            if d == "z":
                if in_class:
                    return None, "anchor escape \\z inside character class"
                out.append("$")
                notes.append("\\z rewritten to $")
                i += 2
                continue
            if d.isdigit():
                return None, (f"escape \\{d} (octal in RE2, "
                              "backreference in JS)")
            if d == "C":
                return None, "escape \\C"
            out.append(p[i:i + 2])
            i += 2
            continue
        if in_class:
            if c == "[" and i + 1 < n and p[i + 1] == ":":
                e = p.find(":]", i + 2)
                cname = p[i + 2:e] if e != -1 else "..."
                return None, f"POSIX class [[:{cname}:]]"
            if c == "]":
                in_class = False
            out.append(c)
            i += 1
            continue
        if c == "[":
            in_class = True
            out.append(c)
            i += 1
            continue
        if c == "(" and p.startswith("?", i + 1):
            if p.startswith("(?P<", i):
                e = p.find(">", i + 4)
                if e == -1:
                    return None, "unterminated named group"
                out.append("(?<" + p[i + 4:e + 1])
                notes.append("named group (?P<name> rewritten to (?<name>")
                i = e + 1
                continue
            if p.startswith("(?:", i):
                out.append("(?:")
                i += 3
                continue
            if p.startswith("(?<", i):
                if i + 3 < n and p[i + 3] in "=!":
                    return None, "lookbehind group"
                out.append("(?<")
                i += 3
                continue
            if p.startswith("(?P=", i):
                return None, "named backreference (?P=...)"
            return None, "inline flag group (?...)"
        out.append(c)
        i += 1
    js = "".join(out)
    # \A/\z rewrites can double an adjacent literal anchor (^^, $$);
    # collapsing them is safe: both forms assert the same position.
    if js.startswith("^^"):
        js = js[1:]
    if js.endswith("$$"):
        js = js[:-1]
    return js, "; ".join(notes)


SCRIPT_GROUPS = {}     # set name -> [(original pattern, js pattern)]
SCRIPT_EXCLUDED = {}   # set name -> [(original pattern, construct)]
SCRIPT_NOTES = {}      # (set name, original pattern) -> rewrite note

# (script name in the profile, PATTERNS group key) for the wiring docs
SCRIPT_DEFS = [("regexp-geolocation-not-cn", "geolocation-!cn"),
               ("regexp-geolocation-cn", "geolocation-cn"),
               ("regexp-lan", "lan"),
               ("regexp-ai-not-cn", "ai-!cn")]
SCRIPT_URL = ("https://cdn.jsdelivr.net/gh/EthanChewCN/"
              "personal-routing-rules@main/regexp-rules.js")


def prepare_script():
    """Route every wildcard-blocked pattern to the JS script, or record
    why JavaScript RegExp cannot express it."""
    SCRIPT_GROUPS.clear()
    SCRIPT_EXCLUDED.clear()
    SCRIPT_NOTES.clear()
    for name in DISPLAY_ORDER:
        for pattern, _wreason in SETS_META[name]["losses"]:
            js, info = analyze_js(pattern)
            if js is None:
                SCRIPT_EXCLUDED.setdefault(name, []).append((pattern, info))
            else:
                SCRIPT_GROUPS.setdefault(name, []).append((pattern, js))
                if info:
                    SCRIPT_NOTES[(name, pattern)] = info


def script_wiring():
    """([Script] definition lines, [(group, SCRIPT rule line)]) for the
    groups present in this build."""
    defs, rules = [], []
    for sname, group in SCRIPT_DEFS:
        if not SCRIPT_GROUPS.get(group):
            continue
        defs.append(f"{sname} = type=rule, script-path={SCRIPT_URL}, "
                    f"argument={group}, engine=jsc")
        rules.append((group, f"SCRIPT,{sname},<policy>"))
    return defs, rules


def write_script_js():
    groups = {}
    for name in DISPLAY_ORDER:
        pats = [js for _orig, js in SCRIPT_GROUPS.get(name, [])]
        if pats:
            groups[name] = pats
    counts = ", ".join(f"{g}: {len(ps)}" for g, ps in groups.items())
    defs, _rules = script_wiring()
    hdr = ["// regexp-rules.js — GENERATED by build.py; do not edit by hand.",
           "//",
           "// Surge rule script: tests $request.hostname against the DLC",
           "// `regexp:` entries that Surge rule types cannot express, so a",
           "// SCRIPT rule using this script matches them with full fidelity.",
           "// Patterns: v2fly/domain-list-community (MIT License).",
           f"// Built: {BUILD_DATE}. Groups: {counts}.",
           "//",
           "// Required wiring in the Surge profile (see README.md):",
           "//",
           "// [Script]"]
    hdr += ["// " + d for d in defs]
    hdr += ["//",
            "// [Rule]: one SCRIPT line per group, placed directly above",
            "// the RULE-SET line of the same set, with that set's policy:",
            "// SCRIPT,<script name>,<policy>",
            "//",
            "// If the script is missing or scripting is disabled, Surge",
            "// treats the SCRIPT rule as not matched and later rules apply.",
            "// The matching logic is wrapped in try/catch: any exception",
            "// (e.g. a pattern JavaScriptCore rejects) falls back to",
            "// matched:false, and $done is called exactly once per run.",
            ""]
    body = ["var PATTERNS = " + json.dumps(groups, indent=2) + ";",
            "",
            "var matched = false;",
            "try {",
            "  var group = (typeof $argument !== \"undefined\" && $argument)",
            "    ? String($argument) : \"\";",
            "  var host = (typeof $request !== \"undefined\" && $request && $request.hostname)",
            "    ? String($request.hostname).toLowerCase() : \"\";",
            "  var list = PATTERNS[group];",
            "  if (host && list) {",
            "    for (var i = 0; i < list.length; i++) {",
            "      if (new RegExp(list[i]).test(host)) { matched = true; break; }",
            "    }",
            "  }",
            "} catch (e) {",
            "  matched = false;",
            "}",
            "$done({ matched: matched });",
            ""]
    with open(os.path.join(DIST, "regexp-rules.js"), "w", encoding="utf-8") as f:
        f.write("\n".join(hdr + body))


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
    if parts[0] in ("AND", "OR", "NOT"):
        # Logical combinators carry a nested expression that
        # comma-splitting would mangle; keep it whole.
        return Line(parts[0], ",".join(parts[1:]))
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


# Every rule type Surge officially supports that can appear inside a
# RULE-SET (.list) file (manual.nssurge.com/rules/overview.html).
# SCRIPT, RULE-SET and FINAL are profile-level constructs and never
# appear as set content: SCRIPT rules are generated separately as
# regexp-rules.js, the sets themselves ARE the RULE-SET targets, and
# FINAL is the profile's default rule. Any line whose type is not in
# this set is rejected by verify() (fail-loud) rather than silently
# dropped.
SURGE_TYPES = frozenset({
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
    "DOMAIN-SET", "IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN",
    "USER-AGENT", "URL-REGEX", "PROCESS-NAME", "DEST-PORT", "SRC-PORT",
    "IN-PORT", "SRC-IP", "DEVICE-NAME", "MAC-ADDRESS", "PROTOCOL",
    "HOSTNAME-TYPE", "SUBNET", "CELLULAR-RADIO", "CELLULAR-CARRIER",
    "AND", "OR", "NOT",
})

GROUP_ORDER = {"DOMAIN-SUFFIX": 0, "DOMAIN": 1, "DOMAIN-KEYWORD": 2,
               "DOMAIN-WILDCARD": 3, "URL-REGEX": 4, "USER-AGENT": 5,
               "PROCESS-NAME": 6, "IP-CIDR": 7, "IP-CIDR6": 8,
               "IP-ASN": 9, "DOMAIN-SET": 10, "GEOIP": 11,
               "DEST-PORT": 12, "SRC-PORT": 13, "IN-PORT": 14,
               "SRC-IP": 15, "DEVICE-NAME": 16, "MAC-ADDRESS": 17,
               "PROTOCOL": 18, "HOSTNAME-TYPE": 19, "SUBNET": 20,
               "CELLULAR-RADIO": 21, "CELLULAR-CARRIER": 22,
               "AND": 23, "OR": 24, "NOT": 25}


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

SETS_META = {}   # name -> dict(sources, losses=[(pattern, reason)],
                 #              converted=[(pattern, glob)])
FINAL = {}       # name -> [Line] final output lines (before header)
REPORT = {"removed": {}, "notes": [], "service_ips": {}, "ai_ips": {}}


def reg(name, lines, sources, losses=(), converted=()):
    SETS_META[name] = {"sources": sources, "losses": list(losses),
                       "converted": list(converted)}
    FINAL[name] = lines




def load_crypto_extra():
    """Extra crypto domains from two maintained aggregators, fetched fresh
    on each build and unioned with DLC category-cryptocurrency:
    dler-io/Rules (Surge Crypto.list) and QuixoticHeart/rule-set
    (sing-box crypto.json). Every Surge-official rule type in the
    dler-io list is carried (DOMAIN*, PROCESS-NAME, and any other
    type Surge supports — see SURGE_TYPES); nothing is dropped for
    being the "wrong" kind. A fetch failure aborts the build rather
    than emitting a silently thinner set."""
    lines = []
    url = ("https://raw.githubusercontent.com/dler-io/Rules/main/"
           "Surge/Surge%203/Provider/Crypto.list")
    with urllib.request.urlopen(url, timeout=30) as r:
        for raw in r.read().decode("utf-8").splitlines():
            t = raw.strip()
            if not t or t.startswith("#"):
                continue
            # Logical combinators carry a nested expression that
            # comma-splitting would mangle; keep it whole.
            if t.startswith(("AND,", "OR,", "NOT,")):
                typ, _, val = t.partition(",")
                if val:
                    lines.append(Line(typ, val, ""))
                continue
            parts = [p.strip() for p in t.split(",")]
            if len(parts) >= 2 and parts[0] in SURGE_TYPES:
                # Domain values are lowercased (verify() rejects uppercase).
                val = (parts[1].lower() if parts[0].startswith("DOMAIN")
                       else parts[1])
                lines.append(Line(parts[0], val, ",".join(parts[2:])))
    url = ("https://raw.githubusercontent.com/QuixoticHeart/rule-set/"
           "refs/heads/ruleset/singbox/version4/crypto.json")
    with urllib.request.urlopen(url, timeout=30) as r:
        data = json.loads(r.read().decode("utf-8"))
    for rule in data.get("rules", []):
        for d in rule.get("domain", []):
            lines.append(Line("DOMAIN", d))
        for d in rule.get("domain_suffix", []):
            lines.append(Line("DOMAIN-SUFFIX", d))
        for d in rule.get("domain_keyword", []):
            lines.append(Line("DOMAIN-KEYWORD", d))
    if not lines:
        raise SystemExit("crypto extra fetch parsed zero rules")
    return lines


SYN_BASE = ("https://raw.githubusercontent.com/SynlenceLab/"
            "SynlenceRule/main/Rules/Surge")


def _apply_ip_discipline(nets, geoip, tail_nets):
    """Shared IP discipline for geolocation-!cn extras (the ACL4SSR /
    dler-io proxy lists and SynlenceRule Global): minus geoip CN /
    PRIVATE, minus every IP range carried by lan and the service sets
    (including wechat), minus the official service tail. Requires
    FINAL['lan'] and the service sets to be registered. Returns
    (ip_lines, n_raw, n_after_cn_priv, n_final)."""
    cn_priv = geoip_networks(geoip, "CN") + geoip_networks(geoip, "PRIVATE")
    above = [ipaddress.ip_network(ln.value)
             for name in ("lan", "crypto", "tiktok", "cdn", "ai-!cn",
                          "apple-cdn", "apple", "apple-cn", "microsoft-cdn",
                          "microsoft-cn", "microsoft", "download",
                          "streaming", "wechat")
             for ln in FINAL[name] if ln.type in ("IP-CIDR", "IP-CIDR6")]
    above.extend(tail_nets)
    raw = _collapse(nets)
    step1 = _collapse(nets_difference(raw, cn_priv))
    step2 = _collapse(nets_difference(step1, above))
    lines = [Line("IP-CIDR" if n.version == 4 else "IP-CIDR6", str(n))
             for n in step2]
    return lines, len(raw), len(step1), len(step2)


def load_synlence(service):
    """One SynlenceRule Surge .list file (Rules/Surge/<Service>/<Service>.list),
    fetched fresh on each build. Same line format as Sukka's lists, so
    parse_sukka_line applies (it strips no-resolve, which verify()
    rejects). IP-ASN lines are carried as-is — Surge supports IP-ASN
    natively (manual.nssurge.com/rules/ip.html) and looks the ASN up in
    its bundled GeoLite2 ASN database, so an IP literal matches without
    a DNS query. Logical combinators (AND/OR/NOT) are carried verbatim
    as one Line — their nested expression would be mangled by
    comma-splitting, so the text after the first comma is kept whole
    (verify() checks the parentheses balance). Domain values are
    lowercased (verify() rejects uppercase); USER-AGENT, PROCESS-NAME
    and URL-REGEX values keep their case. A fetch failure aborts the
    build rather than emitting a silently thinner set."""
    url = f"{SYN_BASE}/{service}/{service}.list"
    with urllib.request.urlopen(url, timeout=30) as r:
        text = r.read().decode("utf-8")
    lines = []
    for raw in text.splitlines():
        t = raw.strip()
        if not t or t.startswith("#"):
            continue
        # parse_sukka_line carries AND/OR/NOT verbatim (their nested
        # expression would be mangled by comma-splitting) and strips
        # no-resolve, which verify() rejects.
        ln = parse_sukka_line(t)
        if ln is None or not ln.value:
            continue
        if ln.type in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
                       "DOMAIN-WILDCARD"):
            ln = Line(ln.type, ln.value.lower(), ln.rest)
        lines.append(ln)
    if not lines:
        raise SystemExit(f"SynlenceRule {service} fetch parsed zero rules")
    return lines


# WeChat Work (企业微信) entries hand-added to the wechat set, taken from
# Tencent's official domain/IP list
# (https://res.mail.qq.com/zh_CN/wework_ip/latest.html, read 2026-12-22).
# Only what the SynlenceRule WeChat list does not already cover: the
# *.work.weixin.qq.com / *.weixin.qq.com / qpic.cn / qlogo.cn / wx.qq.com
# hosts are already under the WeChat set's DOMAIN-SUFFIX entries, so they
# are not repeated here. The per-carrier single-IP host lists in the
# official page (image / file-transfer endpoints) are not added — the
# page itself says those IPs change with operations, and they are
# individual hosts inside Tencent's server ranges.
WECHAT_WORK_DOMAINS = [
    # suffixes for the Work-specific subdomains
    ("DOMAIN-SUFFIX", "wxwork.qq.com"),
    ("DOMAIN-SUFFIX", "wework.ftn.qq.com"),
    ("DOMAIN-SUFFIX", "wxworklive.com"),
    # single hosts: Work console / docs / drive / mail / meeting
    ("DOMAIN", "vm.gtimg.cn"),
    ("DOMAIN", "js.aq.qq.com"),
    ("DOMAIN", "wx.mail.qq.com"),
    ("DOMAIN", "rescdn.qqmail.com"),
    ("DOMAIN", "docs.idqqimg.com"),
    ("DOMAIN", "pub.idqqimg.com"),
    ("DOMAIN", "docs.gtimg.com"),
    ("DOMAIN", "stdl.qq.com"),
    ("DOMAIN", "s.url.cn"),
    ("DOMAIN", "merge.report.url.cn"),
    ("DOMAIN", "tpstelemetry.tencent.com"),
    ("DOMAIN", "wedoc-import-export-1258344707.cos.ap-guangzhou.myqcloud.com"),
    ("DOMAIN", "wecom-addon.tencentsuite.com"),
    ("DOMAIN", "meeting.tencent.com"),
    ("DOMAIN", "sngapm.qq.com"),
    ("DOMAIN", "wx.api.wemeet.tencent.com"),
    ("DOMAIN", "wemeet-data-center-1258344699.cos.ap-guangzhou.myqcloud.com"),
    ("DOMAIN", "cloud.tim.qq.com"),
    ("DOMAIN", "long.open.wecall.qq.com"),
    ("DOMAIN", "short.open.wecall.qq.com"),
    ("DOMAIN", "tencent-doc.cdn-go.cn"),
    ("DOMAIN", "cdn-go.cn"),
    ("DOMAIN", "alloyteam-cdn.cdn-go.cn"),
    ("DOMAIN", "alloyreport.cdn-go.cn"),
    # HTTPDNS endpoints (section 3 of the official list)
    ("IP-CIDR", "182.254.118.119/32"),
    ("IP-CIDR", "182.254.116.117/32"),
]


def load_wechat_work_voip():
    """VOIP voice/video data-plane /20 ranges for WeChat Work, read from
    the committed wechat-work-voip.txt (137 networks, section 17 of
    Tencent's official list, read 2026-12-22)."""
    p = os.path.join(BASE, "wechat-work-voip.txt")
    nets = []
    with open(p, encoding="utf-8") as f:
        for raw in f:
            t = raw.strip()
            if not t or t.startswith("#"):
                continue
            nets.append(t)
    if not nets:
        raise SystemExit("wechat-work-voip.txt parsed zero ranges")
    return nets


def load_geonotcn_extra(geoip, tail_nets):
    """Extra geolocation-!cn entries from three maintained proxy lists,
    fetched fresh on each build and unioned with DLC geolocation-!cn:
    ACL4SSR/ACL4SSR (Clash ProxyLite.list and ProxyGFWlist.list) and
    dler-io/Rules (Clash Provider Proxy.yaml). Domains join the DLC base
    before the minus-sets-1-12 subtraction, so the same convention
    applies to them; IPs go through the service-tail discipline (minus
    geoip CN/PRIVATE, minus every IP range carried by lan and sets 1-12,
    minus the official service tail itself) and are normalised to no
    `no-resolve`, matching the tail — verify() rejects any no-resolve
    line. A fetch failure aborts the build rather than emitting a
    silently thinner set. Requires FINAL['lan'] and FINAL[sets 1-12]
    to be registered."""
    def fetch(url):
        with urllib.request.urlopen(url, timeout=30) as r:
            return r.read().decode("utf-8").splitlines()

    def parse(lines):
        doms, nets, others = [], [], []
        for raw in lines:
            t = raw.strip()
            if not t or t.startswith("#") or t.startswith("payload"):
                continue
            if t.startswith("- "):
                t = t[2:].strip()
            # Logical combinators carry a nested expression that
            # comma-splitting would mangle; keep it whole.
            if t.startswith(("AND,", "OR,", "NOT,")):
                typ, _, val = t.partition(",")
                if val:
                    others.append(Line(typ, val, ""))
                continue
            parts = [p.strip() for p in t.split(",")]
            if len(parts) < 2:
                continue
            kind, value = parts[0], parts[1]
            if kind in ("DOMAIN-SUFFIX", "DOMAIN", "DOMAIN-KEYWORD",
                        "DOMAIN-WILDCARD", "DOMAIN-SET"):
                # DNS is case-insensitive and every other source in
                # this build is lowercase; verify() rejects uppercase.
                doms.append(Line(kind, value.lower(),
                                 ",".join(parts[2:])))
            elif kind in ("IP-CIDR", "IP-CIDR6"):
                try:
                    nets.append(ipaddress.ip_network(value, strict=False))
                except ValueError:
                    ANOMALIES.append(f"unparsable IP range in proxy extra: {raw}")
            elif kind in SURGE_TYPES:
                # Any other Surge-official type is carried as-is.
                others.append(Line(kind, value, ",".join(parts[2:])))
            else:
                ANOMALIES.append(f"unknown rule type in proxy extra: {raw}")
        return doms, nets, others

    srcs = {
        "ACL4SSR ProxyLite (ACL4SSR/ACL4SSR Clash/ProxyLite.list)":
            fetch("https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ProxyLite.list"),
        "ACL4SSR ProxyGFWlist (ACL4SSR/ACL4SSR Clash/ProxyGFWlist.list)":
            fetch("https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ProxyGFWlist.list"),
        "dler-io Proxy (dler-io/Rules Clash/Provider/Proxy.yaml)":
            fetch("https://raw.githubusercontent.com/dler-io/Rules/main/Clash/Provider/Proxy.yaml"),
    }
    stages, dom_lines, ip_lines, other_lines = {}, [], [], []
    for label, raw_lines in srcs.items():
        doms, nets, others = parse(raw_lines)
        extra_ips, r, s1, s2 = _apply_ip_discipline(nets, geoip, tail_nets)
        stages[label] = (r, s1, s2)
        dom_lines.extend(doms)
        ip_lines.extend(extra_ips)
        other_lines.extend(others)
    # collapse across sources (ProxyLite and ProxyGFWlist carry the
    # same IP ranges; without this the set would hold duplicates)
    ip_lines = [Line("IP-CIDR" if n.version == 4 else "IP-CIDR6", str(n))
                for n in _collapse([ipaddress.ip_network(ln.value)
                                    for ln in ip_lines])]
    if not dom_lines and not ip_lines and not other_lines:
        raise SystemExit("proxy extra fetch parsed zero rules")
    return dom_lines, ip_lines, stages, other_lines


# ---------------------------------------------------------------- behavior-security (set 17)
#
# A single REJECT set: behavior analysis (telemetry / data-collection /
# SDK nodes) + security IOCs (malware C&C, phishing, scam, backdoor,
# botnet, Pegasus, quarantine). NO ads (ad-blocking lists are prone to
# false positives) and NO adult content, by Chew's word (2026-12-24).
#
# Sources, all fetched fresh on each build:
#   * Aegis BehaviorDomain + 7 block lists (Thoseyearsbrian/Aegis,
#     archived 2026-12-04 — a frozen snapshot, already Surge format).
#   * ESET malware-ioc (155 families): network IOCs parsed out of each
#     family's README.adoc (Network / C&C sections only) plus the
#     domain/url/ip attributes of the MISP JSON event files.
#   * abuse.ch: URLhaus recent URLs (v1 API) + ThreatFox recent IOCs
#     (get_iocs, 7 days) + Feodo Tracker C2 IP blocklist (public CSV).
#     Needs ABUSECH_AUTH_KEY in the environment (GitHub Secret).
#   * OpenPhish public feed (300 URLs, no key).
#   * Destroylist Primary Content (HTTP content-verified phishing
#     domains, no key) — the chosen Destroylist tier, NOT Primary Live,
#     NOT full Primary, NOT Community.
#   * OTX subscribed pulses (AlienVault). Needs OTX_API_KEY in the
#     environment (GitHub Secret).
#   * FireHOL blocklist-ipsets (level1 + C2 tracker + cybercrime).
#   * MISP misp-warninglists as a false-positive filter (known-good
#     domains/IPs are stripped; see load_warninglists).
#
# A fetch failure aborts the build rather than emitting a silently
# thinner set (same rule as the other loaders). A missing API key is
# different: it is a deployment concern, so the source is skipped with
# an ANOMALIES entry and a REPORT note instead of aborting the build.

def _fetch_text(url, timeout=60):
    """Fetch a URL as text. Retries 429 / 5xx with exponential backoff
    (5s, 10s, 20s, 40s): the ESET loader alone makes ~200 requests to
    raw.githubusercontent.com, and GitHub rate-limits bursts. Other
    errors fail immediately, as before."""
    last = None
    for attempt in range(5):
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                return r.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (429, 500, 502, 503, 504) and attempt < 4:
                time.sleep(5 * (2 ** attempt))
                continue
            raise
        except urllib.error.URLError as e:
            last = e
            if attempt < 4:
                time.sleep(5 * (2 ** attempt))
                continue
            raise
    raise last


def _fetch_json(url, timeout=60):
    return json.loads(_fetch_text(url, timeout))


def _dedefang(s):
    """Lowercase + undo common IOC defanging ([.] / (.) / [dot], hxxp).
    Also normalizes Unicode dashes to '-' and strips zero-width
    characters: some sources carry a punycode domain whose '--' was
    mangled into an em-dash + zero-width space (e.g. 'update.xn—\u200b6frz82g'
    is really 'update.xn--6frz82g')."""
    s = s.strip().lower()
    # '--' is smart-converted to an em-dash (plus an optional
    # zero-width space) by some editors/copy paths, so an em-dash in
    # a domain is a mangled '--' — restore it as two hyphens. This
    # is what turns 'update.xn—\u200b6frz82g' back into the real
    # punycode 'update.xn--6frz82g'. Other dash forms are a mangled
    # single hyphen.
    s = s.replace("—", "--").replace("―", "--")
    for u in ("‐", "‑", "‒", "–", "−", "﹘", "﹣", "－"):
        s = s.replace(u, "-")
    for z in ("​", "‌", "‍", "﻿"):
        s = s.replace(z, "")
    s = s.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")
    s = re.sub(r"^hxxps?://", "http://", s)
    return s


def _clean_host_token(tok):
    """Normalize one candidate token to a bare hostname or IP string.
    Handles backtick/plus wrappers, hxxp URLs, host:port/path forms.
    Returns '' when nothing usable remains."""
    t = tok.strip().strip("`+").strip()
    if not t:
        return ""
    t = _dedefang(t)
    t = t.strip("`'\"()[]{}<>.,;")
    if "://" in t:
        try:
            host = urllib.parse.urlparse(t).hostname
        except ValueError:
            return ""
        if not host:
            return ""
        t = host
    else:
        t = t.split("/")[0].split(":")[0]
    return t.strip().rstrip(".").lower()


def _host_from_url(url):
    """Hostname (no port) from a URL string, or ''."""
    u = _dedefang(url)
    if "://" not in u:
        u = "http://" + u
    try:
        host = urllib.parse.urlparse(u).hostname
    except ValueError:
        return ""
    return (host or "").strip().rstrip(".").lower()


def _domain_or_ip(host):
    """('domain', value) / ('ip', value) / None for a bare host string.
    A genuine Unicode IDN is converted to its punycode ASCII form."""
    if not host:
        return None
    try:
        return ("ip", str(ipaddress.ip_address(host)))
    except ValueError:
        pass
    if DOMAIN_RE.match(host) and "." in host:
        return ("domain", host)
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    if DOMAIN_RE.match(ascii_host) and "." in ascii_host:
        return ("domain", ascii_host)
    return None


def _lines_for_host(host, domain_type="DOMAIN-SUFFIX"):
    """Surge lines for one host: a domain becomes domain_type, an IP
    becomes a /32 (or /128) IP-CIDR line."""
    got = _domain_or_ip(host)
    if got is None:
        return []
    kind, value = got
    if kind == "ip":
        ip = ipaddress.ip_address(value)
        return [Line("IP-CIDR" if ip.version == 4 else "IP-CIDR6",
                     f"{value}/{32 if ip.version == 4 else 128}")]
    return [Line(domain_type, value)]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("redirect refused, verify the endpoint")


def _auth_request(url, key, header, data=None, method=None):
    """Request carrying an API key as a header, redirects disabled."""
    req = urllib.request.Request(url, data=data,
                                 method=method or ("POST" if data else "GET"))
    req.add_header(header, key)
    if data:
        req.add_header("Content-Type", "application/json")
    return req


def _open_noredirect(req, timeout=60):
    return urllib.request.build_opener(_NoRedirect()).open(req, timeout=timeout)


# --- Aegis (already Surge format; strip trailing '# comment' first,
# --- because a comment may itself contain a comma) ---

AEGIS_BASE = ("https://raw.githubusercontent.com/Thoseyearsbrian/Aegis/"
              "main/rules")
AEGIS_BEHAVIOR = "BehaviorDomain"
AEGIS_BLOCKS = ["Backdoor_Block", "Botnet_Block", "Malware_IOC_Block",
                "Pegasus_Block", "Phishing_Block", "Scam_Block",
                "Quarantine_Block"]


def load_aegis(name):
    url = f"{AEGIS_BASE}/{name}.list"
    lines = []
    for raw in _fetch_text(url).splitlines():
        t = raw.split("#", 1)[0].strip()
        if not t:
            continue
        ln = parse_sukka_line(t)
        if ln is None or not ln.value:
            continue
        if ln.type in ("DOMAIN", "DOMAIN-SUFFIX"):
            # Aegis files can carry a mangled punycode domain (e.g.
            # 'update.xn—\u200b6frz82g' for InvisiMole, really
            # 'update.xn--6frz82g'); normalize the value before use.
            # No dot is required here: Aegis carries a few single-label
            # values (e.g. 'smoke') that the original pipeline kept and
            # verify accepts, so only the shape is checked.
            v = _dedefang(ln.value)
            if not DOMAIN_RE.match(v):
                # Genuine Unicode IDN: convert to punycode.
                try:
                    v = v.encode("idna").decode("ascii").lower()
                except (UnicodeError, ValueError):
                    v = ""
                if not DOMAIN_RE.match(v):
                    ANOMALIES.append(
                        f"Aegis {name}: dropped unparseable domain "
                        f"value {ln.value!r}")
                    continue
            ln = Line(ln.type, v, ln.rest)
        elif ln.type in ("DOMAIN-KEYWORD", "DOMAIN-WILDCARD"):
            ln = Line(ln.type, _dedefang(ln.value), ln.rest)
        lines.append(ln)
    if not lines:
        raise SystemExit(f"Aegis {name} fetch parsed zero rules")
    return lines


# --- ESET malware-ioc ---

def _eset_network_text(text):
    """Text of the AsciiDoc sections whose heading — or any ancestor
    heading — mentions network or C&C. Sample filenames, hashes and
    blog URLs live in other sections and must never leak in here."""
    out, buf, stack = [], [], []

    def in_scope():
        return any(("network" in h or "c&c" in h) for _lvl, h in stack)

    for ln in text.splitlines():
        m = re.match(r"^(=+)\s+(.*)$", ln)
        if m:
            if buf:
                out.append("\n".join(buf))
            buf = []
            level = len(m.group(1))
            heading = m.group(2).strip().lower()
            while stack and stack[-1][0] >= level:
                stack.pop()
            stack.append((level, heading))
            continue
        if in_scope():
            buf.append(ln)
    if buf:
        out.append("\n".join(buf))
    return "\n".join(out)


def _extract_eset_indicators(body):
    """Domains + IPs out of one Network/C&C section body: backtick
    spans, defanged-domain tokens, hxxp URLs, bare IPv4 literals.
    Every candidate is validated (DOMAIN_RE / ipaddress) before it is
    accepted, so table headers, provider names and prose drop out."""
    doms, ips = set(), set()
    candidates = re.findall(r"`([^`]+)`", body)
    candidates += re.findall(
        r"[A-Za-z0-9._\[\]()\-]+(?:\[.\][A-Za-z0-9._\[\]()\-]+)+", body)
    candidates += re.findall(r"hxxps?://[^\s`|]+", body)
    candidates += re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", body)
    for tok in candidates:
        got = _domain_or_ip(_clean_host_token(tok))
        if got is None:
            continue
        kind, value = got
        (ips if kind == "ip" else doms).add(value)
    return doms, ips


def _extract_misp_indicators(data):
    """domain / hostname / url / uri / ip-src / ip-dst / domain|ip
    attributes out of one ESET MISP JSON event file."""
    doms, ips = set(), set()
    if isinstance(data, dict) and isinstance(data.get("response"), list):
        data = data["response"][0] if data["response"] else {}
    event = data.get("Event", {}) if isinstance(data, dict) else {}
    for attr in event.get("Attribute", []) or []:
        t, v = attr.get("type"), (attr.get("value") or "").strip()
        if not t or not v:
            continue
        if t in ("domain", "hostname"):
            got = _domain_or_ip(_clean_host_token(_dedefang(v)))
            if got and got[0] == "domain":
                doms.add(got[1])
        elif t in ("url", "uri"):
            got = _domain_or_ip(_host_from_url(v))
            if got is not None:
                (ips if got[0] == "ip" else doms).add(got[1])
        elif t in ("ip-src", "ip-dst"):
            got = _domain_or_ip(_clean_host_token(v))
            if got and got[0] == "ip":
                ips.add(got[1])
        elif t == "domain|ip":
            for part in v.split("|"):
                got = _domain_or_ip(_clean_host_token(_dedefang(part)))
                if got is not None:
                    (ips if got[0] == "ip" else doms).add(got[1])
    return doms, ips


def load_eset():
    """ESET malware-ioc network IOCs. Enumerates the family README.adoc
    files via the GitHub API tree (default branch master), parses the
    Network / C&C sections of each, and adds the MISP JSON event
    attributes. Returns (lines, stats)."""
    tree = _fetch_json(
        "https://api.github.com/repos/eset/malware-ioc/git/trees/"
        "master?recursive=1")
    readmes = [t["path"] for t in tree.get("tree", [])
               if t["path"].endswith("README.adoc")
               and "/" in t["path"]]
    misp = [t["path"] for t in tree.get("tree", [])
            if "misp" in t["path"].lower()
            and t["path"].endswith(".json")]
    if not readmes:
        raise SystemExit("ESET malware-ioc tree parsed zero README.adoc")
    doms, ips = set(), set()
    n_readme = n_misp = 0
    for path in readmes:
        text = _fetch_text(
            "https://raw.githubusercontent.com/eset/malware-ioc/master/"
            + path)
        d, i = _extract_eset_indicators(_eset_network_text(text))
        doms |= d
        ips |= i
        n_readme += 1
    for path in misp:
        try:
            data = _fetch_json(
                "https://raw.githubusercontent.com/eset/malware-ioc/master/"
                + path)
        except (ValueError, urllib.error.URLError):
            ANOMALIES.append(f"ESET MISP file unparsable, skipped: {path}")
            continue
        d, i = _extract_misp_indicators(data)
        doms |= d
        ips |= i
        n_misp += 1
    lines = [Line("DOMAIN-SUFFIX", d) for d in sorted(doms)]
    for ip in sorted(ips):
        v = ipaddress.ip_address(ip)
        lines.append(Line("IP-CIDR" if v.version == 4 else "IP-CIDR6",
                          f"{ip}/{32 if v.version == 4 else 128}"))
    stats = {"readmes": n_readme, "misp_files": n_misp,
             "domains": len(doms), "ips": len(ips)}
    return lines, stats


# --- OpenPhish (public feed: one phishing URL per line) ---

def load_openphish():
    lines = []
    for raw in _fetch_text(
            "https://raw.githubusercontent.com/openphish/public_feed/main/"
            "feed.txt").splitlines():
        u = raw.strip()
        if not u:
            continue
        # URL-derived hosts are exact DOMAIN matches: the host is one
        # phishing page, and a DOMAIN-SUFFIX would also block every
        # other page that shares the host (e.g. a whole platform).
        lines.extend(_lines_for_host(_host_from_url(u),
                                     domain_type="DOMAIN"))
    if not lines:
        raise SystemExit("OpenPhish feed parsed zero hosts")
    return lines


# --- Destroylist Primary Content (HTTP content-verified phishing domains) ---

def load_destroylist_content():
    lines = []
    for raw in _fetch_text(
            "https://raw.githubusercontent.com/phishdestroy/destroylist/"
            "main/dns/content_active.txt").splitlines():
        d = raw.strip().lower()
        if d and DOMAIN_RE.match(d) and "." in d:
            lines.append(Line("DOMAIN-SUFFIX", d))
    if not lines:
        raise SystemExit("Destroylist Primary Content parsed zero domains")
    return lines


# --- abuse.ch: URLhaus recent + ThreatFox recent + Feodo blocklist ---
#
# The Auth-Key comes from the ABUSECH_AUTH_KEY environment variable
# (GitHub Secret on the daily build). Two verified API facts
# (2026-12-24): URLhaus v1 query endpoints want form-encoded POST
# bodies (JSON posts return an empty 200), and the ThreatFox API lives
# at https://threatfox-api.abuse.ch/api/v1/ (a single endpoint, the
# query in the JSON body) — not /v1/ioc/. The v2 file exports need the
# key in the URL path and are NOT used here.

ABUSECH_KEY = os.environ.get("ABUSECH_AUTH_KEY", "").strip()


def load_urlhaus_recent():
    """Most recent 1000 URLhaus malware-distribution URLs (GET
    /v1/urls/recent/). Hosts become exact DOMAIN lines (see OpenPhish
    for why not DOMAIN-SUFFIX) or /32 IP-CIDR lines."""
    if not ABUSECH_KEY:
        ANOMALIES.append("ABUSECH_AUTH_KEY not set — URLhaus skipped")
        return [], {"urls": 0, "hosts": 0}
    req = _auth_request("https://urlhaus-api.abuse.ch/v1/urls/recent/",
                        ABUSECH_KEY, "Auth-Key")
    with _open_noredirect(req) as r:
        data = json.loads(r.read().decode("utf-8"))
    if data.get("query_status") != "ok":
        raise SystemExit(f"URLhaus recent query failed: {data}")
    lines, hosts = [], set()
    for entry in data.get("urls", []) or []:
        host = (entry.get("host") or "").strip().lower()
        if not host:
            host = _host_from_url(entry.get("url", ""))
        if host:
            hosts.add(host)
            lines.extend(_lines_for_host(host, domain_type="DOMAIN"))
    return lines, {"urls": len(data.get("urls", [])), "hosts": len(hosts)}


def load_threatfox_recent(days=7):
    """ThreatFox IOCs from the last `days` days (POST get_iocs).
    ip:port -> /32, domain -> DOMAIN-SUFFIX, url -> exact DOMAIN host.
    Hashes are not expressible as Surge rules and are counted as
    skipped, not silently dropped."""
    if not ABUSECH_KEY:
        ANOMALIES.append("ABUSECH_AUTH_KEY not set — ThreatFox skipped")
        return [], {"iocs": 0, "hashes_skipped": 0}
    payload = json.dumps({"query": "get_iocs", "days": days}).encode()
    req = _auth_request("https://threatfox-api.abuse.ch/api/v1/",
                        ABUSECH_KEY, "Auth-Key", data=payload)
    with _open_noredirect(req) as r:
        data = json.loads(r.read().decode("utf-8"))
    if data.get("query_status") != "ok":
        raise SystemExit(f"ThreatFox get_iocs failed: {data}")
    lines, n_hash = [], 0
    for item in data.get("data", []) or []:
        ioc, typ = (item.get("ioc") or "").strip(), item.get("ioc_type")
        if not ioc:
            continue
        if typ == "ip:port":
            lines.extend(_lines_for_host(ioc.split(":")[0],
                                         domain_type="DOMAIN"))
        elif typ == "domain":
            got = _domain_or_ip(_clean_host_token(_dedefang(ioc)))
            if got and got[0] == "domain":
                lines.append(Line("DOMAIN-SUFFIX", got[1]))
        elif typ == "url":
            lines.extend(_lines_for_host(_host_from_url(ioc),
                                         domain_type="DOMAIN"))
        elif typ and typ.endswith("_hash"):
            n_hash += 1
        else:
            ANOMALIES.append(f"ThreatFox ioc_type unhandled, skipped: "
                             f"{typ} {ioc[:60]}")
    return lines, {"iocs": len(data.get("data", [])),
                   "hashes_skipped": n_hash}


def load_feodo():
    """Feodo Tracker Botnet C2 IP blocklist (public CSV, no key).
    Rows: "first_seen","dst_ip","dst_port","c2_status","last_online",
    "malware". All rows are kept, online or offline — blocking an
    offline C2 IP is harmless and it may come back."""
    lines = []
    text = _fetch_text(
        "https://feodotracker.abuse.ch/downloads/ipblocklist.csv")
    for row in text.splitlines():
        t = row.strip()
        if not t or t.startswith("#"):
            continue
        parts = [p.strip().strip('"') for p in t.split(",")]
        if len(parts) < 2 or not parts[0][:4].isdigit():
            continue
        got = _domain_or_ip(parts[1])
        if got and got[0] == "ip":
            lines.append(Line("IP-CIDR", f"{got[1]}/32"))
    return lines


# --- OTX subscribed pulses ---
#
# The OTX key comes from the OTX_API_KEY environment variable (GitHub
# Secret on the daily build). One call lists the subscribed pulses
# with their indicators inline.

OTX_KEY = os.environ.get("OTX_API_KEY", "").strip()


def load_otx():
    if not OTX_KEY:
        ANOMALIES.append("OTX_API_KEY not set — OTX skipped")
        return [], {"pulses": 0, "indicators": 0, "skipped": 0}
    req = _auth_request(
        "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=100",
        OTX_KEY, "X-OTX-API-KEY")
    with _open_noredirect(req) as r:
        data = json.loads(r.read().decode("utf-8"))
    lines, n_ind, n_skip = [], 0, 0
    results = data.get("results", []) or []
    for pulse in results:
        for ind in pulse.get("indicators", []) or []:
            n_ind += 1
            t, v = ind.get("type"), (ind.get("indicator") or "").strip()
            if not t or not v:
                n_skip += 1
                continue
            if t in ("domain", "hostname"):
                got = _domain_or_ip(_clean_host_token(_dedefang(v)))
                if got and got[0] == "domain":
                    lines.append(Line("DOMAIN-SUFFIX", got[1]))
                else:
                    n_skip += 1
            elif t in ("URL", "url"):
                got = _domain_or_ip(_host_from_url(v))
                if got is None:
                    n_skip += 1
                elif got[0] == "ip":
                    lines.append(Line("IP-CIDR", f"{got[1]}/32"))
                else:
                    lines.append(Line("DOMAIN", got[1]))
            elif t == "IPv4":
                got = _domain_or_ip(_clean_host_token(v))
                if got and got[0] == "ip":
                    lines.append(Line("IP-CIDR", f"{got[1]}/32"))
                else:
                    n_skip += 1
            else:
                n_skip += 1
    return lines, {"pulses": len(results), "indicators": n_ind,
                   "skipped": n_skip}


# --- FireHOL blocklist-ipsets (IP-only) ---

FIREHOL_BASE = ("https://raw.githubusercontent.com/firehol/"
                "blocklist-ipsets/master")
# level1: "maximum protection with minimum false positives" (dshield,
# feodo, fullbogons, spamhaus_drop). C2 tracker and cybercrime add
# the botnet-C2 IPs. level2/3/4, anonymous and proxies are NOT used:
# broader, higher false-positive risk, and proxy/Tor ranges are not
# threats.
FIREHOL_FILES = ["firehol_level1.netset", "c2_tracker.ipset",
                 "cybercrime.ipset"]


def load_firehol():
    """IP-CIDR lines. Any range that is not globally routable is
    dropped — level1 carries the fullbogons list, which includes
    10/8, 172.16/12, 192.168/16, 127/8 and 169.254/16; shipping those
    as REJECT would break LAN, loopback and link-local outright.
    (100.64/10 CGNAT — the Tailscale range — is dropped by the same
    test.) Returns (lines, stats)."""
    nets, raw = [], 0
    for fn in FIREHOL_FILES:
        for line in _fetch_text(f"{FIREHOL_BASE}/{fn}").splitlines():
            t = line.strip()
            if not t or t.startswith("#"):
                continue
            raw += 1
            try:
                nets.append(ipaddress.ip_network(t, strict=False))
            except ValueError:
                ANOMALIES.append(f"unparsable FireHOL range in {fn}: {t}")
    kept = [n for n in nets if n.is_global]
    dropped = len(nets) - len(kept)
    collapsed = _collapse(kept)
    lines = [Line("IP-CIDR" if n.version == 4 else "IP-CIDR6", str(n))
             for n in collapsed]
    return lines, {"raw": raw, "non_global_dropped": dropped,
                   "collapsed": len(collapsed)}


# --- MISP warninglists (false-positive filter) ---
#
# Only lists whose entries are known-good values are used, and only
# the kinds that are safe to filter against:
#   * domain lists: google / apple-domains / microsoft hostnames,
#     bank websites, CRL hostnames, Cisco top-10k domains.
#   * IP lists: Apple, Google Gmail sending IPs, CRL IPs (small,
#     genuinely known-good ranges).
# Deliberately NOT used: the cloud/CDN CIDR lists (akamai, cloudflare,
# aws, hetzner, ...) — C2 servers live on cloud VPSes, so filtering
# our IPs against them would gut the C2 coverage; and dynamic-dns —
# its provider domains would wrongly filter phishing subdomains of
# those providers. The top-1M lists (21-34 MB each) are too heavy to
# fetch per build; top-10k covers the platforms that matter.

MISP_WARN_DOMAIN_LISTS = ["cisco_top10k", "google", "apple-domains",
                          "microsoft", "bank-website", "crl-hostname"]
MISP_WARN_IP_LISTS = ["apple-ipv4", "apple-ipv6",
                      "google-gmail-sending-ips", "crl-ip"]
MISP_BASE = ("https://raw.githubusercontent.com/MISP/misp-warninglists/"
             "main/lists")


def load_warninglists():
    """(whitelisted domains, whitelisted networks). A leading '.' on a
    list entry means suffix semantics in MISP — the dot is stripped
    and the bare domain is whitelisted."""
    wl_domains, wl_nets = set(), []
    for name in MISP_WARN_DOMAIN_LISTS:
        data = _fetch_json(f"{MISP_BASE}/{name}/list.json")
        for v in data.get("list", []) or []:
            d = str(v).strip().lower().lstrip(".")
            if d and DOMAIN_RE.match(d) and "." in d:
                wl_domains.add(d)
    for name in MISP_WARN_IP_LISTS:
        data = _fetch_json(f"{MISP_BASE}/{name}/list.json")
        for v in data.get("list", []) or []:
            try:
                wl_nets.append(ipaddress.ip_network(str(v).strip(),
                                                    strict=False))
            except ValueError:
                continue
    return wl_domains, wl_nets


def apply_warninglists(lines, wl_domains, wl_nets):
    """Strip entries that would block known-good domains/IPs:
    (1) our value exactly equals a whitelisted domain;
    (2) our DOMAIN-SUFFIX is a parent suffix of a whitelisted domain
        (it would block known-good hosts underneath it);
    (3) our IP range overlaps a whitelisted network (the overlapping
        part is subtracted, the rest kept).
    Returns (kept lines, (n_exact, n_cover, n_ip))."""
    wl_parents = set()
    for d in wl_domains:
        wl_parents.update(parents_of(d))
    kept, n_exact, n_cover, n_ip = [], 0, 0, 0
    for ln in lines:
        if ln.type in ("DOMAIN", "DOMAIN-SUFFIX"):
            if ln.value in wl_domains:
                n_exact += 1
                continue
            if ln.type == "DOMAIN-SUFFIX" and ln.value in wl_parents:
                n_cover += 1
                continue
            kept.append(ln)
        elif ln.type in ("IP-CIDR", "IP-CIDR6"):
            try:
                net = ipaddress.ip_network(ln.value)
            except ValueError:
                kept.append(ln)
                continue
            rem = nets_difference([net], wl_nets)
            if not rem:
                n_ip += 1
                continue
            if len(rem) == 1 and rem[0] == net:
                kept.append(ln)
            else:
                n_ip += 1
                for n in rem:
                    kept.append(Line(ln.type, str(n)))
        else:
            kept.append(ln)
    return kept, (n_exact, n_cover, n_ip)


# --- Shared-content hosts (never block the whole host) ---
#
# Threat feeds report malicious URLs, not malicious hosts. When a URL
# lives on a shared platform (one bad file on Gist, one bad paste on
# Pastebin), the loader flattens the URL to its host and the host
# becomes a DOMAIN entry — which blocks the entire platform, every
# legitimate file on it. The MISP warninglists do not cover all of
# these (gist.githubusercontent.com slipped through on 2026-12-24 and
# broke every Gist raw file), so this hardcoded guard runs after the
# warninglists filter on every source. A subdomain of a shared host is
# NOT dropped: evil.workers.dev is one tenant and blocking it is fine;
# only the shared host itself (or a parent suffix that would cover it)
# is dropped. When a new shared host shows up in a false positive,
# add it here, not to a source list.

SHARED_HOSTS = frozenset([
    "gist.githubusercontent.com", "raw.githubusercontent.com",
    "github.com", "githubusercontent.com",
    "pastebin.com", "paste.ee", "hastebin.com", "ghostbin.com",
    "drive.google.com", "docs.google.com", "sites.google.com",
    "dropbox.com", "dl.dropboxusercontent.com",
    "storage.googleapis.com", "s3.amazonaws.com",
    "cdn.discordapp.com", "media.discordapp.net",
    "telegra.ph", "firebaseapp.com", "web.app",
    "workers.dev", "pages.dev", "vercel.app", "netlify.app",
])


def apply_shared_hosts(lines):
    """Drop DOMAIN / DOMAIN-SUFFIX entries that would block a shared
    host: a DOMAIN exactly equal to a shared host, or a DOMAIN-SUFFIX
    that is the shared host itself or a parent of it. Returns
    (kept lines, (n_domain, n_suffix))."""
    shared_parents = set()
    for h in SHARED_HOSTS:
        shared_parents.update(parents_of(h))
    kept, n_domain, n_suffix = [], 0, 0
    for ln in lines:
        if ln.type == "DOMAIN" and ln.value in SHARED_HOSTS:
            n_domain += 1
            continue
        if ln.type == "DOMAIN-SUFFIX" and ln.value in shared_parents:
            n_suffix += 1
            continue
        kept.append(ln)
    return kept, (n_domain, n_suffix)


def build_behavior_security():
    """Fetch every source, union, filter, dedupe. Returns the final
    lines; stage counts land in REPORT['behavior_security']."""
    stages = {}

    aegis_lines = []
    for name in [AEGIS_BEHAVIOR] + AEGIS_BLOCKS:
        ls = load_aegis(name)
        stages[f"Aegis {name}"] = len(ls)
        aegis_lines.extend(ls)

    eset_lines, eset_stats = load_eset()
    stages["ESET malware-ioc"] = (f"{len(eset_lines)} "
                                  f"({eset_stats['readmes']} READMEs + "
                                  f"{eset_stats['misp_files']} MISP files; "
                                  f"{eset_stats['domains']} domains, "
                                  f"{eset_stats['ips']} IPs)")

    openphish = load_openphish()
    stages["OpenPhish"] = len(openphish)

    destroylist = load_destroylist_content()
    stages["Destroylist Primary Content"] = len(destroylist)

    urlhaus, urlhaus_stats = load_urlhaus_recent()
    stages["URLhaus recent"] = (f"{len(urlhaus)} "
                                f"({urlhaus_stats['urls']} URLs, "
                                f"{urlhaus_stats['hosts']} hosts)")

    threatfox, tf_stats = load_threatfox_recent()
    stages["ThreatFox (7d)"] = (f"{len(threatfox)} "
                               f"({tf_stats['iocs']} IOCs, "
                               f"{tf_stats['hashes_skipped']} hashes skipped)")

    feodo = load_feodo()
    stages["Feodo ipblocklist"] = len(feodo)

    firehol, fh_stats = load_firehol()
    stages["FireHOL"] = (f"{len(firehol)} "
                        f"(raw {fh_stats['raw']}, non-global dropped "
                        f"{fh_stats['non_global_dropped']}, collapsed "
                        f"{fh_stats['collapsed']})")

    otx, otx_stats = load_otx()
    stages["OTX subscribed pulses"] = (f"{len(otx)} "
                                      f"({otx_stats['pulses']} pulses, "
                                      f"{otx_stats['indicators']} indicators, "
                                      f"{otx_stats['skipped']} skipped)")

    all_lines = (aegis_lines + eset_lines + openphish + destroylist
                 + urlhaus + threatfox + feodo + firehol + otx)
    stages["union (before filter)"] = len(all_lines)

    wl_domains, wl_nets = load_warninglists()
    stages["warninglists"] = (f"{len(wl_domains)} domains, "
                             f"{len(wl_nets)} networks")
    # Attribute the exact-match drops to their source, so the filter
    # stays auditable instead of a single opaque number.
    per_source = {"Aegis": aegis_lines, "ESET": eset_lines,
                  "OpenPhish": openphish, "Destroylist": destroylist,
                  "URLhaus": urlhaus, "ThreatFox": threatfox,
                  "Feodo": feodo, "FireHOL": firehol, "OTX": otx}
    for label, ls in per_source.items():
        n = sum(1 for ln in ls
                if ln.type in ("DOMAIN", "DOMAIN-SUFFIX")
                and ln.value in wl_domains)
        if n:
            stages[f"warninglists exact-match in {label}"] = n
    filtered, (n_exact, n_cover, n_ip) = apply_warninglists(
        all_lines, wl_domains, wl_nets)
    stages["warninglists filtered"] = (f"exact {n_exact}, suffix-covers "
                                      f"{n_cover}, ip-overlap {n_ip}")
    stages["after filter"] = len(filtered)

    # Shared-host guard: one bad URL on a shared platform must not
    # block the whole platform (2026-12-24: ThreatFox listed one
    # Phantom Stealer payload on gist.githubusercontent.com and the
    # host became DOMAIN,gist.githubusercontent.com, breaking every
    # Gist raw file). Applied to every source, after the warninglists.
    filtered, (n_sh_domain, n_sh_suffix) = apply_shared_hosts(filtered)
    stages["shared hosts dropped"] = (f"domain {n_sh_domain}, "
                                      f"suffix {n_sh_suffix}")
    stages["after shared-hosts guard"] = len(filtered)

    # Drop non-global IPs from ANY source (ESET/ThreatFox can carry a
    # private C2 address such as 192.168.0.53/32 from a malware config;
    # a private/reserved range can never be a real external threat, and
    # shipping it would only risk confusion with LAN/loopback/CGNAT).
    # FireHOL already filters its own, this is the backstop for the rest.
    kept, n_nonglobal = [], 0
    for ln in filtered:
        if ln.type in ("IP-CIDR", "IP-CIDR6"):
            if not ipaddress.ip_network(ln.value).is_global:
                n_nonglobal += 1
                continue
        kept.append(ln)
    stages["non-global IPs dropped"] = n_nonglobal
    filtered = kept

    # IP dedup: collapse overlapping/adjacent ranges (a covered /32
    # inside a larger range disappears; adjacent /25s merge).
    ip_lines = [ln for ln in filtered
                if ln.type in ("IP-CIDR", "IP-CIDR6")]
    dom_lines = [ln for ln in filtered
                 if ln.type not in ("IP-CIDR", "IP-CIDR6")]
    collapsed_nets = _collapse([ipaddress.ip_network(ln.value)
                                for ln in ip_lines])
    ip_collapsed = [Line("IP-CIDR" if n.version == 4 else "IP-CIDR6",
                         str(n)) for n in collapsed_nets]
    stages["ip collapse"] = f"{len(ip_lines)} -> {len(ip_collapsed)}"

    final = cleanup(dom_lines + ip_collapsed)
    stages["final (after cleanup)"] = len(final)
    REPORT["behavior_security"] = stages
    return final


def build_sets(geoip):
    # 16: lan = DLC private + geoip PRIVATE. Built first (registration
    # order in FINAL is irrelevant to the output) because the IP tails
    # of ai-!cn and geolocation-!cn subtract lan's IP ranges.
    lines16, losses16, conv16 = convert_entries(expand("private"))
    lines16 = lines16 + cidr_lines(geoip.get("PRIVATE", []))
    # SynlenceRule Lan's single URL-REGEX (single-label-host pattern
    # ^https?://[a-z]([a-z0-9-]{0,61}...) fails to compile in Surge iOS
    # 2026-12-22 (NSRegularExpression warning, rule never matches), so
    # URL-REGEX is dropped from this overlay only. The rule matched only
    # bare single-label hostnames over plain HTTP; LAN routing for IPs
    # and domains is unaffected.
    syn_lan = [ln for ln in load_synlence("Lan") if ln.type != "URL-REGEX"]
    lines16 = lines16 + syn_lan
    reg("lan", cleanup(lines16),
        "v2fly/domain-list-community data/private (MIT); "
        "IP tail: Loyalsoldier/v2ray-rules-dat geoip.dat category PRIVATE (CC BY-SA 4.0); "
        "union SynlenceLab/SynlenceRule Rules/Surge/Lan/Lan.list (fetched per build; "
        "URL-REGEX dropped — its single-label-host pattern fails to compile "
        "in Surge iOS, 2026-12-22)",
        losses16, conv16)

    # 1: crypto = DLC category-cryptocurrency union maintained aggregators
    lines, losses, conv = convert_entries(expand("category-cryptocurrency"))
    syn_crypto = load_synlence("Crypto")
    reg("crypto", cleanup(lines + load_crypto_extra() + syn_crypto),
        "v2fly/domain-list-community data/category-cryptocurrency (MIT); "
        "union dler-io/Rules Surge Crypto.list and "
        "QuixoticHeart/rule-set crypto.json (fetched per build); "
        "union SynlenceLab/SynlenceRule Rules/Surge/Crypto/Crypto.list "
        "(fetched per build)",
        losses, conv)

    # 2: simple DLC categories
    for name, cat in (("tiktok", "tiktok"),):
        lines, losses, conv = convert_entries(expand(cat))
        lines = lines + load_synlence("TikTok")
        reg(name, cleanup(lines),
            f"v2fly/domain-list-community data/{cat} (MIT); union "
            "SynlenceLab/SynlenceRule Rules/Surge/TikTok/TikTok.list "
            "(fetched per build)", losses, conv)

    # 4: Sukka cdn (domainset + non_ip)
    reg("cdn", cleanup(load_sukka_domainset("domainset_cdn.conf")
                       + load_sukka("non_ip_cdn.conf")
                       + load_synlence("Cdn")),
        "Sukka ruleset.skk.moe List/domainset/cdn.conf + List/non_ip/cdn.conf (AGPL-3.0); "
        "union SynlenceLab/SynlenceRule Rules/Surge/Cdn/Cdn.list (fetched per build)")

    # 5: AI !cn domains + OpenAI ChatGPT Voice IP tail
    lines, losses, conv = convert_entries(expand("category-ai-!cn"))
    ai_tail, ai_stages = build_ai_tail(geoip)
    REPORT["ai_ips"] = ai_stages
    syn_ai = load_synlence("AI")
    # SynlenceRule AI's IP lines go through the same discipline as the
    # tail (minus geoip CN/PRIVATE and the lan IP ranges); its IP-ASN
    # line is carried as-is (it is not an IP-CIDR, so it lands in
    # syn_ai_rest below and is kept).
    ai_ip_nets = []
    for ln in syn_ai:
        if ln.type in ("IP-CIDR", "IP-CIDR6"):
            try:
                ai_ip_nets.append(ipaddress.ip_network(ln.value, strict=False))
            except ValueError:
                ANOMALIES.append(f"unparsable IP range in SynlenceRule AI: {ln.raw}")
    cn_priv = geoip_networks(geoip, "CN") + geoip_networks(geoip, "PRIVATE")
    lan_nets = [ipaddress.ip_network(ln.value) for ln in FINAL["lan"]
                if ln.type in ("IP-CIDR", "IP-CIDR6")]
    ai_ip_kept = _collapse(nets_difference(
        _collapse(nets_difference(_collapse(ai_ip_nets), cn_priv)), lan_nets))
    syn_ai_ips = [Line("IP-CIDR" if n.version == 4 else "IP-CIDR6", str(n))
                  for n in ai_ip_kept]
    syn_ai_rest = [ln for ln in syn_ai
                   if ln.type not in ("IP-CIDR", "IP-CIDR6")]
    REPORT["notes"].append(
        f"SynlenceRule AI: {len(ai_ip_nets)} IP ranges -> "
        f"{len(syn_ai_ips)} after minus geoip CN/PRIVATE and lan")
    lines = lines + ai_tail + syn_ai_rest + syn_ai_ips
    reg("ai-!cn", cleanup(lines),
        "v2fly/domain-list-community data/category-ai-!cn (MIT); "
        "IP tail: OpenAI ChatGPT Voice list (openai.com/chatgpt-voice.json) "
        "and Anthropic (Claude), AS399358 announced prefixes, "
        "minus geoip CN/PRIVATE and the lan IP ranges; "
        "union SynlenceLab/SynlenceRule Rules/Surge/AI/AI.list "
        "(fetched per build; IP lines minus geoip CN/PRIVATE and lan "
        "like the tail)", losses, conv)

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
    lines8, losses8, conv8 = convert_entries(cn_entries)
    lines8 = cleanup(lines8)
    reg("apple-cn", lines8,
        "v2fly/domain-list-community data/apple, @cn attribute subset (MIT)",
        losses8, conv8)
    REPORT["notes"].append(
        f"apple-cn: affiliation entries found: {len(aff)}; @cn-subset entries: {len(cn_entries)}")

    # 7: apple minus apple-cn
    lines7, losses7, conv7 = convert_entries(apple_all)
    lines7 = lines7 + load_synlence("Apple")
    lines7, rm = subtract(lines7, lines8)
    REPORT["removed"]["apple (minus apple-cn)"] = rm
    reg("apple", cleanup(lines7),
        "v2fly/domain-list-community data/apple (MIT), minus apple-cn; "
        "union SynlenceLab/SynlenceRule Rules/Surge/Apple/Apple.list "
        "(fetched per build, added before the apple-cn subtraction)",
        losses7, conv7)

    # 9: Sukka microsoft_cdn verbatim
    reg("microsoft-cdn", cleanup(load_sukka("non_ip_microsoft_cdn.conf")),
        "Sukka ruleset.skk.moe List/non_ip/microsoft_cdn.conf (AGPL-3.0)")

    # 10: microsoft @cn subset; 11: microsoft minus that subset
    ms_all = expand("microsoft")
    lines10, losses10, conv10 = convert_entries(attr_subset(ms_all, "cn"))
    lines10 = cleanup(lines10)
    reg("microsoft-cn", lines10,
        "v2fly/domain-list-community data/microsoft, @cn attribute subset (MIT)",
        losses10, conv10)
    lines11, losses11, conv11 = convert_entries(ms_all)
    lines11 = lines11 + load_synlence("Microsoft")
    lines11, rm = subtract(lines11, lines10)
    REPORT["removed"]["microsoft (minus microsoft-cn)"] = rm
    reg("microsoft", cleanup(lines11),
        "v2fly/domain-list-community data/microsoft (MIT), minus microsoft-cn; "
        "union SynlenceLab/SynlenceRule Rules/Surge/Microsoft/Microsoft.list "
        "(fetched per build, added before the microsoft-cn subtraction)",
        losses11, conv11)

    # 12: Sukka download (domainset + non_ip)
    # SynlenceRule Download's two unanchored URL-REGEX patterns evaluate in
    # ~400-500 ms in Surge iOS (NSRegularExpression warnings 2026-12-22):
    # the BT/tracker pattern and the 7-option 360 pattern — both unanchored
    # (.+.)? / (.+.|^) prefixes plus a long alternation, quadratic
    # backtracking on long URLs. Drop exactly these two (matched by
    # distinctive substrings, robust to minor upstream edits); the third
    # unanchored pattern (360/so, 0.47 ms at 800 chars) is kept for
    # observation at Chew's word (2026-12-22).
    syn_download = [ln for ln in load_synlence("Download")
                    if not (ln.type == "URL-REGEX"
                            and ("announce.php?passkey=" in ln.value
                                 or "360totalsecurity" in ln.value))]
    reg("download", cleanup(load_sukka_domainset("domainset_download.conf")
                            + load_sukka("non_ip_download.conf")
                            + syn_download),
        "Sukka ruleset.skk.moe List/domainset/download.conf + List/non_ip/download.conf (AGPL-3.0); "
        "union SynlenceLab/SynlenceRule Rules/Surge/Download/Download.list (fetched per build; "
        "2 slow URL-REGEX dropped — BT/tracker and 360 patterns, Surge iOS slow-eval warnings 2026-12-22)")

    # 13: Sukka stream (non_ip + ip), minus anything under tiktok's domains
    stream = load_sukka("non_ip_stream.conf") + load_sukka("ip_stream.conf") \
        + load_synlence("GlobalMedia")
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
        "minus TikTok domains; union SynlenceLab/SynlenceRule "
        "Rules/Surge/GlobalMedia/GlobalMedia.list (fetched per build)")

    # 14: wechat = SynlenceRule WeChat (personal WeChat) + hand-added
    # WeChat Work entries from Tencent's official list. Placed above
    # both geolocation aggregates; its entries are subtracted from
    # both by the union below, like sets 1-12.
    syn_wechat = load_synlence("WeChat")
    work_lines = [Line(t, v) for t, v in WECHAT_WORK_DOMAINS]
    work_lines += [Line("IP-CIDR", n) for n in load_wechat_work_voip()]
    reg("wechat", cleanup(syn_wechat + work_lines),
        "SynlenceLab/SynlenceRule Rules/Surge/WeChat/WeChat.list "
        "(fetched per build; IP-ASN 132203 carried — Surge supports "
        "IP-ASN natively); plus hand-added WeChat Work "
        "(企业微信) entries from Tencent's official domain/IP list "
        "(res.mail.qq.com/zh_CN/wework_ip/latest.html, read 2026-12-22): "
        "wxwork.qq.com, wework.ftn.qq.com, wxworklive.com suffixes, "
        "single hosts, HTTPDNS /32s and the VOIP data-plane /20 ranges")

    # union of domain entries of the service sets (for subtraction
    # from the two geolocation aggregates below)
    order13 = ["crypto", "tiktok", "cdn", "ai-!cn", "apple-cdn",
               "apple", "apple-cn", "microsoft-cdn", "microsoft-cn",
               "microsoft", "download", "streaming", "wechat"]
    union13 = [ln for n in order13 for ln in FINAL[n]
               if ln.type.startswith("DOMAIN") or ln.type == "URL-REGEX"]

    # 15: geolocation-!cn minus the service sets, plus an IP tail of
    # officially published service ranges (themselves minus geoip
    # CN/PRIVATE and minus the lan/streaming/ai-!cn IP ranges), plus
    # the ACL4SSR/dler-io proxy lists and SynlenceRule Global: their
    # domains join the DLC base before the same minus-service-sets
    # subtraction, and their IPs go through the same tail discipline
    # as the service ranges.
    lines14, losses14, conv14 = convert_entries(expand("geolocation-!cn"))
    tail14, stages14 = build_service_tail(geoip)
    REPORT["service_ips"] = stages14
    tail14_nets = [ipaddress.ip_network(ln.value) for ln in tail14
                   if ln.type in ("IP-CIDR", "IP-CIDR6")]
    extra_domains, extra_ips, extra_stages, extra_other = \
        load_geonotcn_extra(geoip, tail14_nets)
    REPORT["geonotcn_extra"] = extra_stages
    # SynlenceRule Global: domains join the DLC base before the
    # minus-service-sets subtraction; IPs go through the same tail
    # discipline as the proxy lists. USER-AGENT / PROCESS-NAME lines
    # are kept only where no service set already carries them (2026-12-22:
    # 7 lines); the rest are identical to service-set entries and would
    # trip the disjointness check.
    syn_global = load_synlence("Global")
    g_doms = [ln for ln in syn_global
              if ln.type in ("DOMAIN-SUFFIX", "DOMAIN", "DOMAIN-KEYWORD",
                            "DOMAIN-WILDCARD", "URL-REGEX")]
    g_nets = []
    for ln in syn_global:
        if ln.type in ("IP-CIDR", "IP-CIDR6"):
            try:
                g_nets.append(ipaddress.ip_network(ln.value, strict=False))
            except ValueError:
                ANOMALIES.append(f"unparsable IP range in SynlenceRule Global: {ln.raw}")
    g_ips, g_raw, g_s1, g_s2 = _apply_ip_discipline(g_nets, geoip, tail14_nets)
    REPORT["notes"].append(
        f"SynlenceRule Global: {g_raw} IP ranges raw -> {g_s1} after "
        f"minus geoip CN/PRIVATE -> {g_s2} after minus service sets + tail")
    # Keep only the USER-AGENT / PROCESS-NAME lines no service set
    # already carries (2026-12-22: 7 lines — Duolingo*, PayPal*, Roam*,
    # TwDramas, WhatsApp*, battleroyale*, hearthstone*). The other 40
    # are identical to service-set entries and would trip the
    # disjointness check, so they stay dropped.
    svc_ua = {(ln.type, ln.value) for n in order13 for ln in FINAL[n]
              if ln.type in ("USER-AGENT", "PROCESS-NAME")}
    g_ua = [ln for ln in syn_global
            if ln.type in ("USER-AGENT", "PROCESS-NAME")
            and (ln.type, ln.value) not in svc_ua]
    dropped_ua = (sum(1 for ln in syn_global
                      if ln.type in ("USER-AGENT", "PROCESS-NAME"))
                  - len(g_ua))
    REPORT["notes"].append(
        f"SynlenceRule Global: kept {len(g_ua)} USER-AGENT / "
        f"PROCESS-NAME lines no service set carries; dropped "
        f"{dropped_ua} identical to service-set entries")
    # IP-ASN lines are carried as-is (Surge resolves the ASN at runtime;
    # they cannot go through the CIDR discipline). None in Global today,
    # but a future one must not be silently dropped by the split below.
    g_asn = [ln for ln in syn_global if ln.type == "IP-ASN"]
    # Catch-all: any other Surge-official type Global may carry in the
    # future (DOMAIN-SET, GEOIP, DEST-PORT, AND/OR/NOT, ...) is carried
    # as-is, so no type is ever silently dropped by this split.
    _g_known = {"DOMAIN-SUFFIX", "DOMAIN", "DOMAIN-KEYWORD",
                "DOMAIN-WILDCARD", "URL-REGEX", "IP-CIDR", "IP-CIDR6",
                "USER-AGENT", "PROCESS-NAME", "IP-ASN"}
    g_other = [ln for ln in syn_global if ln.type not in _g_known]
    lines14 = lines14 + extra_domains + g_doms
    lines14, rm = subtract(lines14, union13)
    REPORT["removed"]["geolocation-!cn (minus service sets)"] = rm
    lines14 = lines14 + tail14 + extra_ips + g_ips + g_ua + g_asn + extra_other + g_other
    reg("geolocation-!cn", cleanup(lines14),
        "v2fly/domain-list-community data/geolocation-!cn (MIT), minus the service sets; "
        "plus ACL4SSR/ACL4SSR Clash ProxyLite.list + ProxyGFWlist.list and "
        "dler-io/Rules Clash Provider Proxy.yaml (fetched per build; domains "
        "minus the service sets like the DLC base; IPs minus geoip CN/PRIVATE and "
        "the IP ranges of lan and the service sets and the service tail); "
        "plus SynlenceLab/SynlenceRule Rules/Surge/Global/Global.list "
        "(fetched per build; domains minus the service sets like the DLC "
        "base; IPs under the same tail discipline; USER-AGENT/PROCESS-NAME "
        "kept only where no service set carries them); "
        "IP tail: official service ranges (" +
        "; ".join(sorted(stages14)) +
        "), each minus geoip CN/PRIVATE and the lan/streaming/ai-!cn IP ranges",
        losses14, conv14)

    # 16: geolocation-cn minus the service sets, plus geoip CN tail.
    # The CN tail is disciplined against every IP range the service
    # sets carry (wechat and streaming now hold CN ranges — Tencent
    # RTC /20s and GlobalMedia's media IPs), so the tail keeps only
    # the CN space no service set claims.
    lines15, losses15, conv15 = convert_entries(expand("geolocation-cn"))
    syn_china = load_synlence("China")
    c_doms = [ln for ln in syn_china
              if ln.type in ("DOMAIN-SUFFIX", "DOMAIN", "DOMAIN-KEYWORD",
                            "DOMAIN-WILDCARD", "URL-REGEX")]
    c_nets = []
    for ln in syn_china:
        if ln.type in ("IP-CIDR", "IP-CIDR6"):
            try:
                c_nets.append(ipaddress.ip_network(ln.value, strict=False))
            except ValueError:
                ANOMALIES.append(f"unparsable IP range in SynlenceRule China: {ln.raw}")
    # USER-AGENT / PROCESS-NAME: keep only the lines no other set
    # already carries (2026-12-22: 27 lines). The other 4 are
    # identical to entries elsewhere (MicroMessenger* and WeChat* in
    # wechat, Microsoft* in microsoft, hearthstone* in geolocation-!cn)
    # and would trip the disjointness check, so they stay dropped.
    other_ua = {(ln.type, ln.value)
                for n in order13 + ["geolocation-!cn"] for ln in FINAL[n]
                if ln.type in ("USER-AGENT", "PROCESS-NAME")}
    c_ua = [ln for ln in syn_china
            if ln.type in ("USER-AGENT", "PROCESS-NAME")
            and (ln.type, ln.value) not in other_ua]
    dropped_ua = (sum(1 for ln in syn_china
                      if ln.type in ("USER-AGENT", "PROCESS-NAME"))
                  - len(c_ua))
    REPORT["notes"].append(
        f"SynlenceRule China: kept {len(c_ua)} USER-AGENT / "
        f"PROCESS-NAME lines no other set carries; dropped "
        f"{dropped_ua} identical to other sets' entries")
    # IP-ASN lines are carried as-is (see Global above). None in China today.
    c_asn = [ln for ln in syn_china if ln.type == "IP-ASN"]
    # Catch-all: any other Surge-official type China may carry in the
    # future is carried as-is (see Global above).
    _c_known = {"DOMAIN-SUFFIX", "DOMAIN", "DOMAIN-KEYWORD",
                "DOMAIN-WILDCARD", "URL-REGEX", "IP-CIDR", "IP-CIDR6",
                "USER-AGENT", "PROCESS-NAME", "IP-ASN"}
    c_other = [ln for ln in syn_china if ln.type not in _c_known]
    lines15 = lines15 + c_doms
    lines15, rm = subtract(lines15, union13)
    REPORT["removed"]["geolocation-cn (minus service sets)"] = rm
    cn_nets = geoip_networks(geoip, "CN")
    above_ips = [ipaddress.ip_network(ln.value)
                 for n in order13 for ln in FINAL[n]
                 if ln.type in ("IP-CIDR", "IP-CIDR6")]
    cn_tail = _collapse(nets_difference(_collapse(cn_nets), above_ips))
    # SynlenceRule China's own IP lines: keep only the part outside
    # the geoip CN tail, outside the service sets' ranges, and outside
    # geolocation-!cn (built just above — China and Global both carry
    # Tencent ranges that geoip.dat only partly classifies as CN, so
    # the same leftover fragment can survive in both; an IP is never
    # claimed by two sets, and the earlier set wins).
    geonotcn_nets = [ipaddress.ip_network(ln.value)
                     for ln in FINAL["geolocation-!cn"]
                     if ln.type in ("IP-CIDR", "IP-CIDR6")]
    c_kept = _collapse(nets_difference(
        _collapse(nets_difference(
            _collapse(nets_difference(_collapse(c_nets), cn_nets)),
            above_ips)),
        geonotcn_nets))
    tail_lines = [Line("IP-CIDR" if n.version == 4 else "IP-CIDR6", str(n))
                  for n in cn_tail + c_kept]
    REPORT["notes"].append(
        f"geolocation-cn tail: geoip CN {len(cn_nets)} ranges -> "
        f"{len(cn_tail)} after minus service-set IPs; SynlenceRule China "
        f"{len(c_nets)} IP ranges -> {len(c_kept)} kept (after minus "
        "geoip CN, service-set IPs and geolocation-!cn)")
    lines15 = lines15 + tail_lines + c_ua + c_asn + c_other
    reg("geolocation-cn", cleanup(lines15),
        "v2fly/domain-list-community data/geolocation-cn (MIT), minus the service sets; "
        "plus SynlenceLab/SynlenceRule Rules/Surge/China/China.list "
        "(fetched per build; domains minus the service sets like the DLC "
        "base; IPs minus geoip CN and the service sets' ranges; "
        "USER-AGENT/PROCESS-NAME kept only where no other set carries them); "
        "IP tail: Loyalsoldier/v2ray-rules-dat geoip.dat category CN "
        "(CC BY-SA 4.0), minus the service sets' IP ranges",
        losses15, conv15)

    # 17: behavior-security — behavior analysis + security IOCs, REJECT.
    # Independent of the other 16 sets: it is NOT subtracted from the
    # geolocation aggregates and is NOT part of the service-set union,
    # because it is a different policy (REJECT) evaluated first, not a
    # routing set. Overlap with the other sets is expected and harmless
    # (first match wins: the REJECT fires before any routing rule).
    reg("behavior-security", build_behavior_security(),
        "behavior analysis: Thoseyearsbrian/Aegis BehaviorDomain.list "
        "(archived 2026-12-04, frozen snapshot); security: Aegis 7 block "
        "lists (Backdoor_Block, Botnet_Block, Malware_IOC_Block, "
        "Pegasus_Block, Phishing_Block, Scam_Block, Quarantine_Block) + "
        "ESET malware-ioc network IOCs (README.adoc Network/C&C sections "
        "and MISP JSON attributes) + abuse.ch URLhaus recent URLs and "
        "ThreatFox recent IOCs (7d, needs ABUSECH_AUTH_KEY) + Feodo "
        "Tracker C2 IP blocklist + OpenPhish public feed + Destroylist "
        "Primary Content (HTTP content-verified phishing domains) + OTX "
        "subscribed pulses (needs OTX_API_KEY) + FireHOL level1 / C2 "
        "tracker / cybercrime IP blocklists; false-positive filter: MISP "
        "misp-warninglists (known-good domains/IPs stripped). NO ads, NO "
        "adult content, by Chew's word (2026-12-24)")

# ---------------------------------------------------------------- output

DISPLAY_ORDER = ["lan", "crypto", "tiktok", "cdn", "ai-!cn",
                 "apple-cn", "apple-cdn", "apple", "microsoft-cdn",
                 "microsoft-cn", "microsoft", "download", "streaming",
                 "wechat", "geolocation-!cn", "geolocation-cn",
                 "behavior-security"]
FILENAMES = {n: n + ".list" for n in DISPLAY_ORDER}


def write_outputs():
    os.makedirs(DIST, exist_ok=True)
    for name in DISPLAY_ORDER:
        lines = order_lines(FINAL[name])
        FINAL[name] = lines
        counts = Counter(ln.type for ln in lines)
        cnt = ", ".join(f"{t}: {counts[t]}" for t in
                        sorted(counts, key=lambda t: GROUP_ORDER.get(t, 9)))
        converted = SETS_META[name].get("converted", [])
        script = SCRIPT_GROUPS.get(name, [])
        excluded = SCRIPT_EXCLUDED.get(name, [])
        hdr = [f"# {name} — Surge RULE-SET (personal-routing-rules)",
               f"# Sources: {SETS_META[name]['sources']}",
               f"# Built: {BUILD_DATE}",
               f"# Entries: {len(lines)} ({cnt})"]
        if converted:
            hdr.append(f"# Regexp entries converted to DOMAIN-WILDCARD: "
                       f"{len(converted)} — see LOSSES.md")
        if script:
            hdr.append(f"# Regexp entries implemented as SCRIPT rules: "
                       f"{len(script)} — see regexp-rules.js and README.md")
        if excluded:
            hdr.append(f"# Regexp entries dropped (JS RegExp incompatible): "
                       f"{len(excluded)} — see LOSSES.md")
        hdr.append("# Note: this file sets no per-rule flags; add flags such as "
                   "the resolution flag on the RULE-SET reference line if wanted.")
        with open(os.path.join(DIST, FILENAMES[name]), "w", encoding="utf-8") as f:
            f.write("\n".join(hdr) + "\n")
            for ln in lines:
                f.write(ln.raw + "\n")

    write_script_js()

    # LOSSES.md
    with open(os.path.join(DIST, "LOSSES.md"), "w", encoding="utf-8") as f:
        f.write("# Regexp entries: converted, script-implemented and dropped\n\n")
        f.write("DLC `regexp:` entries target hostnames; Surge has no "
                "host-regexp rule type (URL-REGEX matches full URLs and is "
                "not equivalent). Each entry takes the first route that "
                "preserves its meaning exactly:\n\n"
                "1. **DOMAIN-WILDCARD**, when the glob is provably equivalent "
                "to the regexp (strict grammar + sample-based proof in "
                "`build.py`);\n"
                "2. **a Surge rule script** (`regexp-rules.js`), which runs "
                "the original pattern in JavaScript RegExp against the "
                "hostname — see README.md for the profile wiring;\n"
                "3. **dropped**, when a construct is not even expressible "
                "in JavaScript RegExp; those stay listed below with the "
                "blocking construct.\n")
        all_conv = [(name, p, g) for name in DISPLAY_ORDER
                    for p, g in SETS_META[name].get("converted", [])]
        f.write(f"\n## Converted to DOMAIN-WILDCARD ({len(all_conv)})\n\n")
        if all_conv:
            for name, p, g in all_conv:
                f.write(f"- `regexp:{p}` → `DOMAIN-WILDCARD,{g}` "
                        f"(set: {name})\n")
        else:
            f.write("(none)\n")
        n_script = sum(len(v) for v in SCRIPT_GROUPS.values())
        f.write(f"\n## Implemented as SCRIPT rules (in regexp-rules.js) "
                f"({n_script})\n")
        for name in DISPLAY_ORDER:
            grp = SCRIPT_GROUPS.get(name, [])
            if not grp:
                continue
            f.write(f"\n### {name} ({len(grp)})\n\n")
            for orig, js in sorted(grp):
                note = SCRIPT_NOTES.get((name, orig))
                if note:
                    f.write(f"- `regexp:{orig}` → JS `{js}` "
                            f"(rewritten: {note})\n")
                else:
                    f.write(f"- `regexp:{orig}`\n")
        total_loss = sum(len(v) for v in SCRIPT_EXCLUDED.values())
        f.write(f"\n## Still dropped ({total_loss})\n")
        if not total_loss:
            f.write("\n(none — every remaining entry is implemented.)\n")
        for name in DISPLAY_ORDER:
            exc = SCRIPT_EXCLUDED.get(name, [])
            if not exc:
                continue
            f.write(f"\n### {name} ({len(exc)})\n\n")
            for p, construct in sorted(exc):
                f.write(f"- `regexp:{p}` — JS RegExp incompatible: "
                        f"{construct}\n")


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
        f.write("# Pairwise relationships between the 17 sets\n\n")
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

## The 17 sets

| # | File | Contents | Sources |
|---|---|---|---|
| 1 | lan.list | LAN / private-use domains + private IP ranges | DLC `private`; geoip `PRIVATE`; + SynlenceRule `Lan` |
| 2 | crypto.list | Cryptocurrency exchange / wallet / analytics domains | DLC `category-cryptocurrency` + dler-io/Rules + QuixoticHeart/rule-set + SynlenceRule `Crypto` |
| 3 | tiktok.list | TikTok domains | DLC `tiktok` + SynlenceRule `TikTok` |
| 4 | cdn.list | Static CDN domains | Sukka `cdn` (domainset + non_ip) + SynlenceRule `Cdn` |
| 5 | ai-!cn.list | Non-CN AI services + AI service IPs (ChatGPT Voice, Claude) | DLC `category-ai-!cn`; OpenAI `chatgpt-voice.json`; Anthropic AS399358; + SynlenceRule `AI` |
| 6 | apple-cn.list | Apple services specific to mainland China | DLC `apple` @cn subset |
| 7 | apple-cdn.list | Apple CDN domains | Sukka `apple_cdn` |
| 8 | apple.list | Apple services (rest of the world) | DLC `apple` minus apple-cn + SynlenceRule `Apple` |
| 9 | microsoft-cdn.list | Microsoft CDN domains | Sukka `microsoft_cdn` |
| 10 | microsoft-cn.list | Microsoft services with mainland-China presence | DLC `microsoft` @cn subset |
| 11 | microsoft.list | Microsoft services (rest) | DLC `microsoft` minus microsoft-cn + SynlenceRule `Microsoft` |
| 12 | download.list | Download services | Sukka `download` (domainset + non_ip) + SynlenceRule `Download` (2 slow URL-REGEX dropped — BT/tracker and 360 patterns, Surge iOS slow-eval warnings 2026-12-22) |
| 13 | streaming.list | Overseas streaming (incl. IPs), TikTok excluded | Sukka `stream` (non_ip + ip) + SynlenceRule `GlobalMedia` |
| 14 | wechat.list | WeChat and WeChat Work (企业微信) domains + IPs | SynlenceRule `WeChat` + Tencent official WeChat Work list |
| 15 | geolocation-!cn.list | Everything non-CN not already covered by the service sets, plus official service IP ranges and the ACL4SSR/dler-io proxy lists | DLC `geolocation-!cn` minus the service sets; ACL4SSR `ProxyLite` + `ProxyGFWlist` and dler-io `Proxy.yaml` (domains minus the service sets, IPs under the same tail discipline); + SynlenceRule `Global`; Telegram / CloudFront / Google / Fastly / Cloudflare / AS32934 service IPs |
| 16 | geolocation-cn.list | Everything CN not already covered, incl. CN IPs | DLC `geolocation-cn` minus the service sets + geoip `CN`; + SynlenceRule `China` |
| 17 | behavior-security.list | Behavior analysis (telemetry / data-collection / SDK nodes) + security IOCs (malware C&C, phishing, scam, backdoor, botnet, Pegasus, quarantine) — REJECT, evaluated first | Aegis `BehaviorDomain` + 7 block lists; ESET `malware-ioc`; abuse.ch URLhaus + ThreatFox + Feodo; OpenPhish; Destroylist `Primary Content`; OTX subscribed pulses; FireHOL level1 / C2 tracker / cybercrime; MISP warninglists as false-positive filter |

`behavior-security` is a different kind of set from the other 16: it is a
REJECT set, not a routing set. It goes **first** in `[Rule]` (see below),
so a request to a telemetry node or a malicious host is rejected before
any routing rule sees it. Overlap with the other sets is expected and
harmless — first match wins, and the REJECT fires first. It carries no
ads and no adult content by design.

Two sets carry IP tails built from officially published ranges, each
with geoip `CN` / `PRIVATE` and the ranges of every IP-carrying set
above it removed by exact CIDR difference, so an IP is never claimed
by two sets: `ai-!cn` appends OpenAI's ChatGPT Voice list and the
announced prefixes of Anthropic's AS399358, and
`geolocation-!cn` appends the service ranges of Telegram, Amazon
CloudFront, Google, Fastly, Cloudflare and Meta (AS32934 announced
prefixes — Meta publishes no list of its own; its docs point to the
ASN, and the prefixes are taken from a public BGP source), plus the
IP ranges of the ACL4SSR `ProxyLite` / `ProxyGFWlist` and dler-io
`Proxy.yaml` lists under the same discipline (geoip `CN` / `PRIVATE`
and the ranges of every IP-carrying set above it removed by exact
CIDR difference). SynlenceRule `Global`'s IP ranges join
`geolocation-!cn` under the same discipline, and the `geolocation-cn`
geoip `CN` tail is likewise disciplined against the service sets' IP
ranges (wechat and streaming carry CN ranges).

## How the sets relate (containment & overlap)

The full pairwise matrix is in [RELATIONS.md](RELATIONS.md); the design
rules behind it:

**Disjoint by construction** (the direction set difference can guarantee):

- No entry of `apple` is identical to, or covered by a DOMAIN-SUFFIX of,
  `apple-cn` — and likewise for `microsoft` vs `microsoft-cn`. The `-cn`
  set is carved out of the main set by set difference, the same
  construction Sukka uses for his Apple lists.
- No entry of `geolocation-!cn` / `geolocation-cn` is identical to, or
  covered by, any domain entry of the service sets (sets 1-12 and wechat):
  those were all subtracted.
- The IP tails of `ai-!cn` and `geolocation-!cn` overlap neither each
  other nor `lan`, `streaming` or the geoip `CN` tail inside
  `geolocation-cn`: the earlier sets' ranges were subtracted with true
  CIDR difference, splitting blocks where they partially overlapped.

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
RULE-SET,https://raw.githubusercontent.com/EthanChewCN/personal-routing-rules/main/behavior-security.list,REJECT
RULE-SET,https://raw.githubusercontent.com/EthanChewCN/personal-routing-rules/main/lan.list,<policy>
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
RULE-SET,...,wechat.list,<policy>
RULE-SET,...,geolocation-!cn.list,<policy>
RULE-SET,...,geolocation-cn.list,<policy>
```

## Regexp patterns via a rule script (regexp-rules.js)

Some DLC categories carry `regexp:` entries. Surge has no host-regexp
rule type, and almost none of these patterns are provably equivalent to
a DOMAIN-WILDCARD glob, so the pipeline ships them in
[regexp-rules.js](regexp-rules.js) instead: a Surge rule script that
tests `$request.hostname` against the original patterns in JavaScript
RegExp (the patterns are grouped by the set they belong to; the group is
selected with the script's `argument`). This is a companion to the sets,
not a 17th set — it only takes effect with the wiring below.

Add these definitions to the `[Script]` section of your profile:

```
[Script]
{script_defs}
```

Then add one SCRIPT rule per group to `[Rule]`, placed **directly above
the RULE-SET line of the corresponding set, with the same policy** as
that set:

```
{script_rules}
```

Notes:

- The script is synchronous and tiny (a linear scan of `new RegExp`
  tests over one hostname), and Surge caches its result per request
  evaluation.
- Case handling: the script lowercases the hostname before testing,
  matching how domain names are compared. (Patterns that carried a
  leading `(?i)` in DLC had it stripped and their literals lowercased at
  build time — same net effect, recorded in LOSSES.md.)
- Failure mode: if the script is missing or scripting is disabled,
  Surge treats each SCRIPT rule as **not matched** and evaluation
  continues with the later rules. Nothing breaks; the regexp coverage
  for that set is simply absent until the script is back.

## Known losses

DLC `regexp:` entries have no Surge rule-type equivalent (URL-REGEX
matches URLs, not domains). They are handled three ways, in order of
preference: the few provably equivalent to a DOMAIN-WILDCARD glob are
converted inline in their set; the rest run in JavaScript via
`regexp-rules.js` (previous section); any whose constructs JavaScript
RegExp cannot express at all stay dropped. [LOSSES.md](LOSSES.md) lists
every entry and which route it took.

## Licenses & attribution

- Domain data: [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) — MIT License.
- IP data: [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) `geoip.dat` — CC BY-SA 4.0.
- Crypto extras in `crypto`: [dler-io/Rules](https://github.com/dler-io/Rules) and [QuixoticHeart/rule-set](https://github.com/QuixoticHeart/rule-set), fetched per build and unioned with DLC.
- Sukka lists: [SukkaW/Surge](https://github.com/SukkaW/Surge) via ruleset.skk.moe — AGPL-3.0.
- ChatGPT Voice IP list in `ai-!cn`: OpenAI — https://openai.com/chatgpt-voice.json.
- Claude IP ranges in `ai-!cn`: AS399358 announced prefixes via RIPEstat — AS399358 belongs to Anthropic, PBC (the ASN Sukka's `ip/ai.conf` cites as `IP-ASN,399358`; Anthropic publishes no IP list of its own).
- Service IP ranges in `geolocation-!cn`: Telegram (https://core.telegram.org/resources/cidr.txt), Amazon CloudFront (https://ip-ranges.amazonaws.com/ip-ranges.json, `service=CLOUDFRONT` only), Google (https://www.gstatic.com/ipranges/goog.json), Fastly (https://api.fastly.com/public-ip-list), Cloudflare (https://www.cloudflare.com/ips-v4 + ips-v6) — all official published lists; Meta: AS32934 announced prefixes via RIPEstat (Meta publishes no list; its official docs point to the ASN).
- Proxy lists in `geolocation-!cn`: [ACL4SSR/ACL4SSR](https://github.com/ACL4SSR/ACL4SSR) `Clash/ProxyLite.list` + `Clash/ProxyGFWlist.list` and [dler-io/Rules](https://github.com/dler-io/Rules) `Clash/Provider/Proxy.yaml`, fetched per build and unioned with DLC — domains minus sets 1-12 like the DLC base; IPs minus geoip `CN` / `PRIVATE` and the IP ranges of `lan` and sets 1-12 and the service tail, normalised to no `no-resolve`.
- SynlenceRule lists: [SynlenceLab/SynlenceRule](https://github.com/SynlenceLab/SynlenceRule) — GPL-3.0 (its base is a fork of blackmatrix7/ios_rule_script, GPL-2.0). Fetched per build and unioned into the sets above.
- WeChat Work entries: Tencent's official domain/IP list (https://res.mail.qq.com/zh_CN/wework_ip/latest.html).
- `behavior-security` sources: [Thoseyearsbrian/Aegis](https://github.com/Thoseyearsbrian/Aegis) `BehaviorDomain` + 7 block lists (archived 2026-12-04); [ESET malware-ioc](https://github.com/eset/malware-ioc) network IOCs; [abuse.ch](https://abuse.ch/) URLhaus + ThreatFox + Feodo Tracker (free Auth-Key, sent as the `Auth-Key` header; the daily build reads it from the `ABUSECH_AUTH_KEY` GitHub Secret); [OpenPhish](https://openphish.com/) public feed; [Destroylist](https://github.com/phishdestroy/destroylist) `Primary Content` (HTTP content-verified phishing domains); [AlienVault OTX](https://otx.alienvault.com/) subscribed pulses (free API key, sent as the `X-OTX-API-KEY` header; the daily build reads it from the `OTX_API_KEY` GitHub Secret); [FireHOL blocklist-ipsets](https://github.com/firehol/blocklist-ipsets) `firehol_level1` + `c2_tracker` + `cybercrime`; false-positive filter: [MISP misp-warninglists](https://github.com/MISP/misp-warninglists). No ads, no adult content by design.
"""


def write_readme():
    defs, rules = script_wiring()
    defs_text = "\n".join(defs) if defs else "(no script groups in this build)"
    rules_text = "\n".join(
        f"{line}   # directly above the {group}.list RULE-SET line"
        for group, line in rules) or "(none)"
    text = (README_TEMPLATE.replace("{date}", BUILD_DATE)
            .replace("{script_defs}", defs_text)
            .replace("{script_rules}", rules_text))
    with open(os.path.join(DIST, "README.md"), "w", encoding="utf-8") as f:
        f.write(text)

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
            elif t == "IP-ASN":
                # Surge accepts a decimal ASN, optionally with an "AS" prefix.
                asn = v[2:] if v[:2].upper() == "AS" else v
                if not asn.isdigit() or int(asn) > 4294967295:
                    problems.append(f"{name}: bad ASN value: {ln.raw}")
            elif t == "DOMAIN-SET":
                # External domain list: a URL or a file path.
                if not v or "," in v or " " in v:
                    problems.append(f"{name}: bad DOMAIN-SET value: {ln.raw}")
            elif t == "GEOIP":
                # Country/region code, a GeoIP list name, or UNKNOWN.
                if not v or "," in v or " " in v:
                    problems.append(f"{name}: bad GEOIP value: {ln.raw}")
            elif t in ("DEST-PORT", "SRC-PORT", "IN-PORT"):
                # A single port (1-65535) or a range "80-90".
                ok = False
                if v:
                    parts = v.split("-")
                    if len(parts) in (1, 2) and all(
                            p.isdigit() and 1 <= int(p) <= 65535
                            for p in parts):
                        ok = (len(parts) == 1
                              or int(parts[0]) <= int(parts[1]))
                if not ok:
                    problems.append(f"{name}: bad port value: {ln.raw}")
            elif t == "SRC-IP":
                try:
                    ipaddress.ip_network(v, strict=False)
                except ValueError:
                    problems.append(f"{name}: bad SRC-IP value: {ln.raw}")
            elif t == "MAC-ADDRESS":
                if not re.fullmatch(r"([0-9A-Fa-f]{2}[:-]){5}"
                                    r"([0-9A-Fa-f]{2})", v):
                    problems.append(f"{name}: bad MAC address: {ln.raw}")
            elif t in ("DEVICE-NAME", "PROTOCOL", "HOSTNAME-TYPE",
                       "SUBNET", "CELLULAR-RADIO", "CELLULAR-CARRIER"):
                if not v or "," in v:
                    problems.append(f"{name}: empty value: {ln.raw}")
            elif t in ("AND", "OR", "NOT"):
                # Logical combinator: the value is a nested expression
                # carried verbatim; check it is non-empty and its
                # parentheses balance (a mangled split would break that).
                if not v or v.count("(") != v.count(")"):
                    problems.append(f"{name}: bad logical rule: {ln.raw}")
            elif t in ("USER-AGENT", "PROCESS-NAME"):
                if not v:
                    problems.append(f"{name}: empty value: {ln.raw}")
            else:
                problems.append(f"{name}: unknown rule type: {ln.raw}")
    # lan must never carry a URL-REGEX: SynlenceRule Lan's single-label-host
    # pattern fails to compile in Surge iOS (2026-12-22). The Lan overlay
    # drops URL-REGEX in build_sets; this check makes a regression fail the
    # build instead of shipping a rule Surge rejects.
    for ln in FINAL["lan"]:
        if ln.type == "URL-REGEX":
            problems.append(f"lan: URL-REGEX must not appear here: {ln.raw}")
    # download must never carry the two slow URL-REGEX patterns dropped
    # from the SynlenceRule Download overlay (BT/tracker and 360, Surge
    # iOS slow-eval warnings 2026-12-22). The filter in build_sets drops
    # them; this check makes a regression fail the build instead of
    # shipping a rule Surge flags as too slow.
    for ln in FINAL["download"]:
        if ln.type == "URL-REGEX" and ("announce.php?passkey=" in ln.value
                                       or "360totalsecurity" in ln.value):
            problems.append(f"download: slow URL-REGEX must not appear here: {ln.raw}")
    # Regexp->wildcard conversions: re-run the analyzer (which includes
    # the sample-agreement proof) and confirm the glob reached the output.
    for name in DISPLAY_ORDER:
        for pattern, glob in SETS_META[name].get("converted", []):
            g2, reason = analyze_regexp(pattern)
            if g2 != glob:
                problems.append(f"{name}: conversion recheck failed for "
                                f"{pattern!r}: {reason}")
            elif not any(ln.type == "DOMAIN-WILDCARD" and ln.value == glob
                         for ln in FINAL[name]):
                problems.append(f"{name}: converted wildcard missing from "
                                f"output: {glob}")
    # SCRIPT-scheme accounting: every wildcard-blocked pattern must be
    # routed to the JS script or recorded as JS-incompatible, and the
    # generated regexp-rules.js must embed exactly the script patterns.
    embedded = None
    js_path = os.path.join(DIST, "regexp-rules.js")
    if os.path.exists(js_path):
        with open(js_path, encoding="utf-8") as f:
            text = f.read()
        marker = "var PATTERNS = "
        pos = text.find(marker)
        if pos != -1:
            try:
                embedded, _end = json.JSONDecoder().raw_decode(
                    text[pos + len(marker):])
            except ValueError:
                embedded = None
    if embedded is None:
        problems.append("regexp-rules.js missing or PATTERNS not parseable")
    else:
        for name in DISPLAY_ORDER:
            want = [js for _o, js in SCRIPT_GROUPS.get(name, [])]
            if embedded.get(name, []) != want:
                problems.append(f"{name}: regexp-rules.js group mismatch")
            n_loss = len(SETS_META[name]["losses"])
            n_acc = len(want) + len(SCRIPT_EXCLUDED.get(name, []))
            if n_loss != n_acc:
                problems.append(f"{name}: regexp accounting off: "
                                f"{n_loss} losses vs {n_acc} script+excluded")
        extra = set(embedded) - {n for n in DISPLAY_ORDER
                                 if SCRIPT_GROUPS.get(n)}
        if extra:
            problems.append(f"regexp-rules.js has unexpected groups: {extra}")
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
    first13 = ["crypto", "tiktok", "cdn", "ai-!cn",
               "apple-cdn", "apple", "apple-cn", "microsoft-cdn",
               "microsoft-cn", "microsoft", "download", "streaming",
               "wechat"]
    union13 = [ln for n in first13 for ln in FINAL[n]]
    uidx = SetIndex(union13)
    for agg in ("geolocation-!cn", "geolocation-cn"):
        fwd = decompose_hits(FINAL[agg], uidx)
        rev = decompose_hits(union13, get_index(agg, FINAL[agg]))
        checks.append((f"{agg} minus service sets", fwd, rev))
    for label, fwd, rev in checks:
        if fwd["exact"] or fwd["covered-by-suffix"] or fwd["ip-overlap"]:
            problems.append(f"disjointness violated ({label}): {fwd}")
    # IP tails: zero CIDR overlap with every set whose ranges were
    # subtracted from them (guaranteed by construction; asserted here).
    def _ip_nets(name):
        return [ipaddress.ip_network(ln.value) for ln in FINAL[name]
                if ln.type in ("IP-CIDR", "IP-CIDR6")]
    for tail_set, others in (
            ("ai-!cn", ("lan", "geolocation-cn")),
            ("geolocation-!cn", ("lan", "streaming", "ai-!cn",
                                 "geolocation-cn"))):
        for other in others:
            hit = _first_overlap(_ip_nets(tail_set), _ip_nets(other))
            if hit:
                problems.append(f"IP tail of {tail_set} overlaps {other}: "
                                f"{hit[0]} x {hit[1]}")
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
    prepare_script()
    write_outputs()
    rows = write_relations()
    write_readme()
    problems, checks = verify()

    print("\n== per-set line counts ==")
    for name in DISPLAY_ORDER:
        c = Counter(ln.type for ln in FINAL[name])
        print(f"{name:18s} {len(FINAL[name]):6d}  {dict(c)}")
    print("\n== regexp -> DOMAIN-WILDCARD conversions ==")
    n_conv = 0
    for name in DISPLAY_ORDER:
        for p, g in SETS_META[name].get("converted", []):
            n_conv += 1
            print(f"{name}: regexp:{p} -> DOMAIN-WILDCARD,{g}")
    n_loss = sum(len(SETS_META[n]["losses"]) for n in DISPLAY_ORDER)
    print(f"converted: {n_conv}; not wildcard-convertible: {n_loss}")
    print("\n== regexp -> SCRIPT rules (regexp-rules.js) ==")
    for name in DISPLAY_ORDER:
        grp = SCRIPT_GROUPS.get(name, [])
        exc = SCRIPT_EXCLUDED.get(name, [])
        if grp or exc:
            print(f"{name}: {len(grp)} in script, "
                  f"{len(exc)} JS-incompatible")
    for (name, orig), note in sorted(SCRIPT_NOTES.items()):
        print(f"rewrite ({name}): {orig} — {note}")
    n_script = sum(len(v) for v in SCRIPT_GROUPS.values())
    n_excl = sum(len(v) for v in SCRIPT_EXCLUDED.values())
    print(f"script total: {n_script}; still dropped: {n_excl}")
    print("\n== removed by subtraction ==")
    for k, v in REPORT["removed"].items():
        print(f"{k}: {v}")
    print("\n== service IP tail (geolocation-!cn) ==")
    tot = [0, 0, 0]
    for label, (a, b, c) in REPORT["service_ips"].items():
        print(f"{label}: raw {a} -> minus CN/PRIVATE {b} "
              f"-> minus above-sets {c}")
        tot[0] += a; tot[1] += b; tot[2] += c
    n4 = sum(1 for ln in FINAL["geolocation-!cn"] if ln.type == "IP-CIDR")
    n6 = sum(1 for ln in FINAL["geolocation-!cn"] if ln.type == "IP-CIDR6")
    print(f"per-source stage sums: raw {tot[0]}, after CN/PRIVATE {tot[1]}, "
          f"after above-sets {tot[2]}; merged tail in set: "
          f"{n4} IP-CIDR + {n6} IP-CIDR6")
    print("\n== proxy-list extra (geolocation-!cn) ==")
    for label, (a, b, c) in REPORT["geonotcn_extra"].items():
        print(f"{label}: raw {a} -> minus CN/PRIVATE {b} "
              f"-> minus above-sets + service tail {c}")
    print("\n== AI IP tail (ai-!cn) ==")
    for label, (a, b, c) in REPORT["ai_ips"].items():
        print(f"{label}: raw {a} -> minus CN/PRIVATE {b} -> minus lan {c}")
    m4 = sum(1 for ln in FINAL["ai-!cn"] if ln.type == "IP-CIDR")
    m6 = sum(1 for ln in FINAL["ai-!cn"] if ln.type == "IP-CIDR6")
    print(f"merged tail in set: {m4} IP-CIDR + {m6} IP-CIDR6")
    for tset, others in (("ai-!cn", ("lan", "geolocation-cn")),
                         ("geolocation-!cn", ("lan", "streaming", "ai-!cn",
                                              "geolocation-cn"))):
        ip_lines = [ln for ln in FINAL[tset]
                    if ln.type in ("IP-CIDR", "IP-CIDR6")]
        for other in others:
            d = decompose_hits(ip_lines, get_index(other, FINAL[other]))
            print(f"IP overlap {tset} vs {other}: exact {d['exact']}, "
                  f"ip-overlap {d['ip-overlap']}")
    print("\n== behavior-security stages ==")
    for label, val in REPORT.get("behavior_security", {}).items():
        print(f"{label}: {val}")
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
    if problems:
        sys.exit(f"error: verification failed with {len(problems)} "
                 "problem(s); refusing to publish")


if __name__ == "__main__":
    main()

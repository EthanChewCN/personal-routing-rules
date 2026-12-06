#!/usr/bin/env python3
"""Build 16 Surge RULE-SET files from DLC + Loyalsoldier geoip + Sukka lists.

Local build only. Outputs to dist/.
"""
import datetime
import ipaddress
import json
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
SCRIPT_URL = ("https://raw.githubusercontent.com/EthanChewCN/"
              "personal-routing-rules/main/regexp-rules.js")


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
            ""]
    body = ["var PATTERNS = " + json.dumps(groups, indent=2) + ";",
            "",
            "var group = (typeof $argument !== \"undefined\" && $argument)",
            "  ? String($argument) : \"\";",
            "var host = (typeof $request !== \"undefined\" && $request && $request.hostname)",
            "  ? String($request.hostname).toLowerCase() : \"\";",
            "var matched = false;",
            "var list = PATTERNS[group];",
            "if (host && list) {",
            "  for (var i = 0; i < list.length; i++) {",
            "    if (new RegExp(list[i]).test(host)) { matched = true; break; }",
            "  }",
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

SETS_META = {}   # name -> dict(sources, losses=[(pattern, reason)],
                 #              converted=[(pattern, glob)])
FINAL = {}       # name -> [Line] final output lines (before header)
REPORT = {"removed": {}, "notes": []}


def reg(name, lines, sources, losses=(), converted=()):
    SETS_META[name] = {"sources": sources, "losses": list(losses),
                       "converted": list(converted)}
    FINAL[name] = lines


def build_sets(geoip):
    # 1-3: simple DLC categories
    for name, cat in (("douyin", "douyin"),
                      ("crypto", "category-cryptocurrency"),
                      ("tiktok", "tiktok")):
        lines, losses, conv = convert_entries(expand(cat))
        reg(name, cleanup(lines),
            f"v2fly/domain-list-community data/{cat} (MIT)", losses, conv)

    # 4: Sukka cdn (domainset + non_ip)
    reg("cdn", cleanup(load_sukka_domainset("domainset_cdn.conf")
                       + load_sukka("non_ip_cdn.conf")),
        "Sukka ruleset.skk.moe List/domainset/cdn.conf + List/non_ip/cdn.conf (AGPL-3.0)")

    # 5: AI !cn
    lines, losses, conv = convert_entries(expand("category-ai-!cn"))
    reg("ai-!cn", cleanup(lines),
        "v2fly/domain-list-community data/category-ai-!cn (MIT)", losses, conv)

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
    lines7, rm = subtract(lines7, lines8)
    REPORT["removed"]["apple (minus apple-cn)"] = rm
    reg("apple", cleanup(lines7),
        "v2fly/domain-list-community data/apple (MIT), minus apple-cn",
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
    lines11, rm = subtract(lines11, lines10)
    REPORT["removed"]["microsoft (minus microsoft-cn)"] = rm
    reg("microsoft", cleanup(lines11),
        "v2fly/domain-list-community data/microsoft (MIT), minus microsoft-cn",
        losses11, conv11)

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
    lines14, losses14, conv14 = convert_entries(expand("geolocation-!cn"))
    lines14, rm = subtract(lines14, union13)
    REPORT["removed"]["geolocation-!cn (minus sets 1-13)"] = rm
    reg("geolocation-!cn", cleanup(lines14),
        "v2fly/domain-list-community data/geolocation-!cn (MIT), minus sets 1-13",
        losses14, conv14)

    # 15: geolocation-cn minus union of 1-13, plus geoip CN tail
    lines15, losses15, conv15 = convert_entries(expand("geolocation-cn"))
    lines15, rm = subtract(lines15, union13)
    REPORT["removed"]["geolocation-cn (minus sets 1-13)"] = rm
    lines15 = lines15 + cidr_lines(geoip.get("CN", []))
    reg("geolocation-cn", cleanup(lines15),
        "v2fly/domain-list-community data/geolocation-cn (MIT), minus sets 1-13; "
        "IP tail: Loyalsoldier/v2ray-rules-dat geoip.dat category CN (CC BY-SA 4.0)",
        losses15, conv15)

    # 16: lan = DLC private + geoip PRIVATE
    lines16, losses16, conv16 = convert_entries(expand("private"))
    lines16 = lines16 + cidr_lines(geoip.get("PRIVATE", []))
    reg("lan", cleanup(lines16),
        "v2fly/domain-list-community data/private (MIT); "
        "IP tail: Loyalsoldier/v2ray-rules-dat geoip.dat category PRIVATE (CC BY-SA 4.0)",
        losses16, conv16)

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
- Sukka lists: [SukkaW/Surge](https://github.com/SukkaW/Surge) via ruleset.skk.moe — AGPL-3.0.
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
            elif t in ("USER-AGENT", "PROCESS-NAME"):
                if not v:
                    problems.append(f"{name}: empty value: {ln.raw}")
            else:
                problems.append(f"{name}: unknown rule type: {ln.raw}")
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

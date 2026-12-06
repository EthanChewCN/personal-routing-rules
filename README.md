# personal-routing-rules

Surge RULE-SET files converted from the most upstream public sources, for
personal use. One set per app/scene; domain and IP rules live in the same
file where a dedicated IP set exists upstream. `no-resolve` is never set
inside the files — add it on the RULE-SET reference line in your profile
if you want it.

Built 2026-12-06 by `build.py`; regenerated from upstream on each build.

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
regexp-geolocation-not-cn = type=rule, script-path=https://raw.githubusercontent.com/EthanChewCN/personal-routing-rules/main/regexp-rules.js, argument=geolocation-!cn, engine=jsc
regexp-geolocation-cn = type=rule, script-path=https://raw.githubusercontent.com/EthanChewCN/personal-routing-rules/main/regexp-rules.js, argument=geolocation-cn, engine=jsc
regexp-lan = type=rule, script-path=https://raw.githubusercontent.com/EthanChewCN/personal-routing-rules/main/regexp-rules.js, argument=lan, engine=jsc
regexp-ai-not-cn = type=rule, script-path=https://raw.githubusercontent.com/EthanChewCN/personal-routing-rules/main/regexp-rules.js, argument=ai-!cn, engine=jsc
```

Then add one SCRIPT rule per group to `[Rule]`, placed **directly above
the RULE-SET line of the corresponding set, with the same policy** as
that set:

```
SCRIPT,regexp-geolocation-not-cn,<policy>   # directly above the geolocation-!cn.list RULE-SET line
SCRIPT,regexp-geolocation-cn,<policy>   # directly above the geolocation-cn.list RULE-SET line
SCRIPT,regexp-lan,<policy>   # directly above the lan.list RULE-SET line
SCRIPT,regexp-ai-not-cn,<policy>   # directly above the ai-!cn.list RULE-SET line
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

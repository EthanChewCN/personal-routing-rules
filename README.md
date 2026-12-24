# personal-routing-rules

Surge RULE-SET files converted from the most upstream public sources, for
personal use. One set per app/scene; domain and IP rules live in the same
file where a dedicated IP set exists upstream. `no-resolve` is never set
inside the files — add it on the RULE-SET reference line in your profile
if you want it.

Built 2026-12-24 by `build.py`; regenerated from upstream on each build.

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
regexp-geolocation-not-cn = type=rule, script-path=https://cdn.jsdelivr.net/gh/EthanChewCN/personal-routing-rules@main/regexp-rules.js, argument=geolocation-!cn, engine=jsc
regexp-geolocation-cn = type=rule, script-path=https://cdn.jsdelivr.net/gh/EthanChewCN/personal-routing-rules@main/regexp-rules.js, argument=geolocation-cn, engine=jsc
regexp-lan = type=rule, script-path=https://cdn.jsdelivr.net/gh/EthanChewCN/personal-routing-rules@main/regexp-rules.js, argument=lan, engine=jsc
regexp-ai-not-cn = type=rule, script-path=https://cdn.jsdelivr.net/gh/EthanChewCN/personal-routing-rules@main/regexp-rules.js, argument=ai-!cn, engine=jsc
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
- Crypto extras in `crypto`: [dler-io/Rules](https://github.com/dler-io/Rules) and [QuixoticHeart/rule-set](https://github.com/QuixoticHeart/rule-set), fetched per build and unioned with DLC.
- Sukka lists: [SukkaW/Surge](https://github.com/SukkaW/Surge) via ruleset.skk.moe — AGPL-3.0.
- ChatGPT Voice IP list in `ai-!cn`: OpenAI — https://openai.com/chatgpt-voice.json.
- Claude IP ranges in `ai-!cn`: AS399358 announced prefixes via RIPEstat — AS399358 belongs to Anthropic, PBC (the ASN Sukka's `ip/ai.conf` cites as `IP-ASN,399358`; Anthropic publishes no IP list of its own).
- Service IP ranges in `geolocation-!cn`: Telegram (https://core.telegram.org/resources/cidr.txt), Amazon CloudFront (https://ip-ranges.amazonaws.com/ip-ranges.json, `service=CLOUDFRONT` only), Google (https://www.gstatic.com/ipranges/goog.json), Fastly (https://api.fastly.com/public-ip-list), Cloudflare (https://www.cloudflare.com/ips-v4 + ips-v6) — all official published lists; Meta: AS32934 announced prefixes via RIPEstat (Meta publishes no list; its official docs point to the ASN).
- Proxy lists in `geolocation-!cn`: [ACL4SSR/ACL4SSR](https://github.com/ACL4SSR/ACL4SSR) `Clash/ProxyLite.list` + `Clash/ProxyGFWlist.list` and [dler-io/Rules](https://github.com/dler-io/Rules) `Clash/Provider/Proxy.yaml`, fetched per build and unioned with DLC — domains minus sets 1-12 like the DLC base; IPs minus geoip `CN` / `PRIVATE` and the IP ranges of `lan` and sets 1-12 and the service tail, normalised to no `no-resolve`.
- SynlenceRule lists: [SynlenceLab/SynlenceRule](https://github.com/SynlenceLab/SynlenceRule) — GPL-3.0 (its base is a fork of blackmatrix7/ios_rule_script, GPL-2.0). Fetched per build and unioned into the sets above.
- WeChat Work entries: Tencent's official domain/IP list (https://res.mail.qq.com/zh_CN/wework_ip/latest.html).
- `behavior-security` sources: [Thoseyearsbrian/Aegis](https://github.com/Thoseyearsbrian/Aegis) `BehaviorDomain` + 7 block lists (archived 2026-12-04); [ESET malware-ioc](https://github.com/eset/malware-ioc) network IOCs; [abuse.ch](https://abuse.ch/) URLhaus + ThreatFox + Feodo Tracker (free Auth-Key, sent as the `Auth-Key` header; the daily build reads it from the `ABUSECH_AUTH_KEY` GitHub Secret); [OpenPhish](https://openphish.com/) public feed; [Destroylist](https://github.com/phishdestroy/destroylist) `Primary Content` (HTTP content-verified phishing domains); [AlienVault OTX](https://otx.alienvault.com/) subscribed pulses (free API key, sent as the `X-OTX-API-KEY` header; the daily build reads it from the `OTX_API_KEY` GitHub Secret); [FireHOL blocklist-ipsets](https://github.com/firehol/blocklist-ipsets) `firehol_level1` + `c2_tracker` + `cybercrime`; false-positive filter: [MISP misp-warninglists](https://github.com/MISP/misp-warninglists). No ads, no adult content by design.

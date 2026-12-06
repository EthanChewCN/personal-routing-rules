# Regexp entries: converted and dropped

DLC `regexp:` entries target hostnames; Surge has no host-regexp rule type (URL-REGEX matches full URLs and is not equivalent). An entry is converted to DOMAIN-WILDCARD only when the glob is provably equivalent to the regexp (strict grammar + sample-based proof in `build.py`); the rest are dropped and listed with the construct that blocks conversion.

## Converted to DOMAIN-WILDCARD (1)

- `regexp:^.+-mihayo\.akamaized\.net$` → `DOMAIN-WILDCARD,?*-mihayo.akamaized.net` (set: geolocation-cn)

## Still dropped (162)

### lan (1)

- `regexp:^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$` — blocked: character class [a-z]

### ai-!cn (1)

- `regexp:^chatgpt-async-webps-prod-\S+-\d+\.webpubsub\.azure\.com$` — blocked: escape \S+

### geolocation-!cn (158)

- `regexp:(^|\.)13mei[5-7]\.buzz$` — blocked: character class [5-7]
- `regexp:(^|\.)18j[efg]\.life$` — blocked: character class [efg]
- `regexp:(^|\.)18jmttios[0-9]{2}\.com$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)18tv[1-5]\.com$` — blocked: character class [1-5]
- `regexp:(^|\.)1[0-9]{2}\.one$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)2024(3[0-9]|4[0-9]|6[0-9]|7[0-9])\.xyz$` — blocked: alternation group (3[0-9]|4[0-9]|6[0-9]|7[0-9])
- `regexp:(^|\.)3[0-9]{2}\.icu$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)3[0-9]{2}\.one$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)69bag[0-1][1-9]?\.com$` — blocked: character class [0-1]
- `regexp:(^|\.)783([a-z][a-z]?)?\.tv$` — blocked: group ([a-z][a-z]?)?
- `regexp:(^|\.)7mm0([0-1][0-9]?)?\.com$` — blocked: group ([0-1][0-9]?)?
- `regexp:(^|\.)8dgo[1-57-9]\.com$` — blocked: character class [1-57-9]
- `regexp:(^|\.)91cg([1-9]|[0-9][1-9])?\.com$` — blocked: alternation group ([1-9]|[0-9][1-9])?
- `regexp:(^|\.)91p[0-9][0-9]?\.com$` — blocked: character class [0-9]
- `regexp:(^|\.)91porn[0-9]?\.store$` — blocked: character class [0-9]?
- `regexp:(^|\.)91porn[0-9]{3}\.me$` — blocked: character class [0-9]{3}
- `regexp:(^|\.)91porn[fvxy]\.com$` — blocked: character class [fvxy]
- `regexp:(^|\.)91porn\.(best|com|cool|fun|group|party|plus|site|tw|work)$` — blocked: alternation group (best|com|cool|fun|group|party|plus|site|tw|work)
- `regexp:(^|\.)91porna[1-7]?\.com$` — blocked: character class [1-7]?
- `regexp:(^|\.)91sew1[1-6]\.buzz$` — blocked: character class [1-6]
- `regexp:(^|\.)91wang[1-9]\.com$` — blocked: character class [1-9]
- `regexp:(^|\.)989[a-z]?\.tv$` — blocked: character class [a-z]?
- `regexp:(^|\.)99pp[1-9][0-9]\.com$` — blocked: character class [1-9]
- `regexp:(^|\.)9cha[0-9]{2}\.cc$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)[1-5]gaoap\.com$` — blocked: character class [1-5]
- `regexp:(^|\.)[1-9]+aipai\.(com|net)$` — blocked: character class [1-9]+
- `regexp:(^|\.)[1-9]+zipai\.(com|net)$` — blocked: character class [1-9]+
- `regexp:(^|\.)[1-9]00caocao\.com$` — blocked: character class [1-9]
- `regexp:(^|\.)[3-9]0000sao\.com$` — blocked: character class [3-9]
- `regexp:(^|\.)[a-z]?fulibl\.(cc|com|org|net|xyz)$` — blocked: character class [a-z]?
- `regexp:(^|\.)[a-z][1-9][0-9][a-z]\.com$` — blocked: character class [a-z]
- `regexp:(^|\.)aipa(111|222|333|444|555|666|777|888|999)\.life$` — blocked: alternation group (111|222|333|444|555|666|777|888|999)
- `regexp:(^|\.)aisejushi(2|3|5|6)\.com$` — blocked: alternation group (2|3|5|6)
- `regexp:(^|\.)aiwei[1-9]{2}\.buzz$` — blocked: character class [1-9]{2}
- `regexp:(^|\.)apiproxy-device-prod-nlb-.+\.amazonaws\.com$` — blocked: prefix group (^|\.) — 'bare domain or any subdomain' needs two globs, one rule holds one
- `regexp:(^|\.)apiproxy-website-nlb-prod-.+\.amazonaws\.com$` — blocked: prefix group (^|\.) — 'bare domain or any subdomain' needs two globs, one rule holds one
- `regexp:(^|\.)aqdk[0-9]{3}\.com$` — blocked: character class [0-9]{3}
- `regexp:(^|\.)avcc1[0-9]\.com$` — blocked: character class [0-9]
- `regexp:(^|\.)avstar0[1-9]\.(com|me)$` — blocked: character class [1-9]
- `regexp:(^|\.)awjd[1-9]?\.tv$` — blocked: character class [1-9]?
- `regexp:(^|\.)awwcn[1-9]?\.top$` — blocked: character class [1-9]?
- `regexp:(^|\.)banyinjia[0-9]?\.com$` — blocked: character class [0-9]?
- `regexp:(^|\.)bhzyk[1-9]?\.xyz$` — blocked: character class [1-9]?
- `regexp:(^|\.)bibeidh1[6-8]\.cc$` — blocked: character class [6-8]
- `regexp:(^|\.)bilibili3(0[1-9]|1[0-2])\.xyz$` — blocked: alternation group (0[1-9]|1[0-2])
- `regexp:(^|\.)bjini[0-9]{2}\.buzz$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)byy[0-9][0-9]?\.icu$` — blocked: character class [0-9]
- `regexp:(^|\.)byyum([3589]|2[235689]|3[34]|4[1-9]|5[1-79]|6[0134679])?\.com$` — blocked: alternation group ([3589]|2[235689]|3[34]|4[1-9]|5[1-79]|6[0134679])?
- `regexp:(^|\.)cav1(0[2-9]|1[0-9])\.com$` — blocked: alternation group (0[2-9]|1[0-9])
- `regexp:(^|\.)cgbb([1-9]|1[0-9]|20)\.com$` — blocked: alternation group ([1-9]|1[0-9]|20)
- `regexp:(^|\.)chuzs[1-9]{0,2}\.buzz$` — blocked: character class [1-9]{0,2}
- `regexp:(^|\.)cosaa[a-z]\.cyou$` — blocked: character class [a-z]
- `regexp:(^|\.)doufuru[0-9]?\.cc$` — blocked: character class [0-9]?
- `regexp:(^|\.)doufuru[0-9]{2}?\.xyz$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)douyintt[0-9]\.me$` — blocked: character class [0-9]
- `regexp:(^|\.)dualstack\.apiproxy-.+\.amazonaws\.com$` — blocked: prefix group (^|\.) — 'bare domain or any subdomain' needs two globs, one rule holds one
- `regexp:(^|\.)dualstack\.ichnaea-web-.+\.amazonaws\.com$` — blocked: prefix group (^|\.) — 'bare domain or any subdomain' needs two globs, one rule holds one
- `regexp:(^|\.)fby[1-9]?[0-9]\.icu$` — blocked: character class [1-9]?
- `regexp:(^|\.)fby[1-9]?[0-9]\.one$` — blocked: character class [1-9]?
- `regexp:(^|\.)fi11sm([0-9]+)?\.com$` — blocked: group ([0-9]+)?
- `regexp:(^|\.)fiftymvapi\..+$` — blocked: prefix group (^|\.) — 'bare domain or any subdomain' needs two globs, one rule holds one
- `regexp:(^|\.)flsq[0-9]{2}\.com$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)forduck[0-1][0-9]\.com$` — blocked: character class [0-1]
- `regexp:(^|\.)gaogediao\.(com|me|net|org)$` — blocked: alternation group (com|me|net|org)
- `regexp:(^|\.)gossipfuli[0-9]{3,4}\.xyz$` — blocked: character class [0-9]{3,4}
- `regexp:(^|\.)guifw3[1-3]\.cc$` — blocked: character class [1-3]
- `regexp:(^|\.)h5ccav[1-5]\.com$` — blocked: character class [1-5]
- `regexp:(^|\.)hhmen[1-3]\.xyz$` — blocked: character class [1-3]
- `regexp:(^|\.)hkfg[1-7]\.xyz$` — blocked: character class [1-7]
- `regexp:(^|\.)hs[1-9]{2}\.vip$` — blocked: character class [1-9]{2}
- `regexp:(^|\.)jav777\.(cc|tv|work)$` — blocked: alternation group (cc|tv|work)
- `regexp:(^|\.)javdb\d+\.com$` — blocked: escape \d+
- `regexp:(^|\.)jb[1-9][0-9]\.lol$` — blocked: character class [1-9]
- `regexp:(^|\.)jbk0([0-1][0-9]?)?\.com$` — blocked: group ([0-1][0-9]?)?
- `regexp:(^|\.)jdyy[1-9]?\.me$` — blocked: character class [1-9]?
- `regexp:(^|\.)jiuse[0-9]{1,3}\.com$` — blocked: character class [0-9]{1,3}
- `regexp:(^|\.)jmtt\.(app|live|tv|vip)$` — blocked: alternation group (app|live|tv|vip)
- `regexp:(^|\.)jstv[0-9]{2}\.com$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)kdfl[0-9]{2}\.xyz$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)kimoav([1-9][0-9]?)?\.com$` — blocked: group ([1-9][0-9]?)?
- `regexp:(^|\.)kpkuang\.(bond|fun|info|one|us)$` — blocked: alternation group (bond|fun|info|one|us)
- `regexp:(^|\.)ksyp0[1-9]\.com$` — blocked: character class [1-9]
- `regexp:(^|\.)lianren[1-7]\.cc$` — blocked: character class [1-7]
- `regexp:(^|\.)llyysp[0-9]{4}\.top$` — blocked: character class [0-9]{4}
- `regexp:(^|\.)loibus(100|101|202|505|606)\.top$` — blocked: alternation group (100|101|202|505|606)
- `regexp:(^|\.)loibus\.(cc|com|link)$` — blocked: alternation group (cc|com|link)
- `regexp:(^|\.)luchuxue([0-9]{0,5})\.buzz$` — blocked: group ([0-9]{0,5})
- `regexp:(^|\.)maa18[0-2][0-9]\.com$` — blocked: character class [0-2]
- `regexp:(^|\.)madouqu[0-9]{2}\.cc$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)mdyy[0-1][0-9]\.com$` — blocked: character class [0-1]
- `regexp:(^|\.)mdyy[0-9][0-9]\.cc$` — blocked: character class [0-9]
- `regexp:(^|\.)mimi[0-9]{3}\.com$` — blocked: character class [0-9]{3}
- `regexp:(^|\.)mimi\.(cfd|lol|onl|sbs|so|vc)$` — blocked: alternation group (cfd|lol|onl|sbs|so|vc)
- `regexp:(^|\.)mitao[1-3]\.tv$` — blocked: character class [1-3]
- `regexp:(^|\.)mmtv[1-5]\.life$` — blocked: character class [1-5]
- `regexp:(^|\.)mmwz\.(fun|in|la|me|one|pro|pw|run|tv|ws)$` — blocked: alternation group (fun|in|la|me|one|pro|pw|run|tv|ws)
- `regexp:(^|\.)momotk([1-9][0-9]?)?\.uno$` — blocked: group ([1-9][0-9]?)?
- `regexp:(^|\.)nnbw[0-2]\.xyz$` — blocked: character class [0-2]
- `regexp:(^|\.)putaozy([1-9][0-9]?)?\.com$` — blocked: group ([1-9][0-9]?)?
- `regexp:(^|\.)qqbs([0-9]{2})?\.vip$` — blocked: group ([0-9]{2})?
- `regexp:(^|\.)qqsp0[1-3]\.com$` — blocked: character class [1-3]
- `regexp:(^|\.)rbp[1-9][0-9]\.com$` — blocked: character class [1-9]
- `regexp:(^|\.)rbyh[1-9]\.buzz$` — blocked: character class [1-9]
- `regexp:(^|\.)rule34\.(asia|us|world|xxx|xyz)$` — blocked: alternation group (asia|us|world|xxx|xyz)
- `regexp:(^|\.)sao[1-6]0000\.com$` — blocked: character class [1-6]
- `regexp:(^|\.)sbyjs2[6-9]\.buzz$` — blocked: character class [6-9]
- `regexp:(^|\.)sg11[3-9]\.me$` — blocked: character class [3-9]
- `regexp:(^|\.)shdd[0-9]{2}\.buzz$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)shuangmawei[0-9]{2}\.buzz$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)smgsp[0-2]?\.buzz$` — blocked: character class [0-2]?
- `regexp:(^|\.)spankwire[1-9]\.com$` — blocked: character class [1-9]
- `regexp:(^|\.)ssphb[0-9]{2}\.xyz$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)supxxx[0-9]{0,2}\.com$` — blocked: character class [0-9]{0,2}
- `regexp:(^|\.)sycf[0-9]?\.xyz$` — blocked: character class [0-9]?
- `regexp:(^|\.)syjc1[1-6]\.xyz$` — blocked: character class [1-6]
- `regexp:(^|\.)tianbiav([1-9]|1[0-6])?\.com$` — blocked: alternation group ([1-9]|1[0-6])?
- `regexp:(^|\.)tqav[1-9][0-9]\.com$` — blocked: character class [1-9]
- `regexp:(^|\.)tt[1-2][0-9]\.tv$` — blocked: character class [1-2]
- `regexp:(^|\.)ttghg[1-9][0-9]\.xyz$` — blocked: character class [1-9]
- `regexp:(^|\.)tttv([1-9][0-9]?|100)\.com$` — blocked: alternation group ([1-9][0-9]?|100)
- `regexp:(^|\.)twav[1-9]\.xyz$` — blocked: character class [1-9]
- `regexp:(^|\.)twseb([1-9][0-9]?)?\.com$` — blocked: group ([1-9][0-9]?)?
- `regexp:(^|\.)uu[a-z][1-9][0-9]?\.com$` — blocked: character class [a-z]
- `regexp:(^|\.)whtdh0[1-3]\.cc$` — blocked: character class [1-3]
- `regexp:(^|\.)wmm33[0-5]\.com$` — blocked: character class [0-5]
- `regexp:(^|\.)wyfuli[1-9]\.net$` — blocked: character class [1-9]
- `regexp:(^|\.)xaa[0-9]?\.one$` — blocked: character class [0-9]?
- `regexp:(^|\.)xaxy[0-9]{2}\.one$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)xg[0-9]{2}\.vip$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)xgyy([0-9]{2})?\.vip$` — blocked: group ([0-9]{2})?
- `regexp:(^|\.)xingdh([0-9]{3})?\.xyz$` — blocked: group ([0-9]{3})?
- `regexp:(^|\.)xlywz[1-9]?\.cc$` — blocked: character class [1-9]?
- `regexp:(^|\.)xomfsp[1-9]?\.buzz$` — blocked: character class [1-9]?
- `regexp:(^|\.)xv[0-9]{4}\.top$` — blocked: character class [0-9]{4}
- `regexp:(^|\.)xxxyaom[0-9]{2}\.buzz$` — blocked: character class [0-9]{2}
- `regexp:(^|\.)yiren[1-9][0-9]\.com$` — blocked: character class [1-9]
- `regexp:(^|\.)youyuapi\..+$` — blocked: prefix group (^|\.) — 'bare domain or any subdomain' needs two globs, one rule holds one
- `regexp:(^|\.)yrrj[1-9]?\.buzz$` — blocked: character class [1-9]?
- `regexp:(^|\.)yygc[0-9]?\.xyz$` — blocked: character class [0-9]?
- `regexp:(^|\.)zayy([0-9]{0,3})?\.xyz$` — blocked: group ([0-9]{0,3})?
- `regexp:(^|\.)zh9[0-7]\.net$` — blocked: character class [0-7]
- `regexp:(^|\.)zy[0-9]{4}\.top$` — blocked: character class [0-9]{4}
- `regexp:(^|\.)zztt[1-6][0-9]\.com$` — blocked: character class [1-6]
- `regexp:(^|\.)zzz[1-9][0-9]\.top$` — blocked: character class [1-9]
- `regexp:.+\.awsdns-[0-9][0-9]\.(co\.uk|com|net|org)$` — blocked: character class [0-9]
- `regexp:.+\.awsdns-cn-[0-9][0-9]\.(biz|com|net|top)$` — blocked: character class [0-9]
- `regexp:.+\.awsdns-cn-[0-9][a-e0-9]\.cn$` — blocked: character class [0-9]
- `regexp:.+\.dkr\.ecr\.[^\.]+\.amazonaws\.com$` — blocked: character class [^\.]+
- `regexp:^(.+\.)*zh\.okaapps\.com$` — blocked: group (.+\.)*
- `regexp:^[0-9]+vod-adaptive\.akamaized\.net$` — blocked: character class [0-9]+
- `regexp:^cdn\d-epicgames-\d+\.file\.myqcloud\.com$` — blocked: escape \d
- `regexp:^chatgpt-async-webps-prod-\S+-\d+\.webpubsub\.azure\.com$` — blocked: escape \S+
- `regexp:^epicgames-download\d-\d+\.file\.myqcloud\.com$` — blocked: escape \d
- `regexp:^epicgames-download\d\.akamaized\.net$` — blocked: escape \d
- `regexp:^ewcdn[0-9]+\.nowe\.com$` — blocked: character class [0-9]+
- `regexp:^hses[1-7]?\.akamaized\.net$` — blocked: character class [1-7]?
- `regexp:^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.googlevideo\.com$` — blocked: quantifier '+' on literal 'r'
- `regexp:^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.xn--ngstr-lra8j\.com$` — blocked: quantifier '+' on literal 'r'

### geolocation-cn (2)

- `regexp:.+\.awsdns-cn-[0-9][0-9]\.(biz|com|net|top)$` — blocked: character class [0-9]
- `regexp:.+\.awsdns-cn-[0-9][a-e0-9]\.cn$` — blocked: character class [0-9]

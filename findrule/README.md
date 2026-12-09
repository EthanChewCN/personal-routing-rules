# FindRule 自托管存档

原作者 Keywos 的仓库已于 2026-12 删除。为使 Chew 的 D.txt / P.txt 收割链不再依赖上游，在此自托管：

- `surge_findrule.js` — 转换/去重/合并的核心脚本，与 Keywos 上游原版**逐字节一致**（20,631 字节）。2026-11-26 存档时已用真实统计数据在 Node 下全链实跑验证；2026-12-09 推送前再次复跑通过。
- `Surge_FindRule.sgmodule` — 模块文件，script-path 指向本仓库的上述脚本；参数已按现用值预填（CN=CNN、FINAL=🇨🇳、COUNT=1、CNIP/CNHOST/FINALIP/FINALHOST 均为 1）。脚本行另加了 `max-size=5242880`，保证整月统计 CSV + 两份规则文件的请求体不被截断。

## 换装步骤（iOS 与 Mac 各做一次）

1. Surge 里添加模块，地址填：
   `https://raw.githubusercontent.com/EthanChewCN/personal-routing-rules/main/findrule/Surge_FindRule.sgmodule`
2. 参数已预填，直接确认启用。
3. 确认新模块生效后，删掉旧的 Keywos 模块，避免两个模块同时拦截同一请求。

快捷指令「Surge 生成规则」与 Mac 上的 `findrule-mac.sh`、21:00 定时任务均不用改动。

## 快捷指令备份（2026-12-09 存档）

- 本人名下分享链接（重装入口）：https://www.icloud.com/shortcuts/53b3ded97df4426c8c5cf48a65ab6f53 （分享标题显示为「Surge 生成规则 2」）
- 上游原分享链接（Keywos，可能随其撤分享而失效）：https://www.icloud.com/shortcuts/271eaa8b65f14a1cb401fde8e1e4653d

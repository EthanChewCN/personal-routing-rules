# Pairwise relationships between the 17 sets

Computed from the actual output files on 2026-12-24. Two entries count as intersecting when they are identical, when one domain is covered by the other's DOMAIN-SUFFIX, or when two IP networks overlap. `A→B` = entries of A that intersect B.

| Set A | Set B | A→B | B→A | Class |
|---|---|---|---|---|
| lan | crypto | 0/160 | 0/444 | disjoint |
| lan | tiktok | 0/160 | 0/64 | disjoint |
| lan | cdn | 0/160 | 0/4902 | disjoint |
| lan | ai-!cn | 0/160 | 0/1144 | disjoint |
| lan | apple-cn | 0/160 | 0/304 | disjoint |
| lan | apple-cdn | 0/160 | 0/159 | disjoint |
| lan | apple | 0/160 | 0/1569 | disjoint |
| lan | microsoft-cdn | 0/160 | 0/49 | disjoint |
| lan | microsoft-cn | 0/160 | 0/189 | disjoint |
| lan | microsoft | 0/160 | 0/641 | disjoint |
| lan | download | 0/160 | 0/2023 | disjoint |
| lan | streaming | 0/160 | 0/2371 | disjoint |
| lan | wechat | 2/160 | 1/507 | partial-overlap |
| lan | geolocation-!cn | 5/160 | 5/25318 | partial-overlap |
| lan | geolocation-cn | 13/160 | 9/116505 | partial-overlap |
| lan | behavior-security | 2/160 | 2/76209 | partial-overlap |
| crypto | tiktok | 0/444 | 0/64 | disjoint |
| crypto | cdn | 34/444 | 45/4902 | partial-overlap |
| crypto | ai-!cn | 0/444 | 0/1144 | disjoint |
| crypto | apple-cn | 0/444 | 0/304 | disjoint |
| crypto | apple-cdn | 0/444 | 0/159 | disjoint |
| crypto | apple | 0/444 | 0/1569 | disjoint |
| crypto | microsoft-cdn | 0/444 | 0/49 | disjoint |
| crypto | microsoft-cn | 0/444 | 0/189 | disjoint |
| crypto | microsoft | 1/444 | 1/641 | partial-overlap |
| crypto | download | 1/444 | 1/2023 | partial-overlap |
| crypto | streaming | 2/444 | 2/2371 | partial-overlap |
| crypto | wechat | 0/444 | 0/507 | disjoint |
| crypto | geolocation-!cn | 17/444 | 12/25318 | partial-overlap |
| crypto | geolocation-cn | 1/444 | 1/116505 | partial-overlap |
| crypto | behavior-security | 6/444 | 6/76209 | partial-overlap |
| tiktok | cdn | 18/64 | 12/4902 | partial-overlap |
| tiktok | ai-!cn | 2/64 | 2/1144 | partial-overlap |
| tiktok | apple-cn | 0/64 | 0/304 | disjoint |
| tiktok | apple-cdn | 0/64 | 0/159 | disjoint |
| tiktok | apple | 0/64 | 0/1569 | disjoint |
| tiktok | microsoft-cdn | 0/64 | 0/49 | disjoint |
| tiktok | microsoft-cn | 0/64 | 0/189 | disjoint |
| tiktok | microsoft | 3/64 | 1/641 | partial-overlap |
| tiktok | download | 0/64 | 0/2023 | disjoint |
| tiktok | streaming | 3/64 | 2/2371 | partial-overlap |
| tiktok | wechat | 0/64 | 0/507 | disjoint |
| tiktok | geolocation-!cn | 6/64 | 2/25318 | partial-overlap |
| tiktok | geolocation-cn | 1/64 | 1/116505 | partial-overlap |
| tiktok | behavior-security | 1/64 | 1/76209 | partial-overlap |
| cdn | ai-!cn | 53/4902 | 44/1144 | partial-overlap |
| cdn | apple-cn | 2/4902 | 45/304 | partial-overlap |
| cdn | apple-cdn | 3/4902 | 36/159 | partial-overlap |
| cdn | apple | 22/4902 | 16/1569 | partial-overlap |
| cdn | microsoft-cdn | 1/4902 | 1/49 | partial-overlap |
| cdn | microsoft-cn | 5/4902 | 5/189 | partial-overlap |
| cdn | microsoft | 132/4902 | 80/641 | partial-overlap |
| cdn | download | 30/4902 | 46/2023 | partial-overlap |
| cdn | streaming | 187/4902 | 137/2371 | partial-overlap |
| cdn | wechat | 0/4902 | 0/507 | disjoint |
| cdn | geolocation-!cn | 1181/4902 | 556/25318 | partial-overlap |
| cdn | geolocation-cn | 66/4902 | 41/116505 | partial-overlap |
| cdn | behavior-security | 34/4902 | 290/76209 | partial-overlap |
| ai-!cn | apple-cn | 0/1144 | 0/304 | disjoint |
| ai-!cn | apple-cdn | 0/1144 | 0/159 | disjoint |
| ai-!cn | apple | 0/1144 | 0/1569 | disjoint |
| ai-!cn | microsoft-cdn | 0/1144 | 0/49 | disjoint |
| ai-!cn | microsoft-cn | 0/1144 | 0/189 | disjoint |
| ai-!cn | microsoft | 19/1144 | 13/641 | partial-overlap |
| ai-!cn | download | 10/1144 | 9/2023 | partial-overlap |
| ai-!cn | streaming | 30/1144 | 31/2371 | partial-overlap |
| ai-!cn | wechat | 0/1144 | 0/507 | disjoint |
| ai-!cn | geolocation-!cn | 71/1144 | 14/25318 | partial-overlap |
| ai-!cn | geolocation-cn | 0/1144 | 0/116505 | disjoint |
| ai-!cn | behavior-security | 2/1144 | 2/76209 | partial-overlap |
| apple-cn | apple-cdn | 210/304 | 158/159 | partial-overlap |
| apple-cn | apple | 243/304 | 7/1569 | partial-overlap |
| apple-cn | microsoft-cdn | 0/304 | 0/49 | disjoint |
| apple-cn | microsoft-cn | 0/304 | 0/189 | disjoint |
| apple-cn | microsoft | 44/304 | 1/641 | partial-overlap |
| apple-cn | download | 0/304 | 0/2023 | disjoint |
| apple-cn | streaming | 2/304 | 2/2371 | partial-overlap |
| apple-cn | wechat | 0/304 | 0/507 | disjoint |
| apple-cn | geolocation-!cn | 0/304 | 0/25318 | disjoint |
| apple-cn | geolocation-cn | 60/304 | 1/116505 | partial-overlap |
| apple-cn | behavior-security | 0/304 | 0/76209 | disjoint |
| apple-cdn | apple | 159/159 | 7/1569 | A subset of B |
| apple-cdn | microsoft-cdn | 0/159 | 0/49 | disjoint |
| apple-cdn | microsoft-cn | 0/159 | 0/189 | disjoint |
| apple-cdn | microsoft | 34/159 | 1/641 | partial-overlap |
| apple-cdn | download | 0/159 | 0/2023 | disjoint |
| apple-cdn | streaming | 1/159 | 5/2371 | partial-overlap |
| apple-cdn | wechat | 0/159 | 0/507 | disjoint |
| apple-cdn | geolocation-!cn | 0/159 | 0/25318 | disjoint |
| apple-cdn | geolocation-cn | 0/159 | 0/116505 | disjoint |
| apple-cdn | behavior-security | 0/159 | 0/76209 | disjoint |
| apple | microsoft-cdn | 0/1569 | 0/49 | disjoint |
| apple | microsoft-cn | 0/1569 | 0/189 | disjoint |
| apple | microsoft | 4/1569 | 3/641 | partial-overlap |
| apple | download | 2/1569 | 2/2023 | partial-overlap |
| apple | streaming | 10/1569 | 18/2371 | partial-overlap |
| apple | wechat | 0/1569 | 0/507 | disjoint |
| apple | geolocation-!cn | 102/1569 | 11/25318 | partial-overlap |
| apple | geolocation-cn | 33/1569 | 9/116505 | partial-overlap |
| apple | behavior-security | 1/1569 | 6/76209 | partial-overlap |
| microsoft-cdn | microsoft-cn | 43/49 | 43/189 | partial-overlap |
| microsoft-cdn | microsoft | 47/49 | 3/641 | partial-overlap |
| microsoft-cdn | download | 35/49 | 4/2023 | partial-overlap |
| microsoft-cdn | streaming | 0/49 | 0/2371 | disjoint |
| microsoft-cdn | wechat | 0/49 | 0/507 | disjoint |
| microsoft-cdn | geolocation-!cn | 0/49 | 0/25318 | disjoint |
| microsoft-cdn | geolocation-cn | 0/49 | 0/116505 | disjoint |
| microsoft-cdn | behavior-security | 0/49 | 0/76209 | disjoint |
| microsoft-cn | microsoft | 59/189 | 7/641 | partial-overlap |
| microsoft-cn | download | 38/189 | 4/2023 | partial-overlap |
| microsoft-cn | streaming | 0/189 | 0/2371 | disjoint |
| microsoft-cn | wechat | 0/189 | 0/507 | disjoint |
| microsoft-cn | geolocation-!cn | 0/189 | 0/25318 | disjoint |
| microsoft-cn | geolocation-cn | 101/189 | 1/116505 | partial-overlap |
| microsoft-cn | behavior-security | 0/189 | 0/76209 | disjoint |
| microsoft | download | 27/641 | 55/2023 | partial-overlap |
| microsoft | streaming | 23/641 | 11/2371 | partial-overlap |
| microsoft | wechat | 0/641 | 0/507 | disjoint |
| microsoft | geolocation-!cn | 22/641 | 10/25318 | partial-overlap |
| microsoft | geolocation-cn | 22/641 | 1/116505 | partial-overlap |
| microsoft | behavior-security | 9/641 | 28/76209 | partial-overlap |
| download | streaming | 305/2023 | 8/2371 | partial-overlap |
| download | wechat | 1/2023 | 1/507 | partial-overlap |
| download | geolocation-!cn | 377/2023 | 166/25318 | partial-overlap |
| download | geolocation-cn | 48/2023 | 12/116505 | partial-overlap |
| download | behavior-security | 13/2023 | 127/76209 | partial-overlap |
| streaming | wechat | 0/2371 | 0/507 | disjoint |
| streaming | geolocation-!cn | 152/2371 | 35/25318 | partial-overlap |
| streaming | geolocation-cn | 11/2371 | 6/116505 | partial-overlap |
| streaming | behavior-security | 19/2371 | 189/76209 | partial-overlap |
| wechat | geolocation-!cn | 0/507 | 0/25318 | disjoint |
| wechat | geolocation-cn | 46/507 | 10/116505 | partial-overlap |
| wechat | behavior-security | 13/507 | 13/76209 | partial-overlap |
| geolocation-!cn | geolocation-cn | 710/25318 | 564/116505 | partial-overlap |
| geolocation-!cn | behavior-security | 140/25318 | 1436/76209 | partial-overlap |
| geolocation-cn | behavior-security | 392/116505 | 1563/76209 | partial-overlap |

## Notable

- **lan × wechat**: partial-overlap (A→B 2, B→A 1).
- **lan × geolocation-!cn**: partial-overlap (A→B 5, B→A 5).
- **lan × geolocation-cn**: partial-overlap (A→B 13, B→A 9).
- **lan × behavior-security**: partial-overlap (A→B 2, B→A 2).
- **crypto × cdn**: partial-overlap (A→B 34, B→A 45).
- **crypto × microsoft**: partial-overlap (A→B 1, B→A 1).
- **crypto × download**: partial-overlap (A→B 1, B→A 1).
- **crypto × streaming**: partial-overlap (A→B 2, B→A 2).
- **crypto × geolocation-!cn**: partial-overlap (A→B 17, B→A 12).
- **crypto × geolocation-cn**: partial-overlap (A→B 1, B→A 1).
- **crypto × behavior-security**: partial-overlap (A→B 6, B→A 6).
- **tiktok × cdn**: partial-overlap (A→B 18, B→A 12).
- **tiktok × ai-!cn**: partial-overlap (A→B 2, B→A 2).
- **tiktok × microsoft**: partial-overlap (A→B 3, B→A 1).
- **tiktok × streaming**: partial-overlap (A→B 3, B→A 2).
- **tiktok × geolocation-!cn**: partial-overlap (A→B 6, B→A 2).
- **tiktok × geolocation-cn**: partial-overlap (A→B 1, B→A 1).
- **tiktok × behavior-security**: partial-overlap (A→B 1, B→A 1).
- **cdn × ai-!cn**: partial-overlap (A→B 53, B→A 44).
- **cdn × apple-cn**: partial-overlap (A→B 2, B→A 45).
- **cdn × apple-cdn**: partial-overlap (A→B 3, B→A 36).
- **cdn × apple**: partial-overlap (A→B 22, B→A 16).
- **cdn × microsoft-cdn**: partial-overlap (A→B 1, B→A 1).
- **cdn × microsoft-cn**: partial-overlap (A→B 5, B→A 5).
- **cdn × microsoft**: partial-overlap (A→B 132, B→A 80).
- **cdn × download**: partial-overlap (A→B 30, B→A 46).
- **cdn × streaming**: partial-overlap (A→B 187, B→A 137).
- **cdn × geolocation-!cn**: partial-overlap (A→B 1181, B→A 556).
- **cdn × geolocation-cn**: partial-overlap (A→B 66, B→A 41).
- **cdn × behavior-security**: partial-overlap (A→B 34, B→A 290).
- **ai-!cn × microsoft**: partial-overlap (A→B 19, B→A 13).
- **ai-!cn × download**: partial-overlap (A→B 10, B→A 9).
- **ai-!cn × streaming**: partial-overlap (A→B 30, B→A 31).
- **ai-!cn × geolocation-!cn**: partial-overlap (A→B 71, B→A 14).
- **ai-!cn × behavior-security**: partial-overlap (A→B 2, B→A 2).
- **apple-cn × apple-cdn**: partial-overlap (A→B 210, B→A 158).
- **apple-cn × apple**: partial-overlap (A→B 243, B→A 7).
- **apple-cn × microsoft**: partial-overlap (A→B 44, B→A 1).
- **apple-cn × streaming**: partial-overlap (A→B 2, B→A 2).
- **apple-cn × geolocation-cn**: partial-overlap (A→B 60, B→A 1).
- **apple-cdn × apple**: A subset of B (A→B 159, B→A 7).
- **apple-cdn × microsoft**: partial-overlap (A→B 34, B→A 1).
- **apple-cdn × streaming**: partial-overlap (A→B 1, B→A 5).
- **apple × microsoft**: partial-overlap (A→B 4, B→A 3).
- **apple × download**: partial-overlap (A→B 2, B→A 2).
- **apple × streaming**: partial-overlap (A→B 10, B→A 18).
- **apple × geolocation-!cn**: partial-overlap (A→B 102, B→A 11).
- **apple × geolocation-cn**: partial-overlap (A→B 33, B→A 9).
- **apple × behavior-security**: partial-overlap (A→B 1, B→A 6).
- **microsoft-cdn × microsoft-cn**: partial-overlap (A→B 43, B→A 43).
- **microsoft-cdn × microsoft**: partial-overlap (A→B 47, B→A 3).
- **microsoft-cdn × download**: partial-overlap (A→B 35, B→A 4).
- **microsoft-cn × microsoft**: partial-overlap (A→B 59, B→A 7).
- **microsoft-cn × download**: partial-overlap (A→B 38, B→A 4).
- **microsoft-cn × geolocation-cn**: partial-overlap (A→B 101, B→A 1).
- **microsoft × download**: partial-overlap (A→B 27, B→A 55).
- **microsoft × streaming**: partial-overlap (A→B 23, B→A 11).
- **microsoft × geolocation-!cn**: partial-overlap (A→B 22, B→A 10).
- **microsoft × geolocation-cn**: partial-overlap (A→B 22, B→A 1).
- **microsoft × behavior-security**: partial-overlap (A→B 9, B→A 28).
- **download × streaming**: partial-overlap (A→B 305, B→A 8).
- **download × wechat**: partial-overlap (A→B 1, B→A 1).
- **download × geolocation-!cn**: partial-overlap (A→B 377, B→A 166).
- **download × geolocation-cn**: partial-overlap (A→B 48, B→A 12).
- **download × behavior-security**: partial-overlap (A→B 13, B→A 127).
- **streaming × geolocation-!cn**: partial-overlap (A→B 152, B→A 35).
- **streaming × geolocation-cn**: partial-overlap (A→B 11, B→A 6).
- **streaming × behavior-security**: partial-overlap (A→B 19, B→A 189).
- **wechat × geolocation-cn**: partial-overlap (A→B 46, B→A 10).
- **wechat × behavior-security**: partial-overlap (A→B 13, B→A 13).
- **geolocation-!cn × geolocation-cn**: partial-overlap (A→B 710, B→A 564).
- **geolocation-!cn × behavior-security**: partial-overlap (A→B 140, B→A 1436).
- **geolocation-cn × behavior-security**: partial-overlap (A→B 392, B→A 1563).

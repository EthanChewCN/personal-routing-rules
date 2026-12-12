# Pairwise relationships between the 16 sets

Computed from the actual output files on 2026-12-12. Two entries count as intersecting when they are identical, when one domain is covered by the other's DOMAIN-SUFFIX, or when two IP networks overlap. `A→B` = entries of A that intersect B.

| Set A | Set B | A→B | B→A | Class |
|---|---|---|---|---|
| lan | douyin | 0/160 | 0/15 | disjoint |
| lan | crypto | 0/160 | 0/247 | disjoint |
| lan | tiktok | 0/160 | 0/39 | disjoint |
| lan | cdn | 0/160 | 0/4789 | disjoint |
| lan | ai-!cn | 0/160 | 0/1085 | disjoint |
| lan | apple-cn | 0/160 | 0/302 | disjoint |
| lan | apple-cdn | 0/160 | 0/160 | disjoint |
| lan | apple | 0/160 | 0/1360 | disjoint |
| lan | microsoft-cdn | 0/160 | 0/50 | disjoint |
| lan | microsoft-cn | 0/160 | 0/189 | disjoint |
| lan | microsoft | 0/160 | 0/511 | disjoint |
| lan | download | 0/160 | 0/1982 | disjoint |
| lan | streaming | 0/160 | 0/348 | disjoint |
| lan | geolocation-!cn | 4/160 | 4/21839 | partial-overlap |
| lan | geolocation-cn | 7/160 | 3/13567 | partial-overlap |
| douyin | crypto | 0/15 | 0/247 | disjoint |
| douyin | tiktok | 0/15 | 0/39 | disjoint |
| douyin | cdn | 0/15 | 0/4789 | disjoint |
| douyin | ai-!cn | 0/15 | 0/1085 | disjoint |
| douyin | apple-cn | 0/15 | 0/302 | disjoint |
| douyin | apple-cdn | 0/15 | 0/160 | disjoint |
| douyin | apple | 0/15 | 0/1360 | disjoint |
| douyin | microsoft-cdn | 0/15 | 0/50 | disjoint |
| douyin | microsoft-cn | 0/15 | 0/189 | disjoint |
| douyin | microsoft | 0/15 | 0/511 | disjoint |
| douyin | download | 0/15 | 0/1982 | disjoint |
| douyin | streaming | 0/15 | 0/348 | disjoint |
| douyin | geolocation-!cn | 0/15 | 0/21839 | disjoint |
| douyin | geolocation-cn | 2/15 | 1/13567 | partial-overlap |
| crypto | tiktok | 0/247 | 0/39 | disjoint |
| crypto | cdn | 25/247 | 32/4789 | partial-overlap |
| crypto | ai-!cn | 0/247 | 0/1085 | disjoint |
| crypto | apple-cn | 0/247 | 0/302 | disjoint |
| crypto | apple-cdn | 0/247 | 0/160 | disjoint |
| crypto | apple | 0/247 | 0/1360 | disjoint |
| crypto | microsoft-cdn | 0/247 | 0/50 | disjoint |
| crypto | microsoft-cn | 0/247 | 0/189 | disjoint |
| crypto | microsoft | 1/247 | 1/511 | partial-overlap |
| crypto | download | 1/247 | 1/1982 | partial-overlap |
| crypto | streaming | 0/247 | 0/348 | disjoint |
| crypto | geolocation-!cn | 5/247 | 3/21839 | partial-overlap |
| crypto | geolocation-cn | 0/247 | 0/13567 | disjoint |
| tiktok | cdn | 10/39 | 7/4789 | partial-overlap |
| tiktok | ai-!cn | 0/39 | 0/1085 | disjoint |
| tiktok | apple-cn | 0/39 | 0/302 | disjoint |
| tiktok | apple-cdn | 0/39 | 0/160 | disjoint |
| tiktok | apple | 0/39 | 0/1360 | disjoint |
| tiktok | microsoft-cdn | 0/39 | 0/50 | disjoint |
| tiktok | microsoft-cn | 0/39 | 0/189 | disjoint |
| tiktok | microsoft | 0/39 | 0/511 | disjoint |
| tiktok | download | 0/39 | 0/1982 | disjoint |
| tiktok | streaming | 0/39 | 0/348 | disjoint |
| tiktok | geolocation-!cn | 6/39 | 3/21839 | partial-overlap |
| tiktok | geolocation-cn | 0/39 | 0/13567 | disjoint |
| cdn | ai-!cn | 44/4789 | 33/1085 | partial-overlap |
| cdn | apple-cn | 0/4789 | 0/302 | disjoint |
| cdn | apple-cdn | 2/4789 | 2/160 | partial-overlap |
| cdn | apple | 11/4789 | 5/1360 | partial-overlap |
| cdn | microsoft-cdn | 2/4789 | 2/50 | partial-overlap |
| cdn | microsoft-cn | 5/4789 | 5/189 | partial-overlap |
| cdn | microsoft | 113/4789 | 58/511 | partial-overlap |
| cdn | download | 21/4789 | 26/1982 | partial-overlap |
| cdn | streaming | 61/4789 | 48/348 | partial-overlap |
| cdn | geolocation-!cn | 1049/4789 | 515/21839 | partial-overlap |
| cdn | geolocation-cn | 16/4789 | 9/13567 | partial-overlap |
| ai-!cn | apple-cn | 0/1085 | 0/302 | disjoint |
| ai-!cn | apple-cdn | 0/1085 | 0/160 | disjoint |
| ai-!cn | apple | 0/1085 | 0/1360 | disjoint |
| ai-!cn | microsoft-cdn | 0/1085 | 0/50 | disjoint |
| ai-!cn | microsoft-cn | 0/1085 | 0/189 | disjoint |
| ai-!cn | microsoft | 17/1085 | 12/511 | partial-overlap |
| ai-!cn | download | 10/1085 | 9/1982 | partial-overlap |
| ai-!cn | streaming | 0/1085 | 0/348 | disjoint |
| ai-!cn | geolocation-!cn | 61/1085 | 16/21839 | partial-overlap |
| ai-!cn | geolocation-cn | 0/1085 | 0/13567 | disjoint |
| apple-cn | apple-cdn | 209/302 | 158/160 | partial-overlap |
| apple-cn | apple | 236/302 | 13/1360 | partial-overlap |
| apple-cn | microsoft-cdn | 0/302 | 0/50 | disjoint |
| apple-cn | microsoft-cn | 0/302 | 0/189 | disjoint |
| apple-cn | microsoft | 0/302 | 0/511 | disjoint |
| apple-cn | download | 0/302 | 0/1982 | disjoint |
| apple-cn | streaming | 2/302 | 2/348 | partial-overlap |
| apple-cn | geolocation-!cn | 45/302 | 2/21839 | partial-overlap |
| apple-cn | geolocation-cn | 0/302 | 0/13567 | disjoint |
| apple-cdn | apple | 154/160 | 13/1360 | partial-overlap |
| apple-cdn | microsoft-cdn | 1/160 | 1/50 | partial-overlap |
| apple-cdn | microsoft-cn | 0/160 | 0/189 | disjoint |
| apple-cdn | microsoft | 0/160 | 0/511 | disjoint |
| apple-cdn | download | 1/160 | 1/1982 | partial-overlap |
| apple-cdn | streaming | 2/160 | 6/348 | partial-overlap |
| apple-cdn | geolocation-!cn | 35/160 | 2/21839 | partial-overlap |
| apple-cdn | geolocation-cn | 0/160 | 0/13567 | disjoint |
| apple | microsoft-cdn | 0/1360 | 0/50 | disjoint |
| apple | microsoft-cn | 0/1360 | 0/189 | disjoint |
| apple | microsoft | 0/1360 | 0/511 | disjoint |
| apple | download | 2/1360 | 2/1982 | partial-overlap |
| apple | streaming | 2/1360 | 8/348 | partial-overlap |
| apple | geolocation-!cn | 17/1360 | 5/21839 | partial-overlap |
| apple | geolocation-cn | 0/1360 | 0/13567 | disjoint |
| microsoft-cdn | microsoft-cn | 43/50 | 43/189 | partial-overlap |
| microsoft-cdn | microsoft | 47/50 | 3/511 | partial-overlap |
| microsoft-cdn | download | 36/50 | 5/1982 | partial-overlap |
| microsoft-cdn | streaming | 1/50 | 1/348 | partial-overlap |
| microsoft-cdn | geolocation-!cn | 0/50 | 0/21839 | disjoint |
| microsoft-cdn | geolocation-cn | 0/50 | 0/13567 | disjoint |
| microsoft-cn | microsoft | 59/189 | 7/511 | partial-overlap |
| microsoft-cn | download | 38/189 | 4/1982 | partial-overlap |
| microsoft-cn | streaming | 0/189 | 0/348 | disjoint |
| microsoft-cn | geolocation-!cn | 0/189 | 0/21839 | disjoint |
| microsoft-cn | geolocation-cn | 0/189 | 0/13567 | disjoint |
| microsoft | download | 27/511 | 55/1982 | partial-overlap |
| microsoft | streaming | 0/511 | 0/348 | disjoint |
| microsoft | geolocation-!cn | 15/511 | 3/21839 | partial-overlap |
| microsoft | geolocation-cn | 0/511 | 0/13567 | disjoint |
| download | streaming | 1/1982 | 1/348 | partial-overlap |
| download | geolocation-!cn | 576/1982 | 145/21839 | partial-overlap |
| download | geolocation-cn | 17/1982 | 5/13567 | partial-overlap |
| streaming | geolocation-!cn | 39/348 | 23/21839 | partial-overlap |
| streaming | geolocation-cn | 7/348 | 3/13567 | partial-overlap |
| geolocation-!cn | geolocation-cn | 86/21839 | 76/13567 | partial-overlap |

## Notable

- **lan × geolocation-!cn**: partial-overlap (A→B 4, B→A 4).
- **lan × geolocation-cn**: partial-overlap (A→B 7, B→A 3).
- **douyin × geolocation-cn**: partial-overlap (A→B 2, B→A 1).
- **crypto × cdn**: partial-overlap (A→B 25, B→A 32).
- **crypto × microsoft**: partial-overlap (A→B 1, B→A 1).
- **crypto × download**: partial-overlap (A→B 1, B→A 1).
- **crypto × geolocation-!cn**: partial-overlap (A→B 5, B→A 3).
- **tiktok × cdn**: partial-overlap (A→B 10, B→A 7).
- **tiktok × geolocation-!cn**: partial-overlap (A→B 6, B→A 3).
- **cdn × ai-!cn**: partial-overlap (A→B 44, B→A 33).
- **cdn × apple-cdn**: partial-overlap (A→B 2, B→A 2).
- **cdn × apple**: partial-overlap (A→B 11, B→A 5).
- **cdn × microsoft-cdn**: partial-overlap (A→B 2, B→A 2).
- **cdn × microsoft-cn**: partial-overlap (A→B 5, B→A 5).
- **cdn × microsoft**: partial-overlap (A→B 113, B→A 58).
- **cdn × download**: partial-overlap (A→B 21, B→A 26).
- **cdn × streaming**: partial-overlap (A→B 61, B→A 48).
- **cdn × geolocation-!cn**: partial-overlap (A→B 1049, B→A 515).
- **cdn × geolocation-cn**: partial-overlap (A→B 16, B→A 9).
- **ai-!cn × microsoft**: partial-overlap (A→B 17, B→A 12).
- **ai-!cn × download**: partial-overlap (A→B 10, B→A 9).
- **ai-!cn × geolocation-!cn**: partial-overlap (A→B 61, B→A 16).
- **apple-cn × apple-cdn**: partial-overlap (A→B 209, B→A 158).
- **apple-cn × apple**: partial-overlap (A→B 236, B→A 13).
- **apple-cn × streaming**: partial-overlap (A→B 2, B→A 2).
- **apple-cn × geolocation-!cn**: partial-overlap (A→B 45, B→A 2).
- **apple-cdn × apple**: partial-overlap (A→B 154, B→A 13).
- **apple-cdn × microsoft-cdn**: partial-overlap (A→B 1, B→A 1).
- **apple-cdn × download**: partial-overlap (A→B 1, B→A 1).
- **apple-cdn × streaming**: partial-overlap (A→B 2, B→A 6).
- **apple-cdn × geolocation-!cn**: partial-overlap (A→B 35, B→A 2).
- **apple × download**: partial-overlap (A→B 2, B→A 2).
- **apple × streaming**: partial-overlap (A→B 2, B→A 8).
- **apple × geolocation-!cn**: partial-overlap (A→B 17, B→A 5).
- **microsoft-cdn × microsoft-cn**: partial-overlap (A→B 43, B→A 43).
- **microsoft-cdn × microsoft**: partial-overlap (A→B 47, B→A 3).
- **microsoft-cdn × download**: partial-overlap (A→B 36, B→A 5).
- **microsoft-cdn × streaming**: partial-overlap (A→B 1, B→A 1).
- **microsoft-cn × microsoft**: partial-overlap (A→B 59, B→A 7).
- **microsoft-cn × download**: partial-overlap (A→B 38, B→A 4).
- **microsoft × download**: partial-overlap (A→B 27, B→A 55).
- **microsoft × geolocation-!cn**: partial-overlap (A→B 15, B→A 3).
- **download × streaming**: partial-overlap (A→B 1, B→A 1).
- **download × geolocation-!cn**: partial-overlap (A→B 576, B→A 145).
- **download × geolocation-cn**: partial-overlap (A→B 17, B→A 5).
- **streaming × geolocation-!cn**: partial-overlap (A→B 39, B→A 23).
- **streaming × geolocation-cn**: partial-overlap (A→B 7, B→A 3).
- **geolocation-!cn × geolocation-cn**: partial-overlap (A→B 86, B→A 76).

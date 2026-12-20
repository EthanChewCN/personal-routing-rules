# Pairwise relationships between the 15 sets

Computed from the actual output files on 2026-12-20. Two entries count as intersecting when they are identical, when one domain is covered by the other's DOMAIN-SUFFIX, or when two IP networks overlap. `A→B` = entries of A that intersect B.

| Set A | Set B | A→B | B→A | Class |
|---|---|---|---|---|
| lan | crypto | 0/160 | 0/444 | disjoint |
| lan | tiktok | 0/160 | 0/39 | disjoint |
| lan | cdn | 0/160 | 0/4788 | disjoint |
| lan | ai-!cn | 0/160 | 0/1105 | disjoint |
| lan | apple-cn | 0/160 | 0/304 | disjoint |
| lan | apple-cdn | 0/160 | 0/159 | disjoint |
| lan | apple | 0/160 | 0/1360 | disjoint |
| lan | microsoft-cdn | 0/160 | 0/49 | disjoint |
| lan | microsoft-cn | 0/160 | 0/189 | disjoint |
| lan | microsoft | 0/160 | 0/511 | disjoint |
| lan | download | 0/160 | 0/1981 | disjoint |
| lan | streaming | 0/160 | 0/350 | disjoint |
| lan | geolocation-!cn | 4/160 | 4/21852 | partial-overlap |
| lan | geolocation-cn | 7/160 | 3/13568 | partial-overlap |
| crypto | tiktok | 0/444 | 0/39 | disjoint |
| crypto | cdn | 33/444 | 44/4788 | partial-overlap |
| crypto | ai-!cn | 0/444 | 0/1105 | disjoint |
| crypto | apple-cn | 0/444 | 0/304 | disjoint |
| crypto | apple-cdn | 0/444 | 0/159 | disjoint |
| crypto | apple | 0/444 | 0/1360 | disjoint |
| crypto | microsoft-cdn | 0/444 | 0/49 | disjoint |
| crypto | microsoft-cn | 0/444 | 0/189 | disjoint |
| crypto | microsoft | 1/444 | 1/511 | partial-overlap |
| crypto | download | 1/444 | 1/1981 | partial-overlap |
| crypto | streaming | 0/444 | 0/350 | disjoint |
| crypto | geolocation-!cn | 6/444 | 4/21852 | partial-overlap |
| crypto | geolocation-cn | 0/444 | 0/13568 | disjoint |
| tiktok | cdn | 10/39 | 7/4788 | partial-overlap |
| tiktok | ai-!cn | 0/39 | 0/1105 | disjoint |
| tiktok | apple-cn | 0/39 | 0/304 | disjoint |
| tiktok | apple-cdn | 0/39 | 0/159 | disjoint |
| tiktok | apple | 0/39 | 0/1360 | disjoint |
| tiktok | microsoft-cdn | 0/39 | 0/49 | disjoint |
| tiktok | microsoft-cn | 0/39 | 0/189 | disjoint |
| tiktok | microsoft | 0/39 | 0/511 | disjoint |
| tiktok | download | 0/39 | 0/1981 | disjoint |
| tiktok | streaming | 0/39 | 0/350 | disjoint |
| tiktok | geolocation-!cn | 6/39 | 3/21852 | partial-overlap |
| tiktok | geolocation-cn | 0/39 | 0/13568 | disjoint |
| cdn | ai-!cn | 48/4788 | 36/1105 | partial-overlap |
| cdn | apple-cn | 0/4788 | 0/304 | disjoint |
| cdn | apple-cdn | 1/4788 | 1/159 | partial-overlap |
| cdn | apple | 11/4788 | 5/1360 | partial-overlap |
| cdn | microsoft-cdn | 1/4788 | 1/49 | partial-overlap |
| cdn | microsoft-cn | 5/4788 | 5/189 | partial-overlap |
| cdn | microsoft | 113/4788 | 58/511 | partial-overlap |
| cdn | download | 20/4788 | 25/1981 | partial-overlap |
| cdn | streaming | 60/4788 | 47/350 | partial-overlap |
| cdn | geolocation-!cn | 1046/4788 | 514/21852 | partial-overlap |
| cdn | geolocation-cn | 16/4788 | 9/13568 | partial-overlap |
| ai-!cn | apple-cn | 0/1105 | 0/304 | disjoint |
| ai-!cn | apple-cdn | 0/1105 | 0/159 | disjoint |
| ai-!cn | apple | 0/1105 | 0/1360 | disjoint |
| ai-!cn | microsoft-cdn | 0/1105 | 0/49 | disjoint |
| ai-!cn | microsoft-cn | 0/1105 | 0/189 | disjoint |
| ai-!cn | microsoft | 17/1105 | 12/511 | partial-overlap |
| ai-!cn | download | 10/1105 | 9/1981 | partial-overlap |
| ai-!cn | streaming | 0/1105 | 0/350 | disjoint |
| ai-!cn | geolocation-!cn | 68/1105 | 16/21852 | partial-overlap |
| ai-!cn | geolocation-cn | 0/1105 | 0/13568 | disjoint |
| apple-cn | apple-cdn | 210/304 | 158/159 | partial-overlap |
| apple-cn | apple | 238/304 | 13/1360 | partial-overlap |
| apple-cn | microsoft-cdn | 0/304 | 0/49 | disjoint |
| apple-cn | microsoft-cn | 0/304 | 0/189 | disjoint |
| apple-cn | microsoft | 0/304 | 0/511 | disjoint |
| apple-cn | download | 0/304 | 0/1981 | disjoint |
| apple-cn | streaming | 2/304 | 2/350 | partial-overlap |
| apple-cn | geolocation-!cn | 45/304 | 2/21852 | partial-overlap |
| apple-cn | geolocation-cn | 0/304 | 0/13568 | disjoint |
| apple-cdn | apple | 154/159 | 13/1360 | partial-overlap |
| apple-cdn | microsoft-cdn | 0/159 | 0/49 | disjoint |
| apple-cdn | microsoft-cn | 0/159 | 0/189 | disjoint |
| apple-cdn | microsoft | 0/159 | 0/511 | disjoint |
| apple-cdn | download | 0/159 | 0/1981 | disjoint |
| apple-cdn | streaming | 1/159 | 5/350 | partial-overlap |
| apple-cdn | geolocation-!cn | 35/159 | 2/21852 | partial-overlap |
| apple-cdn | geolocation-cn | 0/159 | 0/13568 | disjoint |
| apple | microsoft-cdn | 0/1360 | 0/49 | disjoint |
| apple | microsoft-cn | 0/1360 | 0/189 | disjoint |
| apple | microsoft | 0/1360 | 0/511 | disjoint |
| apple | download | 2/1360 | 2/1981 | partial-overlap |
| apple | streaming | 2/1360 | 8/350 | partial-overlap |
| apple | geolocation-!cn | 17/1360 | 5/21852 | partial-overlap |
| apple | geolocation-cn | 0/1360 | 0/13568 | disjoint |
| microsoft-cdn | microsoft-cn | 43/49 | 43/189 | partial-overlap |
| microsoft-cdn | microsoft | 47/49 | 3/511 | partial-overlap |
| microsoft-cdn | download | 35/49 | 4/1981 | partial-overlap |
| microsoft-cdn | streaming | 0/49 | 0/350 | disjoint |
| microsoft-cdn | geolocation-!cn | 0/49 | 0/21852 | disjoint |
| microsoft-cdn | geolocation-cn | 0/49 | 0/13568 | disjoint |
| microsoft-cn | microsoft | 59/189 | 7/511 | partial-overlap |
| microsoft-cn | download | 38/189 | 4/1981 | partial-overlap |
| microsoft-cn | streaming | 0/189 | 0/350 | disjoint |
| microsoft-cn | geolocation-!cn | 0/189 | 0/21852 | disjoint |
| microsoft-cn | geolocation-cn | 0/189 | 0/13568 | disjoint |
| microsoft | download | 27/511 | 55/1981 | partial-overlap |
| microsoft | streaming | 0/511 | 0/350 | disjoint |
| microsoft | geolocation-!cn | 15/511 | 3/21852 | partial-overlap |
| microsoft | geolocation-cn | 0/511 | 0/13568 | disjoint |
| download | streaming | 0/1981 | 0/350 | disjoint |
| download | geolocation-!cn | 577/1981 | 146/21852 | partial-overlap |
| download | geolocation-cn | 17/1981 | 5/13568 | partial-overlap |
| streaming | geolocation-!cn | 39/350 | 23/21852 | partial-overlap |
| streaming | geolocation-cn | 7/350 | 3/13568 | partial-overlap |
| geolocation-!cn | geolocation-cn | 86/21852 | 76/13568 | partial-overlap |

## Notable

- **lan × geolocation-!cn**: partial-overlap (A→B 4, B→A 4).
- **lan × geolocation-cn**: partial-overlap (A→B 7, B→A 3).
- **crypto × cdn**: partial-overlap (A→B 33, B→A 44).
- **crypto × microsoft**: partial-overlap (A→B 1, B→A 1).
- **crypto × download**: partial-overlap (A→B 1, B→A 1).
- **crypto × geolocation-!cn**: partial-overlap (A→B 6, B→A 4).
- **tiktok × cdn**: partial-overlap (A→B 10, B→A 7).
- **tiktok × geolocation-!cn**: partial-overlap (A→B 6, B→A 3).
- **cdn × ai-!cn**: partial-overlap (A→B 48, B→A 36).
- **cdn × apple-cdn**: partial-overlap (A→B 1, B→A 1).
- **cdn × apple**: partial-overlap (A→B 11, B→A 5).
- **cdn × microsoft-cdn**: partial-overlap (A→B 1, B→A 1).
- **cdn × microsoft-cn**: partial-overlap (A→B 5, B→A 5).
- **cdn × microsoft**: partial-overlap (A→B 113, B→A 58).
- **cdn × download**: partial-overlap (A→B 20, B→A 25).
- **cdn × streaming**: partial-overlap (A→B 60, B→A 47).
- **cdn × geolocation-!cn**: partial-overlap (A→B 1046, B→A 514).
- **cdn × geolocation-cn**: partial-overlap (A→B 16, B→A 9).
- **ai-!cn × microsoft**: partial-overlap (A→B 17, B→A 12).
- **ai-!cn × download**: partial-overlap (A→B 10, B→A 9).
- **ai-!cn × geolocation-!cn**: partial-overlap (A→B 68, B→A 16).
- **apple-cn × apple-cdn**: partial-overlap (A→B 210, B→A 158).
- **apple-cn × apple**: partial-overlap (A→B 238, B→A 13).
- **apple-cn × streaming**: partial-overlap (A→B 2, B→A 2).
- **apple-cn × geolocation-!cn**: partial-overlap (A→B 45, B→A 2).
- **apple-cdn × apple**: partial-overlap (A→B 154, B→A 13).
- **apple-cdn × streaming**: partial-overlap (A→B 1, B→A 5).
- **apple-cdn × geolocation-!cn**: partial-overlap (A→B 35, B→A 2).
- **apple × download**: partial-overlap (A→B 2, B→A 2).
- **apple × streaming**: partial-overlap (A→B 2, B→A 8).
- **apple × geolocation-!cn**: partial-overlap (A→B 17, B→A 5).
- **microsoft-cdn × microsoft-cn**: partial-overlap (A→B 43, B→A 43).
- **microsoft-cdn × microsoft**: partial-overlap (A→B 47, B→A 3).
- **microsoft-cdn × download**: partial-overlap (A→B 35, B→A 4).
- **microsoft-cn × microsoft**: partial-overlap (A→B 59, B→A 7).
- **microsoft-cn × download**: partial-overlap (A→B 38, B→A 4).
- **microsoft × download**: partial-overlap (A→B 27, B→A 55).
- **microsoft × geolocation-!cn**: partial-overlap (A→B 15, B→A 3).
- **download × geolocation-!cn**: partial-overlap (A→B 577, B→A 146).
- **download × geolocation-cn**: partial-overlap (A→B 17, B→A 5).
- **streaming × geolocation-!cn**: partial-overlap (A→B 39, B→A 23).
- **streaming × geolocation-cn**: partial-overlap (A→B 7, B→A 3).
- **geolocation-!cn × geolocation-cn**: partial-overlap (A→B 86, B→A 76).

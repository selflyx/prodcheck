# ProdCheck v0.4 visual comparison

I rendered the official Lighthouse 13.8.0 HTML from its checked-in `core/test/results/sample_v2.json` using its report generator. I opened the Apache-2.0 LICENSE and revisited the category, report, details, and utility renderers at revision `92b9d1fa61c4`. The ProdCheck side is a fresh offline `prodcheck demo` run on Cedar Desk. [Reference revision](https://github.com/GoogleChrome/lighthouse/tree/92b9d1fa61c4fd19869925292df48a488273f8f1) · [Attribution](../NOTICE)

| Light viewport | Opening screen | Expanded category audit |
| --- | --- | --- |
| Desktop, 1440 × 900 | [Side-by-side capture](compare/desktop-comparison.png) | [Side-by-side capture](compare/desktop-category-comparison.png) |
| Phone, 390 × 844 | [Side-by-side capture](compare/phone-comparison.png) | [Side-by-side capture](compare/phone-category-comparison.png) |

The reference puts navigable scores first, repeats the relevant gauge in each category, and uses short rows with context available on expansion. ProdCheck uses the same structure with its own palette and adds a compact request map and three fix priorities. The first draft still repeated audit titles for separate call sites and wrapped the first priority on a phone. The final report groups sites under one audit, shortens the row text, and keeps the full location and fix visible on expansion.

## 20-second visitor self-test

I held the opening screen for 20.02 seconds on desktop and 20.00 seconds on the phone, with no scrolling or disclosures opened. I could find the overall **64/100, Grade D**, plus **Reliability 68, Security 49, Cost 89, and Quality 49**. The three priorities were visible on both screens.

| Priority | What to fix |
| --- | --- |
| User → prompt | Send user text separately from model instructions. |
| Output → code | Check the shape of model replies and handle bad JSON. |
| API → model | Put a time limit on model requests. |

This was a timed self-test by the implementer. I then verified gauge links, map markers, keyboard expansion, source highlights and patch previews, the collapsed groups, themes, print, and both ungraded states in offline Chromium. Eleven audit rows preserve all thirteen demo finding locations.

[Desktop light](../docs/screenshot.png) · [Desktop dark](../docs/screenshot-dark.png) · [Phone light](../docs/screenshot-phone.png) · [Phone dark](../docs/screenshot-phone-dark.png)

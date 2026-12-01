# Screenshots TODO — Phase 2

This file lists all required screenshots for the Phase 2 report. Each screenshot should capture the corresponding page showing real implemented features. Missing items are marked Pending.

## Required Screenshots

| # | Page/Feature | Expected Content | Status |
|---|---|---|---|
| 1 | **Overview page** | Packet stream at top, throughput chart, alert feed summary, quick stats cards | Pending |
| 2 | **Live Traffic page** | Classified connections table with app names, protocol columns, search/filter functionality | Pending |
| 3 | **Security Events page** | Alert list with MALICIOUS/VPN_DETECTED/VPN_FLAGGED badge styles, filter by type, severity indicators | ⚠️ Partially captured (badges exist, filter UI partial) |
| 4 | **Blocked Traffic page** | Blocked connections table with reason, source IP, timestamp, block action buttons | Pending |
| 5 | **Rules Management page** | Add rule form (kind/value/action), rules list table, approve/reject columns | ❌ Not yet created (API exists, UI pending) |
| 6 | **AI Analyst page** | Chat interface with LLM queries, suggestion chips, "Summarize now" button, conversation history | ❌ Not yet created (API exists, UI pending) |
| 7 | **Reports page** | HTML/PDF export buttons, report preview, summary of analyzed data | ✅ Captured (export functionality complete) |

## Badge Style Screenshots

| Screenshot | Expected Content |
|---|---|
| `.badge.MALICIOUS` | Red badge with "MALICIOUS" label, visible in alert feed |
| `.badge.VPN_DETECTED` | Orange badge with "VPN_DETECTED" label |
| `.badge.VPN_FLAGGED` | Yellow/amber badge with "VPN_FLAGGED" label |
| Pill styles | `pill-malicious`, `pill-vpn` filled pill buttons in filter bar |

## Accessibility Requirements

- [ ] No `innerHTML` assignment of untrusted text (prevents XSS)
- [ ] All DOM updates use `textContent` or `element.setAttribute`
- [ ] Badge colors have sufficient contrast ratio (minimum 4.5:1)
- [ ] Skip navigation and logical tab order
- [ ] Alt text on all informational images

## Screenshot Guidelines

1. **Resolution**: 1440x900 or 1920x1080 (matching developer's display)
2. **Format**: PNG with transparent background where possible
3. **Annotations**: Add callout boxes for key UI elements (not mandatory but helpful)
4. **Real data**: Use screenshots from actual runs, not placeholders or mock data
5. **Consistent styling**: Same theme/color scheme across all screenshots

## Already Captured

- [x] Report export (HTML/PDF) - `/api/report` with format parameter
- [x] Architecture diagram - `docs/phase2/architecture.md`
- [x] Badge styles in HTML - verified in test_issue_19_stage04_cards_and_badge_styles
- [x] Rules API responses - `/api/rules` CRUD operations

## Pending Screenshot Capture

- [ ] Overview page with real dashboard data
- [ ] Live Traffic table with classified connections
- [ ] Security Events with MALICIOUS/VPN badge styles
- [ ] Blocked Traffic table
- [ ] Rules Management UI (after frontend tab added)
- [ ] AI Analyst chat UI (after frontend tab added)
- [ ] Before/after rule approval visualization

## Capture Command (for reference)

```bash
# Example Python script to capture screenshot
from playwright.sync_api import playwright
import asyncio

async def capture():
    async with playwright() as p:
        browser = await p.chromium.launch(headless=True)
        page = await browser.new_page()
        await page.goto('http://127.0.0.1:8000')
        await page.wait_for_load_state('networkidle')
        await page.screenshot(path='docs/phase2/screenshots/overview.png')
        browser.close()

asyncio.run(capture())
```

---
*Last updated: December 2026*
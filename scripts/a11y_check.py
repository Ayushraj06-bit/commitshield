"""Accessibility audit: axe-core (WCAG 2.1 A/AA) on every dashboard page, dark and light, using mock data.

Run with the Compose stack up (the frontend container serves the app on the compose network):

    docker run --rm --network majorproject_default -v "$PWD/scripts:/work" -w /work       mcr.microsoft.com/playwright/python:v1.63.0-noble       sh -c "pip install -q --break-system-packages playwright==1.63.0 && python3 a11y_check.py"

(The network is named after the project folder: check `docker network ls`.)
"""
import asyncio, json
from playwright.async_api import async_playwright
BASE = "http://frontend:5173"
PAGES = ["/login", "/", "/repositories", "/repositories/1", "/scans/106", "/scans/106?finding=1", "/repositories/1/policy",
         "/exceptions", "/audit", "/settings"]
async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch()
        results = {}
        for theme in ("dark", "light"):
            ctx = await b.new_context(viewport={"width": 1440, "height": 900}, reduced_motion="reduce")
            # Set explicitly: without a saved choice the app follows the OS preference.
            await ctx.add_init_script(f"sessionStorage.setItem('cs-mock','1'); localStorage.setItem('cs-theme','{theme}');")
            page = await ctx.new_page()
            for path in PAGES:
                await page.goto(BASE + path)
                await page.wait_for_timeout(2500)
                await page.add_script_tag(url="https://cdn.jsdelivr.net/npm/axe-core@4.10.3/axe.min.js")
                r = await page.evaluate("async () => (await axe.run(document, {runOnly: ['wcag2a','wcag2aa','wcag21a','wcag21aa']})).violations.flatMap(v => v.nodes.map(n => ({id: v.id, impact: v.impact, n: 1, sample: n.html.slice(0, 90), summary: ((n.any[0]||{}).data ? JSON.stringify([(n.any[0].data.fgColor), (n.any[0].data.bgColor), n.any[0].data.contrastRatio]) : '')})))")
                for v in r:
                    key = (theme, v["summary"])
                    results.setdefault(key, {"impact": v["impact"], "pages": [], "sample": v["sample"], "summary": v["summary"]})
                    results[key]["pages"].append(f"{path}({v['n']})")
            await ctx.close()
        await b.close()
    if not results:
        print("axe: no WCAG 2.1 A/AA violations")
    for (theme, rule), v in sorted(results.items()):
        print(f"[{theme}] {rule} ({v['impact']}) on {', '.join(v['pages'])}\n   e.g. {v['sample']}\n   {v['summary']}")
asyncio.run(main())

"""Run with python -m scripts.qa_page_load (Playwright, installed Chrome, dashboard QA dependencies)."""

import json
import multiprocessing as mp
import tempfile
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright
from scripts.qa_dashboard_cpu import serve


def benchmark(port):
    url = f"http://127.0.0.1:{port}/"
    with sync_playwright() as driver:
        browser = driver.chromium.launch(channel="chrome", headless=True)
        print("Chrome", browser.version, flush=True)
        for pair in range(1, 6):
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            context.add_init_script("""window.vitals={lcp:0,cls:0,events:{}};
                let start=-Infinity,last=-Infinity,sum=0;
                new PerformanceObserver(list=>{for(const e of list.getEntries())
                    vitals.lcp=e.startTime}).observe({type:'largest-contentful-paint',buffered:true});
                new PerformanceObserver(list=>{for(const e of list.getEntries()){
                    if(e.hadRecentInput) continue;
                    if(e.startTime-last>=1000 || e.startTime-start>=5000){sum=0;start=e.startTime}
                    last=e.startTime;sum+=e.value;vitals.cls=Math.max(vitals.cls,sum)
                }}).observe({type:'layout-shift',buffered:true});
                new PerformanceObserver(list=>{for(const e of list.getEntries()) if(e.interactionId)
                    vitals.events[e.interactionId]=Math.max(vitals.events[e.interactionId]||0,e.duration)
                }).observe({type:'event',buffered:true,durationThreshold:16});
                new PerformanceObserver(list=>{for(const e of list.getEntries()) if(e.interactionId)
                    vitals.events[e.interactionId]=Math.max(vitals.events[e.interactionId]||0,e.duration)
                }).observe({type:'first-input',buffered:true});""")
            page = context.new_page()
            failures = []
            statuses = {}
            def record_response(response):
                location = urlsplit(response.url)
                if location.hostname == "127.0.0.1" and location.path.startswith("/api/"):
                    statuses.setdefault(location.path, response.status)
                elif response.status >= 400:
                    failures.append([location.hostname, response.status])

            page.on("response", record_response)
            page.on("requestfailed", lambda r: failures.append([urlsplit(r.url).hostname, r.failure]))
            for visit in ("first", "reload"):
                failures.clear()
                statuses.clear()
                response = page.goto(url) if visit == "first" else page.reload()
                assert response and response.ok, "Document load failed"
                page.wait_for_function("""() => performance.getEntriesByType('navigation')[0].loadEventEnd > 0
                    && performance.getEntriesByName('first-contentful-paint').length > 0
                    && ['/api/connections','/api/events','/api/stats'].every(path =>
                        performance.getEntriesByName(location.origin + path).some(r => r.responseEnd > 0))""")
                timing = page.evaluate("""() => {
                    const nav = performance.getEntriesByType('navigation')[0];
                    const apiEnds = ['/api/connections','/api/events','/api/stats'].map(path =>
                        performance.getEntriesByName(location.origin + path)[0].responseEnd);
                    return {ttfb: nav.responseStart, dom: nav.domContentLoadedEventEnd,
                        fcp: performance.getEntriesByName('first-contentful-paint')[0].startTime,
                        load: nav.loadEventEnd, apiResponses: Math.max(...apiEnds),
                        d3Available: typeof d3 !== 'undefined'};
                }""")
                assert all(statuses.get(path) == 200 for path in
                           ("/api/connections", "/api/events", "/api/stats")), statuses
                page.wait_for_function("vitals.lcp > 0")
                page.locator("#btn-pause").click()
                page.locator("#bpf-filter").press_sequentially("DNS")
                page.locator("#tab-map").click()
                page.locator("#tab-charts").click()
                page.wait_for_timeout(1200)
                timing.update(page.evaluate("""() => ({lcp:vitals.lcp,cls:vitals.cls,
                    interactionMaxMs:Math.max(0,...Object.values(vitals.events))})"""))
                print(json.dumps(dict(pair=pair, visit=visit, failures=failures, **timing)), flush=True)
            context.close()
        browser.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="qa-page-") as directory:
        receive, send = mp.Pipe(duplex=False)
        stop = mp.Event()
        child = mp.Process(target=serve, args=(directory, send, stop))
        child.start()
        send.close()
        try:
            if not receive.poll(20):
                raise TimeoutError("Dashboard startup timed out")
            benchmark(receive.recv())
        finally:
            stop.set()
            child.join(5)
            if child.is_alive():
                child.terminate()
                child.join()
            receive.close()

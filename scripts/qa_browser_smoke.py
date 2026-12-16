"""Browser regression against an isolated server. Set QA_BROWSER and optionally QA_AXE."""
import multiprocessing as mp
import os
from pathlib import Path
import tempfile

from playwright.sync_api import sync_playwright, expect
from scripts.qa_dashboard_cpu import serve


def smoke(port):
    origin = f"http://127.0.0.1:{port}"
    with sync_playwright() as driver:
        name = os.getenv("QA_BROWSER", "chrome")
        browser = (driver.chromium.launch(channel="chrome") if name == "chrome"
                   else getattr(driver, name).launch())
        for width, height in [(1440, 900), (768, 1024), (390, 844)]:
            context = browser.new_context(viewport={"width": width, "height": height})
            context.tracing.start(screenshots=True, snapshots=True)
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.route("https://**/*", lambda route: route.abort())
            try:
                page.goto(origin)
                snapshot = page.evaluate("""() => new Promise((resolve, reject) => {
                    const ws = new WebSocket(location.origin.replace('http:', 'ws:') + '/ws');
                    const timer = setTimeout(() => {ws.close(); reject(Error('snapshot timeout'))}, 5000);
                    ws.onmessage = e => {clearTimeout(timer); ws.close(); resolve(JSON.parse(e.data))};
                    ws.onerror = () => {clearTimeout(timer); reject(Error('WebSocket failed'))};
                })""")
                assert isinstance(snapshot["total_packets"], int)
                expect(page.locator("#pkt-tbody")).to_contain_text("No packets captured")
                page.locator("#tab-charts").focus()
                page.keyboard.press("ArrowRight")
                expect(page.locator("#tab-map")).to_be_focused()
                expect(page.locator("#panel-map")).to_contain_text("unavailable offline")
                page.locator("#tab-charts").click()
                page.locator("#btn-pause").click()
                expect(page.locator("#btn-pause")).to_have_attribute("aria-pressed", "true")
                if os.getenv("QA_AXE"):
                    page.add_script_tag(path=os.environ["QA_AXE"])
                    violations = page.evaluate("""async () => (await axe.run(document, {
                        runOnly:{type:'tag', values:['wcag2a','wcag2aa','wcag21aa','wcag22aa']}
                    })).violations.map(v => [v.id, v.nodes.map(n=>n.target)])""")
                    assert not violations, violations
                assert not errors, errors
                print(name, width, "passed", flush=True)
            except Exception:
                artifacts = Path("build-browser-evidence")
                artifacts.mkdir(exist_ok=True)
                page.screenshot(path=str(artifacts / f"{name}-{width}.png"))
                context.tracing.stop(path=str(artifacts / f"{name}-{width}.zip"))
                raise
            finally:
                context.close()
        browser.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        receive, send = mp.Pipe(False)
        stop = mp.Event()
        process = mp.Process(target=serve, args=(directory, send, stop))
        process.start()
        send.close()
        try:
            if not receive.poll(20):
                raise TimeoutError("Dashboard startup")
            smoke(receive.recv())
        finally:
            stop.set()
            process.join(5)
            if process.is_alive():
                process.terminate()
                process.join()

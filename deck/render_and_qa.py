import os
import subprocess
import sys
from pathlib import Path
import pymupdf
from playwright.sync_api import sync_playwright

os.environ["CUDA_VISIBLE_DEVICES"] = ""

ROOT = Path(r"C:\Users\user\Desktop\work\수익실행_202612\starknet-seed-25k")
HTML_PATH = ROOT / "deck" / "deck.html"
RELEASE_DIR = ROOT / "release"
PDF_PATH = RELEASE_DIR / "WebinStudio_StarkAgentVault_SeedGrant_Deck.pdf"
QA_PNG_DIR = Path(r"C:\Users\user\.gemini\antigravity\brain\b817520f-56f9-4189-9e8c-e0bbf1a3f609\scratch\pdf_qa")
CHROME_BIN = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

RELEASE_DIR.mkdir(parents=True, exist_ok=True)
QA_PNG_DIR.mkdir(parents=True, exist_ok=True)

# 1. Measure exact DOM overflow for every slide in headless Chromium (CPU-only)
print("=== STEP 1: DOM OVERFLOW CHECK (1280x720) ===")
overflow_count = 0
with sync_playwright() as p:
    browser = p.chromium.launch(
        executable_path=CHROME_BIN,
        headless=True,
        args=["--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage"],
    )
    page = browser.new_page(viewport={"width": 1280, "height": 720})
    page.goto(HTML_PATH.as_uri(), wait_until="networkidle")
    results = page.evaluate("""
      () => Array.from(document.querySelectorAll('.slide')).map((el, idx) => {
        const rect = el.getBoundingClientRect();
        const overflowY = el.scrollHeight - el.clientHeight;
        const overflowX = el.scrollWidth - el.clientWidth;
        return {
          slide: idx + 1,
          clientW: el.clientWidth,
          clientH: el.clientHeight,
          scrollW: el.scrollWidth,
          scrollH: el.scrollHeight,
          overflowX,
          overflowY,
          rectW: Math.round(rect.width),
          rectH: Math.round(rect.height),
        };
      })
    """)
    browser.close()

for r in results:
    status = "OK" if r["overflowX"] <= 0 and r["overflowY"] <= 0 else "OVERFLOW"
    if status != "OK":
        overflow_count += 1
    print(
        f"Slide {r['slide']}: {r['clientW']}x{r['clientH']} "
        f"(scroll {r['scrollW']}x{r['scrollH']}, dX={r['overflowX']}, dY={r['overflowY']}) -> {status}"
    )

print(f"OVERFLOW_SUMMARY: {overflow_count}/{len(results)}")

# 2. Render print-ready PDF via Headless Chrome (--disable-gpu)
print("=== STEP 2: RENDER PDF VIA HEADLESS CHROME ===")
cmd = [
    CHROME_BIN,
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    "--disable-software-rasterizer",
    "--no-pdf-header-footer",
    f"--print-to-pdf={PDF_PATH}",
    HTML_PATH.as_uri(),
]
proc = subprocess.run(cmd, capture_output=True, text=True)
if proc.returncode != 0 or not PDF_PATH.exists():
    print("CHROME_STDERR:", proc.stderr)
    sys.exit(1)

print(f"PDF_CREATED: {PDF_PATH} ({PDF_PATH.stat().st_size} bytes)")

# 3. Verify PDF page count, dimensions, and rasterize each page to PNG for visual inspection
print("=== STEP 3: RASTERIZE ACTUAL PDF PAGES VIA PYMUPDF ===")
doc = pymupdf.open(str(PDF_PATH))
print(f"PDF_PAGE_COUNT: {len(doc)}")
for i, page in enumerate(doc):
    rect = page.rect
    ratio = rect.width / rect.height
    out_png = QA_PNG_DIR / f"slide_{i+1}.png"
    pix = page.get_pixmap(dpi=150)
    pix.save(str(out_png))
    print(f"Page {i+1}: {rect.width:.1f}x{rect.height:.1f}pt (ratio={ratio:.3f}) -> {out_png}")
doc.close()

if overflow_count > 0 or len(results) != 8:
    sys.exit(2)

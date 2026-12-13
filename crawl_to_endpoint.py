import queue
import asyncio
import threading
from urllib.parse import urlparse, urlunparse, urljoin, parse_qsl

from playwright.async_api import async_playwright
from PyQt5.QtCore import QThread, pyqtSignal

from endpoint_model import (
    Parameter, Form, Endpoint,
    ParamLocation, InputType, HttpMethod,
)

STATIC_EXT = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp",
    ".css", ".js", ".map", ".woff", ".woff2", ".ttf", ".eot",
    ".pdf", ".zip", ".rar", ".7z", ".gz", ".mp3", ".mp4", ".avi", ".mov",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", "setup.php", "security.php", 
)

# Loại tài nguyên bị chặn để trang tải nhanh hơn (không ảnh hưởng việc lấy link/form)
BLOCKED_RESOURCES = {"image", "media", "font", "stylesheet"}

EXTRACT_FORMS_JS = """() => {
    function cssPath(el) {
        if (!(el instanceof Element)) return '';
        const path = [];
        while (el && el.nodeType === Node.ELEMENT_NODE) {
            let selector = el.nodeName.toLowerCase();
            if (el.id) {
                selector += '#' + CSS.escape(el.id);
                path.unshift(selector);
                break;
            }
            let sib = el, nth = 1;
            while (sib = sib.previousElementSibling) {
                if (sib.nodeName.toLowerCase() === el.nodeName.toLowerCase()) nth++;
            }
            selector += `:nth-of-type(${nth})`;
            path.unshift(selector);
            el = el.parentElement;
        }
        return path.join(' > ');
    }

    function describeInput(el) {
        const tag = el.tagName.toLowerCase();
        const itype = tag === 'select' ? 'select'
                    : tag === 'textarea' ? 'textarea'
                    : (el.getAttribute('type') || 'text').toLowerCase();
        return {
            name: el.getAttribute('name') || '',
            id: el.id || '',
            type: itype,
            value: el.value !== undefined ? String(el.value) : '',
            required: el.hasAttribute('required'),
            placeholder: el.getAttribute('placeholder') || '',
            accept: el.getAttribute('accept') || '',
            multiple: el.hasAttribute('multiple'),
            selector: cssPath(el),
        };
    }

    const forms = Array.from(document.querySelectorAll('form')).map(f => ({
        action: f.action,
        method: (f.getAttribute('method') || 'GET').toUpperCase(),
        enctype: f.getAttribute('enctype') || 'application/x-www-form-urlencoded',
        selector: cssPath(f),
        inputs: Array.from(f.querySelectorAll('input, select, textarea')).map(describeInput),
    }));

    const domInputs = Array.from(document.querySelectorAll('input, select, textarea'))
        .filter(el => !el.closest('form'))
        .map(describeInput);

    return { forms, domInputs };
}"""

def normalize_url(url: str):
    """Chuẩn hoá URL, trả về None nễu ko hợp lệ
    Trả về URL đã chuẩn hóa các thành phần"""
    try:
        p = urlparse(url.strip())
    except ValueError:
        return None
    if p.scheme not in ("http", "https") or not p.netloc:
        return None

    path = p.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    if path.lower().endswith(STATIC_EXT):
        return None

    fragment = p.fragment if p.fragment.startswith(("/", "!")) else ""
    return urlunparse((p.scheme.lower(), p.netloc.lower(), path, p.params, p.query, fragment))


def _safe_input_type(raw: str) -> InputType:
    try:
        return InputType(raw.lower())
    except ValueError:
        return InputType.UNKNOWN


def _safe_method(raw: str) -> HttpMethod:
    try:
        return HttpMethod(raw.upper())
    except ValueError:
        return HttpMethod.GET


def build_endpoint(url: str, depth: int, status_code, content_type,
                    forms_raw: list, dom_inputs_raw: list = None) -> Endpoint:
    """Ghép dữ liệu thô lấy từ trang (query string trên URL + forms_raw/dom_inputs_raw
    từ JS) thành một object Endpoint theo model dùng chung với các module fuzzing."""

    # --- parameter độc lập: suy từ query string của URL ---
    # keep_blank_values=True: ?id=&name=alice vẫn phải giữ "id" (giá trị rỗng),
    # vì mặc định parse_qsl sẽ loại bỏ hẳn tham số có giá trị rỗng.
    query_params = [
        Parameter(name=k, location=ParamLocation.QUERY, value=v, input_type=InputType.TEXT)
        for k, v in parse_qsl(urlparse(url).query, keep_blank_values=True)
    ]

    # --- parameter độc lập: input/select/textarea KHÔNG nằm trong form nào ---
    dom_params = []
    for el in (dom_inputs_raw or []):
        name = el.get("name") or el.get("id") or ""
        if not name:
            continue  # không có cách nào tham chiếu lại input này, bỏ qua
        attrs = {}
        if el.get("required"):
            attrs["required"] = True
        if el.get("placeholder"):
            attrs["placeholder"] = el["placeholder"]
        if el.get("accept"):
            attrs["accept"] = el["accept"]
        if el.get("multiple"):
            attrs["multiple"] = True
        if el.get("selector"):
            attrs["selector"] = el["selector"]

        dom_params.append(Parameter(
            name=name,
            location=ParamLocation.DOM,
            value=el.get("value") or None,
            input_type=_safe_input_type(el.get("type", "text")),
            attributes=attrs,
        ))

    # --- forms ---
    forms: list[Form] = []
    for f in forms_raw:
        action = normalize_url(f.get("action", "")) or f.get("action", "") or url
        params = []
        for el in f.get("inputs", []):
            name = el.get("name", "")
            if not name:
                continue  # input không có name thì không gửi được lên server, bỏ qua
            attrs = {}
            if el.get("required"):
                attrs["required"] = True
            if el.get("placeholder"):
                attrs["placeholder"] = el["placeholder"]
            if el.get("accept"):
                attrs["accept"] = el["accept"]
            if el.get("multiple"):
                attrs["multiple"] = True

            params.append(Parameter(
                name=name,
                location=ParamLocation.FORM,
                value=el.get("value") or None,
                input_type=_safe_input_type(el.get("type", "text")),
                attributes=attrs,
            ))

        forms.append(Form(
            action=action,
            method=_safe_method(f.get("method", "GET")),
            enctype=f.get("enctype", "application/x-www-form-urlencoded"),
            selector=f.get("selector"),
            parameters=params,
        ))

    metadata = {"depth": depth}
    if status_code is not None:
        metadata["status_code"] = status_code
    if content_type is not None:
        metadata["content_type"] = content_type

    return Endpoint(
        url=url,
        parameters=query_params + dom_params,
        forms=forms,
        metadata=metadata,
    )


class CrawlerThread(QThread):
    """Điều phối: K thread con, mỗi thread 1 event loop asyncio + 1 Chromium + M tab.
    Mỗi trang được build thẳng thành Endpoint ngay trong bước crawl (cùng 1 lần
    page.goto(), không mở lại trang lần hai)."""

    log = pyqtSignal(str)
    endpoint_found = pyqtSignal(object)   # phát ra Endpoint đã build xong
    progress = pyqtSignal(int, int)

    def __init__(self, start_url, max_depth, num_browsers, tabs_per_browser, max_pages):
        super().__init__()
        self.start_url = start_url
        self.max_depth = max_depth
        self.num_browsers = num_browsers
        self.tabs_per_browser = tabs_per_browser
        self.max_pages = max_pages
        self.is_running = True

    def stop(self):
        self.is_running = False

    # ---------- điều phối ----------
    def run(self):
        target = self.start_url
        if not target.startswith("http"):
            target = "http://" + target
        target = normalize_url(target)
        if target is None:
            self.log.emit("<span style='color:red;'>[-] URL không hợp lệ.</span>")
            return

        self.base_domain = urlparse(target).netloc

        self.q = queue.Queue()
        self.lock = threading.Lock()
        self.visited = {target}
        self.pending = 1
        self.scanned = 0

        self.q.put((target, 0))

        threads = [
            threading.Thread(target=self._thread_main, args=(i + 1,), daemon=True)
            for i in range(self.num_browsers)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.log.emit("<b style='color:green;'>[*] Đã dừng quét.</b>")

    def _thread_main(self, bid: int):
        try:
            asyncio.run(self._engine(bid))
        except Exception as e:
            self.log.emit(
                f"<span style='color:red;'>[-] Browser {bid} lỗi: {e}</span>"
                f"<br><i>(Đã chạy 'playwright install chromium' chưa?)</i>"
            )

    async def _engine(self, bid: int):
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            context = await browser.new_context()
            await context.route("**/*", self._route_handler)

            tasks = [
                asyncio.create_task(self._worker(context, f"{bid}.{i + 1}"))
                for i in range(self.tabs_per_browser)
            ]
            await asyncio.gather(*tasks, return_exceptions=True)

            await context.close()
            await browser.close()

    @staticmethod
    async def _route_handler(route):
        if route.request.resource_type in BLOCKED_RESOURCES:
            await route.abort()
        else:
            await route.continue_()

    # ---------- worker: 1 tab ----------
    async def _worker(self, context, wid: str):
        page = await context.new_page()
        try:
            while self.is_running:
                try:
                    url, depth = self.q.get_nowait()
                except queue.Empty:
                    with self.lock:
                        if self.pending == 0:
                            break
                    await asyncio.sleep(0.05)
                    continue

                try:
                    await self._process(page, url, depth, wid)
                except Exception as e:
                    msg = str(e).splitlines()[0] if str(e) else type(e).__name__
                    self.log.emit(f"<span style='color:red;'>[-] W{wid} lỗi {url}: {msg}</span>")
                finally:
                    with self.lock:
                        self.pending -= 1
        finally:
            await page.close()

    # ---------- xử lý 1 URL: mở trang 1 lần, lấy cả link lẫn form ----------
    async def _process(self, page, url: str, depth: int, wid: str):
        with self.lock:
            self.scanned += 1
            scanned, found = self.scanned, len(self.visited)
        self.progress.emit(scanned, found)
        self.log.emit(f"[W{wid}] (Depth {depth}) {url}")

        response = await page.goto(url, timeout=15000, wait_until="domcontentloaded")
        status_code = response.status if response else None
        content_type = response.headers.get("content-type") if response else None
        
        #Tầng 1: Kiểm tra domain, redirect
        final_url = normalize_url(page.url) or page.url
        if urlparse(final_url).netloc != self.base_domain:
            self.log.emit(f"[W{wid}] (bỏ qua - ngoài domain) {url} → {final_url}")
            return
        
        if final_url != url:
            self.log.emit(f"[W{wid}] (redirect) {url} → {final_url}")
            with self.lock:
                if final_url in self.visited:
                    return
                self.visited.add(final_url)

        #Tâng 2: Phân loại theo status_code
        if status_code in (404, 410):
            return
        if status_code is not None and status_code >= 400:
            endpoint = build_endpoint(final_url, depth, status_code, content_type, [], [])
            self.endpoint_found.emit(endpoint)
            return
        
        #Tâng 3: Phân loại theo content_type
        ct_mime = (content_type or "").split(";")[0].strip().lower()
        is_html = ct_mime in ("", "text/html", "application/xhtml+xml")
        is_other_text = (
            ct_mime.startswith("text/")
            or ct_mime in ("application/json", "application/xml", "application/javascript")
            or ct_mime.endswith(("+json", "+xml"))
        )
        
        if not is_html:
            if is_other_text or "?" in final_url:
                endpoint = build_endpoint(final_url, depth, status_code, content_type, [], [])
                self.endpoint_found.emit(endpoint)
            return
        
        #Tầng 4: còn status_code < 400 và content_type là HTML
        # Chờ DOM render
        try:
            await page.wait_for_selector("a[href], form", timeout=3000)
        except Exception:
            pass
        await page.wait_for_timeout(300)

        #Lấy form + input
        try:
            extracted = await page.evaluate(EXTRACT_FORMS_JS)
        except Exception:
            extracted = {}
        forms_raw = extracted.get("forms", [])
        dom_inputs_raw = extracted.get("domInputs", [])

        endpoint = build_endpoint(final_url, depth, status_code, content_type, forms_raw, dom_inputs_raw)
        self.endpoint_found.emit(endpoint)

        if depth >= self.max_depth:
            return

        hrefs = await page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)")

        for href in hrefs:
            full_url = normalize_url(urljoin(final_url, href))
            if full_url is None or urlparse(full_url).netloc != self.base_domain:
                continue

            with self.lock:
                if full_url in self.visited:
                    continue
                if len(self.visited) >= self.max_pages:
                    break
                self.visited.add(full_url)
                self.pending += 1
                found = len(self.visited)

            self.q.put((full_url, depth + 1))
            self.progress.emit(self.scanned, found)

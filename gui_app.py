import sys
import json

from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QVBoxLayout, QHBoxLayout, QWidget,
    QPushButton, QLineEdit, QTextEdit, QLabel, QSpinBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QFileDialog, QSplitter,
    QTabWidget,
)

from endpoint_model import Endpoint, EndpointCollection
from crawl_to_endpoint import CrawlerThread
from feature_sqli import SQLiThread


SQLI_MODES = ["Error-based", "UNION-based", "Boolean-based", "Time-based"]
DEFAULT_BROWSERS = 2
DEFAULT_TABS_PER_BROWSER = 3
DEFAULT_SQLI_WORKERS = 2
DEFAULT_SQLI_CONCURRENCY = 3


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Fuzzing SQLi")
        self.resize(2300, 1400)

        self.crawler_thread: CrawlerThread | None = None
        self.sqli_thread: SQLiThread | None = None
        self.endpoints: list[Endpoint] = []

        self._build_ui()
        self._wire_events()

    def _build_ui(self):
        self.url_input = QLineEdit()
        self.url_input.setFixedWidth(1200)
        self.url_input.setPlaceholderText("Nhập URL (VD: http://localhost:3000/#/)")

        self.depth_spin = self._spin(0, 10, 2)
        self.max_pages_spin = self._spin(1, 100000, 500)

        self.btn_start = QPushButton("Bắt đầu Crawl")
        self.btn_stop = QPushButton("Dừng Crawl")
        self.btn_stop.setEnabled(False)

        crawl_row = QHBoxLayout()
        crawl_row.addWidget(QLabel("URL:"))
        crawl_row.addWidget(self.url_input)
        crawl_row.addStretch(1)
        for text, w in (("Depth:", self.depth_spin), ("Tối đa:", self.max_pages_spin)):
            crawl_row.addWidget(QLabel(text))
            crawl_row.addWidget(w)
        crawl_row.addWidget(self.btn_start)
        crawl_row.addWidget(self.btn_stop)

        self.sqli_scan_buttons: dict[str, QPushButton] = {}
        for mode in SQLI_MODES:
            self.sqli_scan_buttons[mode] = QPushButton(mode)
        self._set_sqli_buttons_enabled(False)

        self.btn_sqli_stop = QPushButton("Dừng SQLi")
        self.btn_sqli_stop.setEnabled(False)
        self.sqli_candidate_label = QLabel("Ứng viên SQLi: 0")

        sqli_row = QHBoxLayout()
        sqli_row.addWidget(self.sqli_candidate_label)
        sqli_row.addStretch(1)
        for mode in SQLI_MODES:
            sqli_row.addWidget(self.sqli_scan_buttons[mode])
        sqli_row.addWidget(self.btn_sqli_stop)

        self.table_endpoints = QTableWidget(0, 3)
        self.table_endpoints.setHorizontalHeaderLabels(["Depth", "URL", "Status"])
        self.table_endpoints.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.table_endpoints.setEditTriggers(QTableWidget.NoEditTriggers)

        self.tabs = QTabWidget()
        self.tabs.addTab(self.table_endpoints, "Endpoints")

        self.sqli_tables: dict[str, QTableWidget] = {}
        for mode in SQLI_MODES:
            table = QTableWidget(0, 3)
            table.setHorizontalHeaderLabels(["URL", "Payload / Field", "Loại phát hiện"])
            table.setColumnWidth(1, 500)
            table.setColumnWidth(2, 700)
            table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
            table.setEditTriggers(QTableWidget.NoEditTriggers)
            self.sqli_tables[mode] = table
            self.tabs.addTab(table, mode)

        self.log_box = QTextEdit()
        self.log_box.setReadOnly(True)

        splitter = QSplitter(Qt.Vertical)
        splitter.addWidget(self.tabs)
        splitter.addWidget(self.log_box)
        splitter.setSizes([450, 200])

        self.status_label = QLabel("Đã quét: 0 | Đã phát hiện: 0 | SQLi tìm thấy: 0")
        self.btn_export = QPushButton("Xuất endpoints.json")
        bottom = QHBoxLayout()
        bottom.addWidget(self.status_label, 1)
        bottom.addWidget(self.btn_export)

        layout = QVBoxLayout()
        layout.addLayout(crawl_row)
        layout.addLayout(sqli_row)
        layout.addWidget(splitter, 1)
        layout.addLayout(bottom)
        container = QWidget()
        container.setLayout(layout)
        self.setCentralWidget(container)

        self.sqli_found_count = 0

    @staticmethod
    def _spin(lo, hi, val):
        s = QSpinBox()
        s.setRange(lo, hi)
        s.setValue(val)
        return s

    def _wire_events(self):
        self.btn_start.clicked.connect(self.start_crawler)
        self.btn_stop.clicked.connect(self.stop_crawler)
        for mode, btn in self.sqli_scan_buttons.items():
            btn.clicked.connect(lambda checked=False, m=mode: self.start_sqli_scan(m))
        self.btn_sqli_stop.clicked.connect(self.stop_sqli_scan)
        self.btn_export.clicked.connect(self.export_endpoints)

    def start_crawler(self):
        url = self.url_input.text().strip()
        if not url:
            self.log_box.append("<span style='color:red;'>Vui lòng nhập URL!</span>")
            return

        self.table_endpoints.setRowCount(0)
        for table in self.sqli_tables.values():
            table.setRowCount(0)
        self.tabs.setCurrentWidget(self.table_endpoints)

        self.log_box.clear()
        self.endpoints = []
        self.sqli_found_count = 0
        self._refresh_status()
        self._refresh_sqli_candidate_label()

        self.btn_start.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self._set_sqli_buttons_enabled(False)

        nb, nt = DEFAULT_BROWSERS, DEFAULT_TABS_PER_BROWSER
        self.log_box.append(
            f"<b>Bắt đầu: {url} | depth={self.depth_spin.value()} | "
        )

        self.crawler_thread = CrawlerThread(
            url, self.depth_spin.value(), nb, nt, self.max_pages_spin.value()
        )
        self.crawler_thread.log.connect(self.log_box.append)
        self.crawler_thread.endpoint_found.connect(self.add_endpoint)
        self.crawler_thread.progress.connect(self.update_progress)
        self.crawler_thread.finished.connect(self.on_crawl_finished)
        self.crawler_thread.start()

    def stop_crawler(self):
        if self.crawler_thread and self.crawler_thread.isRunning():
            self.crawler_thread.stop()
            self.btn_stop.setEnabled(False)
            self.log_box.append("<i>Đang dừng crawl, vui lòng đợi các tab hoàn tất...</i>")

    def on_crawl_finished(self):
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self._set_sqli_buttons_enabled(True)

    def add_endpoint(self, endpoint: Endpoint):
        self.endpoints.append(endpoint)
        row = self.table_endpoints.rowCount()
        self.table_endpoints.insertRow(row)
        self.table_endpoints.setItem(row, 0, QTableWidgetItem(str(endpoint.depth)))
        self.table_endpoints.setItem(row, 1, QTableWidgetItem(endpoint.url))
        self.table_endpoints.setItem(row, 2, QTableWidgetItem(str(endpoint.status_code or "")))
        self._refresh_sqli_candidate_label()

    def update_progress(self, scanned: int, found: int):
        self._scanned, self._found = scanned, found
        self._refresh_status()

    def _refresh_sqli_candidate_label(self):
        n = len(EndpointCollection(self.endpoints).candidates_for_sqli())
        self.sqli_candidate_label.setText(f"Ứng viên SQLi: {n}")

    def _set_sqli_buttons_enabled(self, enabled: bool):
        for btn in self.sqli_scan_buttons.values():
            btn.setEnabled(enabled)

    def start_sqli_scan(self, mode: str):
        if not self.endpoints:
            self.log_box.append("<span style='color:red;'>Chưa có endpoint nào để quét SQLi.</span>")
            return

        candidates = EndpointCollection(self.endpoints).candidates_for_sqli()
        if len(candidates) == 0:
            self.log_box.append("<span style='color:orange;'>Không có endpoint nào có tham số để fuzz SQLi.</span>")
            return

        target_table = self.sqli_tables[mode]
        target_table.setRowCount(0)
        self.tabs.setCurrentWidget(target_table)

        self._sqli_scanned = 0
        self._sqli_total = 0
        self.sqli_found_count = sum(t.rowCount() for t in self.sqli_tables.values())
        self._refresh_status()

        self._set_sqli_buttons_enabled(False)
        self.btn_sqli_stop.setEnabled(True)
        self.btn_start.setEnabled(False)
        self.btn_stop.setEnabled(False)

        nw = DEFAULT_SQLI_WORKERS
        nc = DEFAULT_SQLI_CONCURRENCY
        self.log_box.append(
            f"<b> </b>"
        )

        self.sqli_thread = SQLiThread(
            candidates,
            scan_mode=mode,
            num_workers=nw,
            concurrency_per_worker=nc,
        )
        self.sqli_thread.log_process.connect(self.log_box.append)
        self.sqli_thread.ket_qua_scan.connect(self.add_sqli_result)
        self.sqli_thread.progress.connect(self.update_sqli_progress)
        self.sqli_thread.hoan_thanh.connect(self.on_sqli_finished)
        self.sqli_thread.start()

    def stop_sqli_scan(self):
        if self.sqli_thread and self.sqli_thread.isRunning():
            self.sqli_thread.stop()
            self.btn_sqli_stop.setEnabled(False)
            self.log_box.append("<i>Đang dừng quét SQLi, vui lòng đợi...</i>")

    def on_sqli_finished(self):
        self._set_sqli_buttons_enabled(True)
        self.btn_sqli_stop.setEnabled(False)
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)

    def update_sqli_progress(self, scanned: int, total: int):
        self._sqli_scanned, self._sqli_total = scanned, total
        self._refresh_status()

    def add_sqli_result(self, mode: str, url: str, payload_or_field: str, detection_type: str):
        table = self.sqli_tables.get(mode)
        if table is None:
            return
        row = table.rowCount()
        table.insertRow(row)
        table.setItem(row, 0, QTableWidgetItem(url))
        table.setItem(row, 1, QTableWidgetItem(payload_or_field))
        table.setItem(row, 2, QTableWidgetItem(detection_type))

        self.sqli_found_count = sum(t.rowCount() for t in self.sqli_tables.values())
        self._refresh_status()

    def _refresh_status(self):
        scanned = getattr(self, "_scanned", 0)
        found = getattr(self, "_found", len(self.endpoints))
        sqli_scanned = getattr(self, "_sqli_scanned", 0)
        sqli_total = getattr(self, "_sqli_total", 0)
        self.status_label.setText(
            f"Đã quét: {scanned} | Đã phát hiện: {found} | "
            f"SQLi: {sqli_scanned}/{sqli_total} tham số | SQLi tìm thấy: {self.sqli_found_count}"
        )

    def export_endpoints(self):
        if not self.endpoints:
            self.log_box.append("<span style='color:red;'>Chưa có endpoint để xuất.</span>")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Lưu danh sách endpoint", "endpoints.json", "JSON (*.json)"
        )
        if not path:
            return
        data = [e.to_dict() for e in self.endpoints]
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        self.log_box.append(f"<b>Đã lưu {len(self.endpoints)} endpoint vào {path}</b>")

    def closeEvent(self, event):
        if self.crawler_thread and self.crawler_thread.isRunning():
            self.crawler_thread.stop()
            self.crawler_thread.wait(15000)
        if self.sqli_thread and self.sqli_thread.isRunning():
            self.sqli_thread.stop()
            self.sqli_thread.wait(15000)
        event.accept()


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    sys.exit(app.exec_())
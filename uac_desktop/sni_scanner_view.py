"""Shared desktop SNI catalog for PoW, Direct and Tor."""

from string import Template
from threading import Thread

from PySide6.QtCore import QEasingCurve, QRect, QRectF, QSize, Qt, Signal, QVariantAnimation
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPen
from PySide6.QtWidgets import (
    QApplication, QFrame, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QPlainTextEdit, QProgressBar,
    QPushButton, QScrollArea, QSizePolicy, QStyle, QStyledItemDelegate, QVBoxLayout, QWidget,
)

from .direct.store import read_json, write_json
from .fonts import MONO
from .paths import DATA_DIR
from .sni_catalog import BUILTIN_DOMAINS, DEFAULT_H2_SNI, RECOMMENDED_DOMAINS, manual_domains, normalize_sni
from .sni_probe import SniProbeJob
from .theme import APP_ROUTING_PALETTES, ENGINE_BRAND_PALETTES, IP_DETAILS_PALETTES


_STYLE = """
#sniScannerPage QFrame[scannerCard="true"] { background: $surface; border: 1px solid $border; border-radius: 12px; }
#sniScannerPage QFrame#sniStoredCard { background: $selected; border-color: $selected_border; }
#sniScannerPage QLabel { background: transparent; color: $text; }
#sniScannerPage QLabel#sniTitle { font-size: 22px; font-weight: 700; }
#sniScannerPage QLabel#sniSection { font-size: 14px; font-weight: 650; }
#sniScannerPage QLabel#sniMuted { font-size: 12px; color: $muted; }
#sniScannerPage QLabel#sniStoredName { color: $accent; font-size: 21px; font-weight: 650; }
#sniScannerPage QLabel[technical="true"] { font-family: "JetBrains Mono", "Consolas"; }
#sniScannerPage QLabel#sniPendingName { font-size: 17px; font-weight: 600; }
#sniScannerPage QLabel#sniIcon, #sniScannerPage QLabel#sniTag, #sniScannerPage QLabel#sniCount {
    background: $tile; border: 1px solid $border; border-radius: 7px; color: $accent; font-size: 11px;
}
#sniScannerPage QLabel#sniTag, #sniScannerPage QLabel#sniCount { padding: 3px 8px; }
#sniScannerPage QLineEdit, #sniScannerPage QPlainTextEdit {
    background: $background; color: $text; border: 1px solid $border; border-radius: 8px; padding: 3px 9px;
    selection-background-color: $selected_border; selection-color: $text;
}
#sniScannerPage QLineEdit:focus, #sniScannerPage QPlainTextEdit:focus { border-color: $accent; }
#sniScannerPage QListWidget { background: transparent; border: none; padding: 0; outline: 0; }
#sniScannerPage QScrollArea { background: transparent; border: none; }
#sniScannerPage QScrollBar:vertical { width: 7px; background: $background; border-radius: 3px; margin: 3px 0; }
#sniScannerPage QScrollBar::handle:vertical { background: $track_off; min-height: 28px; border-radius: 3px; }
#sniScannerPage QScrollBar::handle:vertical:hover { background: $selected_border; }
#sniScannerPage QScrollBar::add-line:vertical, #sniScannerPage QScrollBar::sub-line:vertical { height: 0; }
#sniScannerPage QScrollBar::add-page:vertical, #sniScannerPage QScrollBar::sub-page:vertical { background: transparent; }
#sniScannerPage QPushButton {
    background: $tile; color: $text; border: 1px solid $border; border-radius: 7px;
    padding: 5px 9px; min-height: 0px; font-size: 12px; font-weight: 600;
}
#sniScannerPage QPushButton:hover, #sniScannerPage QPushButton:checked { background: $hover; border-color: $selected_border; }
#sniScannerPage QPushButton:focus { border-color: $accent; }
#sniScannerPage QPushButton:disabled { background: $surface; color: $muted; border-color: $border; }
#sniScannerPage QPushButton#sniApply:enabled { color: $button_text; background: $accent; border-color: $accent; }
#sniScannerPage QPushButton#sniApply:enabled:hover { background: $thumb_on; border-color: $thumb_on; }
#sniScannerPage QPushButton#sniRemove:enabled:hover { color: $error; border-color: $error; }
#sniScannerPage QProgressBar { background: $track_off; border: 0; border-radius: 2px; padding: 0; }
#sniScannerPage QProgressBar::chunk { background: $accent; border-radius: 2px; }
#sniScannerPage QPushButton#sniScanAll:enabled { color: $button_text; background: $accent; border-color: $accent; }
#sniScannerPage QPushButton#sniScanAll:enabled:hover { background: $thumb_on; border-color: $thumb_on; }
#sniScannerPage QLabel#sniResultCode { font-size: 15px; font-weight: 650; }
#sniScannerPage QFrame#sniResultCard { background: $background; border-radius: 7px; }
"""


def _mix(start, end, amount):
    a, b = QColor(start), QColor(end)
    return QColor.fromRgbF(
        a.redF() + (b.redF() - a.redF()) * amount,
        a.greenF() + (b.greenF() - a.greenF()) * amount,
        a.blueF() + (b.blueF() - a.blueF()) * amount,
    )


def _result_kind(result):
    if not result:
        return "untested"
    if result.get("status") is not None:
        return "success" if 200 <= result["status"] < 300 else "failed"
    return "timeout" if result.get("timeout") else "failed"


def _result_color(engine, result):
    kind = _result_kind(result)
    if kind == "success":
        return ENGINE_BRAND_PALETTES["pow"]["accent"]
    if kind == "timeout":
        return ENGINE_BRAND_PALETTES["direct"]["accent"]
    if kind == "failed":
        return IP_DETAILS_PALETTES[engine]["error"]
    return APP_ROUTING_PALETTES[engine]["muted"]


def _result_summary(result, tr):
    if not result:
        return "—"
    if result.get("status") is not None:
        return f'{result["status"]}  ·  {result["ms"]} ms'
    return tr("مهلت تمام شد", "Timeout") if result.get("timeout") else tr("بی‌پاسخ", "No response")


class _DomainLabel(QLabel):
    def __init__(self, name):
        super().__init__()
        self.setObjectName(name)
        self.setTextFormat(Qt.PlainText)
        self.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.setLayoutDirection(Qt.LeftToRight)
        self.value = ""

    def display(self, value, *, domain):
        self.value = value
        if self.property("technical") != domain:
            self.setProperty("technical", domain)
            self.style().unpolish(self)
            self.style().polish(self)
        self.setToolTip(value)
        self._fit()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._fit()

    def _fit(self):
        self.setText(self.fontMetrics().elidedText(self.value, Qt.ElideMiddle, self.contentsRect().width()))


class _DomainRows(QStyledItemDelegate):
    def __init__(self, view):
        super().__init__(view)
        self.palette = APP_ROUTING_PALETTES["pow"]
        self.engine = "pow"
        self.tr_result = lambda fa, en: en
        self.progress = 1.0
        self.globe = None
        self.font = QFont(MONO)
        self.font.setPixelSize(13)

    def sizeHint(self, option, index):
        return QSize(140, 40)

    def paint(self, painter, option, index):
        palette = self.palette
        state = option.state
        selected = bool(state & QStyle.State_Selected)
        hover = bool(state & QStyle.State_MouseOver)
        progress = self.progress if selected else 0
        row = QRectF(option.rect).adjusted(1.5, 1.5, -4.5, -2.5)
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(QPen(_mix(palette["border"], palette["accent"], progress * .65), 1))
        painter.setBrush(_mix(palette["hover" if hover else "tile"], palette["selected"], progress))
        painter.drawRoundedRect(row, 7, 7)
        center = row.center().y()
        if self.globe is not None:
            self.globe.paint(painter, QRect(int(row.left() + 11), int(center - 8), 16, 16))
        painter.setFont(self.font)
        painter.setPen(QColor(palette["accent" if selected else "text"]))
        result = index.data(Qt.UserRole)
        summary = _result_summary(result, self.tr_result)
        result_width = max(34, painter.fontMetrics().horizontalAdvance(summary) + 10)
        text_rect = row.adjusted(38, 0, -35 - result_width, 0)
        text = painter.fontMetrics().elidedText(index.data(), Qt.ElideMiddle, max(0, int(text_rect.width())))
        painter.drawText(text_rect, Qt.AlignLeft | Qt.AlignVCenter, text)
        painter.setPen(QColor(_result_color(self.engine, result)))
        painter.drawText(row.adjusted(38, 0, -35, 0), Qt.AlignRight | Qt.AlignVCenter, summary)
        dot = QRectF(row.right() - 24, center - 6, 12, 12)
        painter.setPen(QPen(QColor(palette["accent" if selected else "muted"]), 1.2))
        painter.setBrush(Qt.NoBrush)
        painter.drawEllipse(dot)
        if selected:
            painter.setBrush(QColor(palette["accent"]))
            painter.setPen(Qt.NoPen)
            painter.drawEllipse(dot.adjusted(3, 3, -3, -3))
        painter.restore()


class SniScannerView(QWidget):
    probe_route = Signal(object, str, str)
    probe_result = Signal(object, dict)
    probe_finished = Signal(object, str)

    def __init__(self, window):
        super().__init__()
        self.window = window
        self.path = DATA_DIR / "sni-catalog.json"
        saved = read_json(self.path).get("manual")
        self.manual = manual_domains(v for v in saved if isinstance(v, str)) if isinstance(saved, list) else []
        self.pending = None
        self.engine = None
        self.icon_labels = []
        self.icon_buttons = []
        self.scan_job = None
        self.scan_target = None
        self.scan_results = {}
        self.scan_context = None
        self.scan_phase = ""
        self.scan_total = 0
        self.scan_count = 0

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 12, 18, 16)
        layout.setSpacing(10)
        heading = QHBoxLayout()
        heading.setSpacing(8)
        heading.addWidget(self._icon("shield", 29))
        heading.addWidget(self._label("اسکنر SNI", "SNI Scanner", "sniTitle"))
        heading.addStretch()
        layout.addLayout(heading)

        stored, _ = self._card("sniStoredCard")
        stored.setMinimumHeight(78)
        strip = QHBoxLayout(stored)
        strip.setContentsMargins(13, 10, 13, 10)
        strip.setSpacing(12)
        strip.addWidget(self._icon("shield", 42))
        saved_text = QVBoxLayout()
        saved_text.setSpacing(1)
        saved_text.addWidget(self._label("SNI ذخیره‌شده", "Saved SNI", "sniMuted"))
        self.saved_name = _DomainLabel("sniStoredName")
        saved_text.addWidget(self.saved_name)
        strip.addLayout(saved_text, 1)
        saved_tags = QVBoxLayout()
        saved_tags.setAlignment(Qt.AlignVCenter)
        self.engine_label = QLabel()
        self.engine_label.setObjectName("sniSection")
        self.engine_label.setAlignment(Qt.AlignCenter)
        self.saved_kind = QLabel()
        self.saved_kind.setObjectName("sniTag")
        self.saved_kind.setAlignment(Qt.AlignCenter)
        saved_tags.addWidget(self.engine_label)
        saved_tags.addWidget(self.saved_kind, 0, Qt.AlignHCenter)
        strip.addLayout(saved_tags)
        layout.addWidget(stored)

        columns_host = QWidget()
        columns_host.setLayoutDirection(Qt.LeftToRight)
        columns = QHBoxLayout(columns_host)
        columns.setContentsMargins(0, 0, 0, 0)
        columns.setSpacing(10)
        layout.addWidget(columns_host, 1)

        self.catalog, catalog_body = self._card()
        columns.addWidget(self.catalog, 6)
        catalog_heading = self._section(catalog_body, "globe", "فهرست SNI‌ها", "SNI domains")
        self.count = QLabel()
        self.count.setObjectName("sniCount")
        catalog_heading.addWidget(self.count, 0, Qt.AlignVCenter)
        self.show_previous = self._button("فهرست قبلی", "Previous catalog")
        self.show_previous.setCheckable(True)
        catalog_heading.addWidget(self.show_previous, 0, Qt.AlignVCenter)

        scan_actions = QHBoxLayout()
        self.scan_all = self._button("اسکن همه", "Scan all", None, "sniScanAll")
        self.stop_button = self._button("توقف", "Stop", "x-circle")
        scan_actions.addWidget(self.scan_all, 1)
        scan_actions.addWidget(self.stop_button)
        catalog_body.addLayout(scan_actions)

        self.search = QLineEdit()
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumHeight(36)
        self.search_icon = self.search.addAction(QIcon(), QLineEdit.LeadingPosition)
        catalog_body.addWidget(self.search)

        progress_row = QHBoxLayout()
        self.scan_message = QLabel()
        self.scan_message.setObjectName("sniMuted")
        self.scan_message.setWordWrap(True)
        self.scan_counter = QLabel()
        self.scan_counter.setObjectName("sniCount")
        progress_row.addWidget(self.scan_message, 1)
        progress_row.addWidget(self.scan_counter)
        catalog_body.addLayout(progress_row)
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(4)
        catalog_body.addWidget(self.progress)

        self.domains = QListWidget()
        self.domains.setLayoutDirection(Qt.LeftToRight)
        self.domains.setMouseTracking(True)
        self.domains.setUniformItemSizes(True)
        self.domains.setVerticalScrollMode(QListWidget.ScrollPerPixel)
        self.domains.verticalScrollBar().setSingleStep(30)
        self.domains.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.rows = _DomainRows(self.domains)
        self.rows.tr_result = window.tr
        self.domains.setItemDelegate(self.rows)
        self.selection_animation = QVariantAnimation(self)
        self.selection_animation.setDuration(145)
        self.selection_animation.setStartValue(0.0)
        self.selection_animation.setEndValue(1.0)
        self.selection_animation.setEasingCurve(QEasingCurve.OutCubic)
        self.selection_animation.valueChanged.connect(self._selection_progress)
        catalog_body.addWidget(self.domains, 1)
        self.empty = self._label("دامنه‌ای پیدا نشد.", "No domains found.", "sniMuted")
        self.empty.setAlignment(Qt.AlignCenter)
        self.empty.hide()
        catalog_body.addWidget(self.empty, 1)

        tools_scroll = QScrollArea()
        tools_scroll.setWidgetResizable(True)
        tools_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        tools_scroll.viewport().setAutoFillBackground(False)
        self.editor_column = QWidget()
        self.editor_column.setAutoFillBackground(False)
        tools = QVBoxLayout(self.editor_column)
        tools.setContentsMargins(0, 0, 0, 0)
        tools.setSpacing(10)
        tools_scroll.setWidget(self.editor_column)
        columns.addWidget(tools_scroll, 5)

        selected, selected_body = self._card()
        tools.addWidget(selected)
        self._section(selected_body, "check-circle", "دامنهٔ انتخابی", "Selected domain")
        self.selected_name = _DomainLabel("sniPendingName")
        self.selected_name.setMinimumHeight(32)
        selected_body.addWidget(self.selected_name)
        self.status = QLabel()
        self.status.setObjectName("sniMuted")
        self.status.setWordWrap(True)
        selected_body.addWidget(self.status)
        details = QFrame()
        details.setObjectName("sniResultCard")
        detail_layout = QVBoxLayout(details)
        detail_layout.setContentsMargins(9, 7, 9, 7)
        detail_layout.setSpacing(3)
        self.result_code = QLabel()
        self.result_code.setObjectName("sniResultCode")
        self.result_code.setTextFormat(Qt.PlainText)
        self.result_detail = QLabel()
        self.result_detail.setObjectName("sniMuted")
        self.result_detail.setWordWrap(True)
        self.result_detail.setTextFormat(Qt.PlainText)
        detail_layout.addWidget(self.result_code)
        detail_layout.addWidget(self.result_detail)
        selected_body.addWidget(details)
        self.scan_one = self._button("اسکن این دامنه", "Scan this domain", "search")
        selected_body.addWidget(self.scan_one)

        self.apply = self._button("اعمال روی موتور", "Apply to engine", None, "sniApply")
        self.reset = self._button("بازگشت به پیش‌فرض", "Reset to default")
        self.automatic = self._button("خودکار", "Automatic")
        selected_body.addWidget(self.apply)
        options = QHBoxLayout()
        options.addWidget(self.reset, 1)
        options.addWidget(self.automatic, 1)
        selected_body.addLayout(options)

        custom, custom_body = self._card()
        tools.addWidget(custom, 1)
        self._section(custom_body, "plus", "افزودن دامنه", "Add domains")
        custom_body.addWidget(self._label("در هر خط یک دامنه وارد کنید.", "Enter one hostname per line.", "sniMuted"))
        self.editor = QPlainTextEdit()
        self.editor.setProperty("technical", True)
        self.editor.setLayoutDirection(Qt.LeftToRight)
        self.editor.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Ignored)
        self.editor.setMinimumHeight(84)
        self.editor.setMaximumHeight(150)
        self.editor.setPlaceholderText("example.com")
        custom_body.addWidget(self.editor, 1)
        actions = QHBoxLayout()
        self.add = self._button("افزودن به فهرست", "Add to list", "plus")
        self.remove = self._button("حذف دامنهٔ دستی", "Remove custom domain", "trash", "sniRemove")
        actions.addWidget(self.add, 1)
        actions.addWidget(self.remove, 1)
        custom_body.addLayout(actions)

        self.search.textChanged.connect(self.render_domains)
        self.show_previous.toggled.connect(self.render_domains)
        self.domains.currentTextChanged.connect(self.choose)
        self.editor.textChanged.connect(self._update_add)
        self.automatic.clicked.connect(lambda: self.choose("auto"))
        self.reset.clicked.connect(lambda: self.choose(DEFAULT_H2_SNI))
        self.add.clicked.connect(self.add_domains)
        self.remove.clicked.connect(self.remove_domain)
        self.apply.clicked.connect(self.save_choice)

        self.scan_all.clicked.connect(lambda: self._start_probe(self._catalog_names()))
        self.scan_one.clicked.connect(lambda: self._start_probe([self.pending]))
        self.stop_button.clicked.connect(self.stop_scan)
        self.probe_route.connect(self._receive_route)
        self.probe_result.connect(self._receive_result)
        self.probe_finished.connect(self._finish_probe)
        QApplication.instance().aboutToQuit.connect(self.stop_scan)

    def _label(self, fa, en, name):
        label = self.window._bind_text(QLabel(), fa, en)
        label.setObjectName(name)
        return label

    def _button(self, fa, en, icon=None, name=""):
        button = self.window._bind_text(QPushButton(), fa, en)
        button.setObjectName(name)
        button.setCursor(Qt.PointingHandCursor)
        button.setFixedHeight(34)
        if icon:
            self.icon_buttons.append((button, icon))
        return button

    def _icon(self, icon, size):
        label = QLabel()
        label.setObjectName("sniIcon")
        label.setAlignment(Qt.AlignCenter)
        label.setFixedSize(size, size)
        self.icon_labels.append((label, icon, size))
        return label

    @staticmethod
    def _card(name=""):
        card = QFrame()
        card.setProperty("scannerCard", True)
        card.setObjectName(name)
        if name == "sniStoredCard":
            return card, None
        body = QVBoxLayout(card)
        body.setContentsMargins(13, 12, 13, 12)
        body.setSpacing(8)
        return card, body

    def _section(self, body, icon, fa, en):
        row = QHBoxLayout()
        row.setSpacing(7)
        row.addWidget(self._icon(icon, 27))
        row.addWidget(self._label(fa, en, "sniSection"))
        row.addStretch()
        body.addLayout(row)
        return row

    def _apply_theme(self):
        from .ui import cyber_icon
        palette = APP_ROUTING_PALETTES[self.engine]
        details = IP_DETAILS_PALETTES[self.engine]
        self.setStyleSheet(Template(_STYLE).substitute(
            palette | {"button_text": details["button_text"], "error": details["error"]},
        ))
        self.rows.palette = palette
        self.rows.engine = self.engine
        self.rows.globe = cyber_icon("globe", palette["accent"], 16)
        self.search_icon.setIcon(cyber_icon("search", palette["muted"], 16))
        for label, icon, size in self.icon_labels:
            label.setPixmap(cyber_icon(icon, palette["accent"], size // 2).pixmap(size // 2))
        for button, icon in self.icon_buttons:
            button.setIcon(cyber_icon(icon, palette["accent"], 15))
            button.setIconSize(QSize(15, 15))

    def refresh(self):
        changed = self.engine != self.window.engine_mode
        self.engine = self.window.engine_mode
        if changed:
            self.stop_scan()
            self.scan_job = None
            self.scan_target = None
            self.scan_results.clear()
            self.scan_context = None
            self.scan_phase = ""
            self.scan_count = self.scan_total = 0
            self.pending = self.saved_choice()
            self._apply_theme()
        direction = self.window.layoutDirection()
        self.catalog.setLayoutDirection(direction)
        self.editor_column.setLayoutDirection(direction)
        alignment = Qt.AlignRight if direction == Qt.RightToLeft else Qt.AlignLeft
        self.saved_name.setAlignment(alignment | Qt.AlignAbsolute | Qt.AlignVCenter)
        self.selected_name.setAlignment(alignment | Qt.AlignAbsolute | Qt.AlignVCenter)
        self.status.setAlignment(alignment | Qt.AlignAbsolute | Qt.AlignVCenter)
        self.search.setPlaceholderText(self.window.tr("جست‌وجوی دامنه‌ها", "Search domains"))
        self.render_domains()
        self.update_status()
        self._update_add()
        self._update_scan()

    def saved_choice(self, engine=None):
        engine = self.engine if engine is None else engine
        if engine == "pow":
            return self.window.pow_controller.store.snapshot().masque_h2_sni
        if engine == "direct":
            return self.window.direct_controller.store.settings().masque_h2_sni
        return None

    def _catalog_names(self):
        builtins = BUILTIN_DOMAINS if self.show_previous.isChecked() else RECOMMENDED_DOMAINS
        return [*builtins, *self.manual]

    def render_domains(self):
        query = self.search.text().strip().casefold()
        names = self._catalog_names()
        visible = [name for name in names if query in name]
        scroll = self.domains.verticalScrollBar().value()
        blocked = self.domains.blockSignals(True)
        self.domains.clear()
        for name in visible:
            item = QListWidgetItem(name)
            item.setToolTip(name)
            item.setData(Qt.UserRole, self.scan_results.get(name))
            self.domains.addItem(item)
            if name == self.pending:
                self.domains.setCurrentItem(item)
        self.domains.blockSignals(blocked)
        self.domains.setVisible(bool(visible))
        self.empty.setVisible(not visible)
        self.domains.verticalScrollBar().setValue(scroll)
        total = len(names)
        self.count.setText(str(total) if len(visible) == total else f"{len(visible)} / {total}")

    def _selection_progress(self, progress):
        self.rows.progress = progress
        self.domains.viewport().update()

    def choose(self, name):
        if not name or name == self.pending:
            return
        self.pending = name
        selected = self.domains.currentItem()
        if selected is None or selected.text() != name:
            self.render_domains()
        self.selection_animation.stop()
        if self.window._navigation_animations_enabled():
            self.selection_animation.start()
        else:
            self._selection_progress(1.0)
        self.update_status()

    def update_status(self):
        saved = self.saved_choice()
        self.engine_label.setText({"pow": "UAC PoW", "direct": "UAC Direct", "tor": "UAC Tor"}.get(self.engine, ""))
        tr = self.window.tr
        auto = tr("خودکار", "Automatic")
        self.saved_name.display(auto if saved == "auto" else saved or tr("نام میزبان پل", "Bridge hostname"),
                                domain=bool(saved and saved != "auto"))
        self.selected_name.display(auto if self.pending == "auto" else self.pending or "—",
                                    domain=bool(self.pending and self.pending != "auto"))
        kind = {
            DEFAULT_H2_SNI: tr("پیش‌فرض", "Default"),
            "auto": auto,
            None: tr("وابسته به پل", "Bridge-managed"),
        }.get(saved, tr("سفارشی", "Custom"))
        self.saved_kind.setText(kind)
        self.automatic.setVisible(self.engine == "pow")
        self.automatic.setEnabled(self.pending != "auto")
        self.reset.setEnabled(bool(saved and self.pending != DEFAULT_H2_SNI))
        self.apply.setEnabled(bool(saved and self.pending and self.pending != saved))
        self.status.setText(tr("تغییرات در اتصال بعدی اعمال می‌شوند.", "Changes apply to the next connection.") if saved else
                            tr("نام میزبان از خود پل Tor گرفته می‌شود.", "Tor uses the hostname of its own bridge."))
        removable = self.pending in self.manual
        in_use = removable and self._pending_is_saved()
        self.remove.setEnabled(removable and not in_use)
        self.remove.setToolTip(tr("قبل از حذف، یک دامنهٔ دیگر برای موتور مربوطه ذخیره کنید.",
                                 "Save a different domain for the engine before removing this one.") if in_use else "")
        self._update_scan()

    def _update_scan(self):
        tr = self.window.tr
        supported = self.engine in ("pow", "direct")
        active = self.scan_job is not None
        self.scan_all.setEnabled(supported and not active)
        self.scan_one.setEnabled(supported and not active and bool(normalize_sni(self.pending or "")))
        self.stop_button.setEnabled(active and self.scan_phase != "stopping")
        self.progress.setRange(0, max(1, self.scan_total))
        self.progress.setValue(self.scan_count)
        self.scan_counter.setText(f"{self.scan_count} / {self.scan_total}" if self.scan_total else "—")
        if not supported:
            message = tr("اسکن MASQUE H2 برای این موتور در دسترس نیست.", "MASQUE H2 scanning is unavailable for this engine.")
        elif self.scan_phase == "no_route":
            message = tr("ابتدا یک‌بار با MASQUE H2 روی همین شبکه وصل شوید.",
                         "Connect once using MASQUE H2 on this network first.")
        elif self.scan_phase == "failed":
            message = tr("هسته بررسی را کامل نکرد.", "The core could not finish the scan.")
        elif self.scan_phase in ("stopping", "stopped"):
            message = tr("اسکن متوقف شد.", "Scan stopped.")
        elif self.scan_target:
            message = tr("درگاه ثابت", "Fixed gateway") + f"  \u2066{self.scan_target}\u2069"
        elif active:
            message = tr("در حال آماده‌سازی مسیر H2…", "Preparing the H2 route…")
        else:
            message = tr("بررسی پاسخ CONNECT-IP", "Check CONNECT-IP responses")
        self.scan_message.setText(message)

        result = self.scan_results.get(self.pending)
        kind = _result_kind(result)
        self.result_code.setStyleSheet(f"QLabel {{color: {_result_color(self.engine, result)};}}")
        self.result_code.setText(_result_summary(result, tr))
        if kind == "success":
            detail = tr("درخواست پذیرفته شد. عبور ترافیک بررسی نشده است.",
                        "Request accepted. Traffic forwarding was not tested.")
        elif kind == "timeout":
            detail = tr("تا پایان مهلت، پاسخ CONNECT-IP دریافت نشد.",
                        "CONNECT-IP did not respond before the deadline.")
        elif kind == "failed":
            detail = result.get("error") or tr("درگاه درخواست CONNECT-IP را رد کرد.",
                                              "The gateway rejected CONNECT-IP.")
        else:
            detail = tr("هنوز بررسی نشده است.", "Untested.")
        self.result_detail.setText(detail)
        self.result_detail.setToolTip(detail)

    def _start_probe(self, names):
        if self.scan_job or self.engine not in ("pow", "direct"):
            return
        names = [name for name in names if name and normalize_sni(name)]
        if not names:
            return
        engine = self.engine
        coordinator = self.window.pow_controller.coordinator if engine == "pow" else self.window.direct_controller.coordinator
        job = self.scan_job = SniProbeJob()
        self.scan_count = 0
        self.scan_total = len(names)
        self.scan_phase = "starting"
        self.scan_target = None
        self._pending_probe_names = set(names)
        self._update_scan()

        def run():
            try:
                phase = job.run(
                    engine, coordinator, names,
                    lambda peer, config: self.probe_route.emit(job, peer, config),
                    lambda result: self.probe_result.emit(job, result),
                )
            except (OSError, ValueError, RuntimeError):
                phase = "stopped" if job.stopped.is_set() else "failed"
            self.probe_finished.emit(job, phase)

        Thread(target=run, name="sni-connect-ip-probe", daemon=True).start()

    def stop_scan(self):
        if self.scan_job is not None:
            self.scan_phase = "stopping"
            self.scan_job.stop()
            self._update_scan()

    def _receive_route(self, job, peer, config):
        if job is not self.scan_job:
            return
        context = (peer, config)
        if self.scan_context != context:
            self.scan_results.clear()
        else:
            for name in self._pending_probe_names:
                self.scan_results.pop(name, None)
        self.scan_context = context
        self.scan_target = peer
        self.render_domains()
        self._update_scan()

    def _receive_result(self, job, result):
        name = result.get("name")
        if job is not self.scan_job or name not in self._pending_probe_names:
            return
        self._pending_probe_names.remove(name)
        self.scan_results[name] = result
        self.scan_count += 1
        for item in self.domains.findItems(name, Qt.MatchExactly):
            item.setData(Qt.UserRole, result)
        self._update_scan()

    def _finish_probe(self, job, phase):
        if job is self.scan_job:
            self.scan_job = None
            self.scan_phase = phase
            self._update_scan()

    def save_manual(self, values):
        try:
            write_json(self.path, {"manual": values})
        except OSError:
            self.window.show_toast(self.window.tr("ذخیرهٔ دامنه‌ها انجام نشد.", "Could not save domains."), "danger")
            return False
        self.manual = values
        return True

    def _new_domains(self):
        return [name for name in manual_domains(self.editor.toPlainText().splitlines()) if name not in self.manual]

    def _update_add(self):
        self.add.setEnabled(bool(self._new_domains()))

    def add_domains(self):
        names = self._new_domains()
        if names and self.save_manual(self.manual + names):
            self.editor.clear()
            self.render_domains()

    def _pending_is_saved(self):
        return self.pending in (self.saved_choice("pow"), self.saved_choice("direct"))

    def remove_domain(self):
        if self.pending not in self.manual or self._pending_is_saved():
            return
        if self.save_manual([name for name in self.manual if name != self.pending]):
            self.pending = self.saved_choice()
            self.render_domains()
            self.update_status()

    def save_choice(self):
        if not self.apply.isEnabled():
            return
        try:
            if self.engine == "pow":
                self.window._pow_setting(masque_h2_sni=self.pending)
            elif self.engine == "direct":
                self.window.direct_controller.save("masque_h2_sni", self.pending)
        except OSError:
            self.window.show_toast(self.window.tr("ذخیرهٔ انتخاب انجام نشد.", "Could not save the selection."), "danger")
        self.update_status()

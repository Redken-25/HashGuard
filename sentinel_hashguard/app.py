from __future__ import annotations

import ctypes
import json
import sys
import time
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QTimer, Qt
from PyQt6.QtGui import QColor, QFont, QIcon
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGraphicsDropShadowEffect,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from . import __app_name__
from .hashing import ALGORITHMS, hash_text, normalize_hash
from .manager.lang_manager import LANGUAGES, LangManager
from .sessions import SessionStore
from .settings import (
    generate_developer_token,
    load_settings,
    load_virustotal_api_key,
    save_settings,
    save_virustotal_api_key,
)
from .styles import APP_STYLESHEET
from .utils import (
    FileDetails,
    default_decrypted_path,
    default_encrypted_path,
    get_file_details,
    setup_logging,
)
from .workers import (
    CryptoWorker,
    ExportWorker,
    FileInfoWorker,
    HashWorker,
    PasswordWorker,
    VirusTotalWorker,
)


ICON_PNG = Path(__file__).resolve().parent / "assets" / "sha-256.png"
ICON_ICO = Path(__file__).resolve().parent / "assets" / "sha-256.ico"

ALGORITHM_NOTES = {
    "MD5": ("insecure", "PillBad"),
    "SHA-1": ("weak", "PillWeak"),
    "SHA-256": ("recommended", "PillRecommended"),
    "SHA-512": ("strong", "PillRecommended"),
}

EXAMPLES = [
    ("hash_file_example", "HashGuardService().hash_file('sample.exe', ['SHA-256'])"),
    ("hash_text_example", "HashGuardService().hash_text('hello', ['SHA-256'])"),
    ("verify_integrity_example", "HashGuardService().verify_integrity('sample.exe', expected_hash)"),
    ("virustotal_lookup_example", "HashGuardService().scan_with_virustotal(sha256_hash)"),
    ("export_report_example", "HashGuardService().export_results('report.pdf', state, 'pdf')"),
]


def app_icon() -> QIcon:
    icon_path = ICON_ICO if ICON_ICO.exists() else ICON_PNG
    return QIcon(str(icon_path)) if icon_path.exists() else QIcon()


def enable_windows_taskbar_icon() -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
            "HashGuard.SecurityTool"
        )
    except Exception:
        pass


class Toast(QLabel):
    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setObjectName("Toast")
        self.hide()

    def show_message(self, message: str, success: bool = True) -> None:
        border = "#22c55e" if success else "#ef4444"
        self.setStyleSheet(
            f"""
            QLabel#Toast {{
                background: rgba(15, 23, 42, 0.98);
                border: 1px solid {border};
                border-radius: 14px;
                color: #f8fafc;
                padding: 12px 16px;
                font-weight: 700;
            }}
            """
        )
        self.setText(message)
        self.adjustSize()
        self.move(self.parentWidget().width() - self.width() - 28, 28)
        self.show()
        self.raise_()
        QTimer.singleShot(2400, self.hide)


class Card(QFrame):
    def __init__(self, window: "MainWindow", title_key: str = "", subtitle_key: str = "") -> None:
        super().__init__()
        self.window = window
        self.title_key = title_key
        self.subtitle_key = subtitle_key
        self.title_label: QLabel | None = None
        self.subtitle_label: QLabel | None = None
        self.setObjectName("GlassCard")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Maximum)
        shadow = QGraphicsDropShadowEffect(self)
        shadow.setBlurRadius(30)
        shadow.setColor(QColor(2, 6, 23, 120))
        shadow.setOffset(0, 12)
        self.setGraphicsEffect(shadow)

        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(22, 22, 22, 22)
        self.body.setSpacing(14)
        if title_key:
            self.title_label = QLabel()
            self.title_label.setFont(QFont("Segoe UI", 16, QFont.Weight.Bold))
            self.body.addWidget(self.title_label)
        if subtitle_key:
            self.subtitle_label = QLabel()
            self.subtitle_label.setObjectName("Muted")
            self.subtitle_label.setWordWrap(True)
            self.body.addWidget(self.subtitle_label)
        self.retranslate()

    def retranslate(self) -> None:
        if self.title_label and self.title_key:
            self.title_label.setText(self.window.tr(self.title_key))
        if self.subtitle_label and self.subtitle_key:
            self.subtitle_label.setText(self.window.tr(self.subtitle_key))


class DropFileInput(QFrame):
    def __init__(
        self,
        window: "MainWindow",
        on_changed,
        prompt_key: str = "drop_file",
    ) -> None:
        super().__init__()
        self.window = window
        self.on_changed = on_changed
        self.prompt_key = prompt_key
        self.setAcceptDrops(True)
        self.setObjectName("GlassCard")

        self.drop_hint = QLabel()
        self.drop_hint.setObjectName("DropZone")
        self.drop_hint.setWordWrap(True)
        self.path_input = QLineEdit()
        self.path_input.editingFinished.connect(self._emit_path)
        self.browse_button = QPushButton()
        self.browse_button.setObjectName("PrimaryButton")
        self.browse_button.clicked.connect(self.browse)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(12)
        layout.addWidget(self.drop_hint)
        row = QHBoxLayout()
        row.addWidget(self.path_input, 1)
        row.addWidget(self.browse_button)
        layout.addLayout(row)
        self.retranslate()

    def retranslate(self) -> None:
        self.drop_hint.setText(self.window.tr(self.prompt_key))
        self.path_input.setPlaceholderText(self.window.tr("no_file_selected"))
        self.browse_button.setText(self.window.tr("browse_file"))
        self.browse_button.setToolTip(self.window.tr("select_file"))

    def browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, self.window.tr("select_file"))
        if path:
            self.set_path(path)

    def set_path(self, path: str) -> None:
        self.path_input.setText(path)
        self._emit_path()

    def path(self) -> str:
        return self.path_input.text().strip()

    def dragEnterEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event) -> None:
        urls = event.mimeData().urls()
        if urls:
            self.set_path(urls[0].toLocalFile())
            event.acceptProposedAction()

    def _emit_path(self) -> None:
        path = self.path()
        if path:
            self.on_changed(path)


class HashResultCard(QFrame):
    def __init__(self, window: "MainWindow", algorithm: str, digest: str) -> None:
        super().__init__()
        self.window = window
        self.digest = digest
        self.algorithm = algorithm
        self.setObjectName("ResultCard")
        self.title = QLabel(algorithm)
        self.title.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
        note_key, note_style = ALGORITHM_NOTES.get(algorithm, ("result", "PillRecommended"))
        self.note_key = note_key
        self.note = QLabel()
        self.note.setObjectName(note_style)
        top = QHBoxLayout()
        top.addWidget(self.title)
        top.addWidget(self.note)
        top.addStretch(1)
        digest_label = QLabel(digest)
        digest_label.setObjectName("HashText")
        digest_label.setWordWrap(True)
        digest_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.copy_button = QPushButton()
        self.copy_button.clicked.connect(lambda: window.copy_text(digest))
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)
        layout.addLayout(top)
        layout.addWidget(digest_label)
        layout.addWidget(self.copy_button, alignment=Qt.AlignmentFlag.AlignRight)
        self.retranslate()

    def retranslate(self) -> None:
        self.note.setText(self.window.tr(self.note_key))
        self.copy_button.setText(self.window.tr("copy"))
        self.copy_button.setToolTip(self.window.tr("copy"))


class ApiKeyDialog(QDialog):
    def __init__(self, window: "MainWindow") -> None:
        super().__init__(window)
        self.window = window
        self.setWindowIcon(app_icon())
        self.setModal(True)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 22, 22, 22)
        self.hint = QLabel()
        self.hint.setWordWrap(True)
        self.key_input = QLineEdit()
        self.key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.save_button = QPushButton()
        self.save_button.setObjectName("PrimaryButton")
        self.save_button.clicked.connect(self._save)
        layout.addWidget(self.hint)
        layout.addWidget(self.key_input)
        layout.addWidget(self.save_button)
        self.retranslate()

    def retranslate(self) -> None:
        self.setWindowTitle(self.window.tr("vt_api_title"))
        self.hint.setText(self.window.tr("vt_api_hint"))
        placeholder = "vt_api_saved_placeholder" if load_virustotal_api_key() else "vt_api_placeholder"
        self.key_input.setPlaceholderText(self.window.tr(placeholder))
        self.save_button.setText(self.window.tr("save_api_key"))

    def _save(self) -> None:
        key = self.key_input.text().strip()
        if not key:
            QMessageBox.warning(
                self,
                self.window.tr("missing_key_title"),
                self.window.tr("missing_key_message"),
            )
            return
        save_virustotal_api_key(key)
        self.accept()


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.settings = load_settings()
        self.lang = LangManager(self.settings.get("language", "en"))
        self.session_store = SessionStore()
        self.session_state: dict[str, Any] = {
            "created_at": time.time(),
            "hashes": {},
            "file_info": {},
            "integrity": {},
            "virustotal": {},
            "encryption": [],
        }
        self.nav_buttons: list[QPushButton] = []
        self.translatable_cards: list[Card] = []
        self.translatable_drops: list[DropFileInput] = []
        self.result_cards: list[HashResultCard] = []
        self.dynamic_labels: dict[str, QLabel] = {}
        self.workers: list[Any] = []
        self.last_compare_matched: bool | None = None
        self.last_password_matched: bool | None = None
        self.current_vt_selected_name = ""

        self.setWindowIcon(app_icon())
        self.setWindowTitle(__app_name__)
        self.resize(1360, 860)
        self.setMinimumSize(1000, 680)

        root = QWidget()
        root.setObjectName("AppRoot")
        self.setCentralWidget(root)
        self.toast = Toast(root)
        shell = QVBoxLayout(root)
        shell.setContentsMargins(24, 24, 24, 24)
        shell.setSpacing(18)
        shell.addWidget(self._build_top_bar())
        body = QHBoxLayout()
        body.setSpacing(18)
        body.addWidget(self._build_sidebar())
        self.stack = QStackedWidget()
        body.addWidget(self.stack, 1)
        shell.addLayout(body, 1)
        self._add_pages()
        self.retranslate_ui()
        self._restore_last_session()

    def tr(self, key: str, **kwargs) -> str:
        return self.lang.tr(key, **kwargs)

    def tr_error(self, message: str) -> str:
        return self.lang.tr_error(message)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        if self.toast.isVisible():
            self.toast.move(self.centralWidget().width() - self.toast.width() - 28, 28)

    def _build_top_bar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("TopBar")
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(22, 16, 22, 16)
        self.title_label = QLabel()
        self.title_label.setObjectName("AppTitle")
        self.badge_label = QLabel()
        self.badge_label.setObjectName("Badge")
        self.language_combo = QComboBox()
        self.language_combo.addItems([LANGUAGES[key] for key in LANGUAGES])
        self.language_combo.setCurrentIndex(list(LANGUAGES).index(self.lang.language))
        self.language_combo.currentIndexChanged.connect(self._language_changed)
        self.api_button = QPushButton()
        self.api_button.clicked.connect(self._open_api_key_dialog)
        layout.addWidget(self.title_label)
        layout.addStretch(1)
        layout.addWidget(self.badge_label)
        layout.addWidget(self.language_combo)
        layout.addWidget(self.api_button)
        return bar

    def _build_sidebar(self) -> QFrame:
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(260)
        self.sidebar_layout = QVBoxLayout(sidebar)
        self.sidebar_layout.setContentsMargins(14, 14, 14, 14)
        self.sidebar_layout.setSpacing(8)
        return sidebar

    def _add_pages(self) -> None:
        pages = [
            ("file_hash", "H#", self._build_file_hash_page()),
            ("integrity", "OK", self._build_integrity_page()),
            ("crypto", "AES", self._build_crypto_page()),
            ("text_hash", "Aa", self._build_text_hash_page()),
            ("password_hash", "BC", self._build_password_page()),
            ("file_info", "i", self._build_file_info_page()),
            ("virustotal", "VT", self._build_virustotal_page()),
            ("export", "PDF", self._build_export_page()),
            ("developer", "{ }", self._build_developer_page()),
            ("sessions", "S", self._build_sessions_page()),
        ]
        for index, (key, icon, page) in enumerate(pages):
            self.stack.addWidget(page)
            button = QPushButton()
            button.setObjectName("SidebarButton")
            button.setCheckable(True)
            button.setProperty("i18n_key", key)
            button.setProperty("icon_text", icon)
            button.clicked.connect(lambda _, page_index=index: self.set_page(page_index))
            self.nav_buttons.append(button)
            self.sidebar_layout.addWidget(button)
        self.sidebar_layout.addStretch(1)
        self.set_page(0)

    def _page(self, title_key: str, subtitle_key: str) -> tuple[QScrollArea, QVBoxLayout]:
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(4, 4, 14, 24)
        layout.setSpacing(18)
        title = QLabel()
        title.setObjectName("PageTitle")
        title.setProperty("i18n_key", title_key)
        hint = QLabel()
        hint.setObjectName("Muted")
        hint.setWordWrap(True)
        hint.setProperty("i18n_key", subtitle_key)
        layout.addWidget(title)
        layout.addWidget(hint)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(content)
        return scroll, layout

    def _card(self, title_key: str, subtitle_key: str = "") -> Card:
        card = Card(self, title_key, subtitle_key)
        self.translatable_cards.append(card)
        return card

    def _drop(self, callback, prompt_key: str = "drop_file") -> DropFileInput:
        drop = DropFileInput(self, callback, prompt_key)
        self.translatable_drops.append(drop)
        return drop

    def _button(self, key: str, primary: bool = False) -> QPushButton:
        button = QPushButton()
        button.setProperty("i18n_key", key)
        if primary:
            button.setObjectName("PrimaryButton")
        return button

    def _line_edit(self, key: str = "") -> QLineEdit:
        widget = QLineEdit()
        if key:
            widget.setProperty("placeholder_key", key)
        return widget

    def _plain_text(self, key: str = "") -> QPlainTextEdit:
        widget = QPlainTextEdit()
        if key:
            widget.setProperty("placeholder_key", key)
        return widget

    def _label(self, key: str = "", style: str = "") -> QLabel:
        label = QLabel()
        if key:
            label.setProperty("i18n_key", key)
        if style:
            label.setObjectName(style)
        return label

    def _algorithm_grid(self, defaults: list[str]) -> dict[str, object]:
        layout = QGridLayout()
        layout.setHorizontalSpacing(14)
        layout.setVerticalSpacing(12)
        checks: dict[str, QCheckBox] = {}
        for index, name in enumerate(ALGORITHMS):
            check = QCheckBox(name)
            check.setChecked(name in defaults)
            note_key, note_style = ALGORITHM_NOTES[name]
            note = QLabel()
            note.setProperty("i18n_key", note_key)
            note.setObjectName(note_style)
            cell = QHBoxLayout()
            cell.addWidget(check)
            cell.addWidget(note)
            cell.addStretch(1)
            layout.addLayout(cell, index // 2, index % 2)
            checks[name] = check
        return {"layout": layout, "checks": checks}

    def _selected_algorithms(self, group: dict[str, object]) -> list[str]:
        checks: dict[str, QCheckBox] = group["checks"]  # type: ignore[assignment]
        return [name for name, check in checks.items() if check.isChecked()]

    def _build_file_hash_page(self) -> QScrollArea:
        page, layout = self._page("file_hash", "file_hash_subtitle")
        self.hash_file_picker = self._drop(self._update_hash_file_details)
        self.hash_preview_card = self._card("file_preview", "no_file_selected_yet")
        algo_card = self._card("algorithms", "algorithm_note")
        self.hash_algorithm_checks = self._algorithm_grid(["SHA-256"])
        algo_card.body.addLayout(self.hash_algorithm_checks["layout"])
        row = QHBoxLayout()
        self.generate_hash_button = self._button("generate_hashes", True)
        self.generate_hash_button.clicked.connect(self.generate_file_hashes)
        self.save_hash_button = self._button("manual_save_session")
        self.save_hash_button.clicked.connect(lambda: self._save_session(self.tr("manual_hash_session")))
        row.addWidget(self.generate_hash_button)
        row.addWidget(self.save_hash_button)
        row.addStretch(1)
        self.hash_progress = QProgressBar()
        self.hash_results_layout = QVBoxLayout()
        self.hash_results_layout.setSpacing(12)
        layout.addWidget(self.hash_file_picker)
        layout.addWidget(self.hash_preview_card)
        layout.addWidget(algo_card)
        layout.addLayout(row)
        layout.addWidget(self.hash_progress)
        layout.addLayout(self.hash_results_layout)
        layout.addStretch(1)
        return page

    def _build_integrity_page(self) -> QScrollArea:
        page, layout = self._page("integrity", "integrity_subtitle")
        self.compare_file_picker = self._drop(self._update_compare_file_details)
        self.compare_preview = self._card("selected_file", "choose_file_compare")
        card = self._card("compare", "compare_hint")
        form = QGridLayout()
        self.compare_algorithm = QComboBox()
        self.compare_algorithm.addItems(ALGORITHMS.keys())
        self.compare_algorithm.setCurrentText("SHA-256")
        self.expected_hash_input = self._line_edit("expected_hash")
        form.addWidget(self._label("algorithm"), 0, 0)
        form.addWidget(self.compare_algorithm, 0, 1)
        form.addWidget(self._label("expected_hash"), 1, 0)
        form.addWidget(self.expected_hash_input, 1, 1)
        form.setColumnStretch(1, 1)
        card.body.addLayout(form)
        self.compare_button = self._button("check_integrity", True)
        self.compare_button.clicked.connect(self.compare_hash)
        self.compare_progress = QProgressBar()
        self.compare_result_label = self._label("waiting_comparison", "Muted")
        self.compare_hash_layout = QVBoxLayout()
        layout.addWidget(self.compare_file_picker)
        layout.addWidget(self.compare_preview)
        layout.addWidget(card)
        layout.addWidget(self.compare_button, alignment=Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(self.compare_progress)
        layout.addWidget(self.compare_result_label)
        layout.addLayout(self.compare_hash_layout)
        layout.addStretch(1)
        return page

    def _build_crypto_page(self) -> QScrollArea:
        page, layout = self._page("crypto", "crypto_subtitle")
        self.crypto_file_picker = self._drop(self._update_crypto_file_details)
        self.crypto_preview = self._card("selected_file", "choose_file_crypto")
        card = self._card("aes_operation", "aes_hint")
        self.output_path_input = self._line_edit("output_path")
        choose_output = self._button("choose_output")
        choose_output.clicked.connect(self.choose_output_path)
        output_row = QHBoxLayout()
        output_row.addWidget(self.output_path_input, 1)
        output_row.addWidget(choose_output)
        self.password_input = self._line_edit("password")
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm_password_input = self._line_edit("confirm_password")
        self.confirm_password_input.setEchoMode(QLineEdit.EchoMode.Password)
        card.body.addLayout(output_row)
        card.body.addWidget(self.password_input)
        card.body.addWidget(self.confirm_password_input)
        row = QHBoxLayout()
        self.encrypt_button = self._button("encrypt_file", True)
        self.decrypt_button = self._button("decrypt_file")
        self.encrypt_button.clicked.connect(lambda: self.run_crypto("encrypt"))
        self.decrypt_button.clicked.connect(lambda: self.run_crypto("decrypt"))
        row.addWidget(self.encrypt_button)
        row.addWidget(self.decrypt_button)
        row.addStretch(1)
        self.crypto_progress = QProgressBar()
        self.crypto_status = self._label("ready", "Muted")
        layout.addWidget(self.crypto_file_picker)
        layout.addWidget(self.crypto_preview)
        layout.addWidget(card)
        layout.addLayout(row)
        layout.addWidget(self.crypto_progress)
        layout.addWidget(self.crypto_status)
        layout.addStretch(1)
        return page

    def _build_text_hash_page(self) -> QScrollArea:
        page, layout = self._page("text_hash", "text_hash_subtitle")
        card = self._card("text_input", "text_input_hint")
        self.text_input = self._plain_text("type_or_paste_text")
        self.text_algorithm_checks = self._algorithm_grid(["SHA-256"])
        card.body.addWidget(self.text_input)
        card.body.addLayout(self.text_algorithm_checks["layout"])
        self.text_button = self._button("generate_text_hashes", True)
        self.text_button.clicked.connect(self.generate_text_hashes)
        self.text_results_layout = QVBoxLayout()
        layout.addWidget(card)
        layout.addWidget(self.text_button, alignment=Qt.AlignmentFlag.AlignLeft)
        layout.addLayout(self.text_results_layout)
        layout.addStretch(1)
        return page

    def _build_password_page(self) -> QScrollArea:
        page, layout = self._page("password_hash", "password_hash_subtitle")
        card = self._card("bcrypt_password_hashing", "bcrypt_hint")
        self.password_hash_input = self._line_edit("password")
        self.password_hash_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.existing_bcrypt_input = self._plain_text("existing_bcrypt")
        self.existing_bcrypt_input.setMaximumHeight(120)
        card.body.addWidget(self.password_hash_input)
        card.body.addWidget(self.existing_bcrypt_input)
        row = QHBoxLayout()
        self.hash_password_button = self._button("hash_password", True)
        self.verify_password_button = self._button("verify_password")
        self.hash_password_button.clicked.connect(lambda: self.run_password_job("hash"))
        self.verify_password_button.clicked.connect(lambda: self.run_password_job("verify"))
        row.addWidget(self.hash_password_button)
        row.addWidget(self.verify_password_button)
        row.addStretch(1)
        self.password_result_layout = QVBoxLayout()
        layout.addWidget(card)
        layout.addLayout(row)
        layout.addLayout(self.password_result_layout)
        layout.addStretch(1)
        return page

    def _build_file_info_page(self) -> QScrollArea:
        page, layout = self._page("file_info", "file_info_subtitle")
        self.info_file_picker = self._drop(self._update_info_file_details)
        self.file_info_grid = QGridLayout()
        self.file_info_grid.setSpacing(14)
        self.info_progress = QProgressBar()
        self.info_hash_layout = QVBoxLayout()
        layout.addWidget(self.info_file_picker)
        layout.addLayout(self.file_info_grid)
        layout.addWidget(self.info_progress)
        layout.addLayout(self.info_hash_layout)
        layout.addStretch(1)
        self._set_info_tiles({})
        return page

    def _build_virustotal_page(self) -> QScrollArea:
        page, layout = self._page("virustotal", "vt_subtitle")
        privacy = self._card("privacy_note", "vt_privacy")
        self.vt_file_picker = self._drop(self._update_vt_file, "drop_vt_file")
        card = self._card("scan_input", "scan_input_hint")
        self.vt_hash_input = self._line_edit("vt_hash_placeholder")
        card.body.addWidget(self.vt_hash_input)
        row = QHBoxLayout()
        self.vt_hash_button = self._button("lookup_hash", True)
        self.vt_file_button = self._button("upload_scan_file")
        self.vt_settings_button = self._button("api_key_settings")
        self.vt_hash_button.clicked.connect(lambda: self.run_virustotal("hash"))
        self.vt_file_button.clicked.connect(lambda: self.run_virustotal("file"))
        self.vt_settings_button.clicked.connect(self._open_api_key_dialog)
        row.addWidget(self.vt_hash_button)
        row.addWidget(self.vt_file_button)
        row.addWidget(self.vt_settings_button)
        row.addStretch(1)
        self.vt_progress = QProgressBar()
        self.vt_results_layout = QVBoxLayout()
        layout.addWidget(privacy)
        layout.addWidget(self.vt_file_picker)
        layout.addWidget(card)
        layout.addLayout(row)
        layout.addWidget(self.vt_progress)
        layout.addLayout(self.vt_results_layout)
        layout.addStretch(1)
        return page

    def _build_export_page(self) -> QScrollArea:
        page, layout = self._page("export", "export_subtitle")
        card = self._card("report_contents", "report_contents_hint")
        self.export_preview = QPlainTextEdit()
        self.export_preview.setReadOnly(True)
        card.body.addWidget(self.export_preview)
        row = QHBoxLayout()
        self.export_txt_button = self._button("export_txt", True)
        self.export_pdf_button = self._button("export_pdf")
        self.export_txt_button.clicked.connect(lambda: self.export_report("txt"))
        self.export_pdf_button.clicked.connect(lambda: self.export_report("pdf"))
        row.addWidget(self.export_txt_button)
        row.addWidget(self.export_pdf_button)
        row.addStretch(1)
        layout.addWidget(card)
        layout.addLayout(row)
        layout.addStretch(1)
        return page

    def _build_developer_page(self) -> QScrollArea:
        page, layout = self._page("developer", "developer_subtitle")
        card = self._card("token_management", "token_hint")
        token_row = QHBoxLayout()
        self.token_name_input = self._line_edit("token_name")
        generate_button = self._button("generate_token", True)
        generate_button.clicked.connect(self.generate_token)
        token_row.addWidget(self.token_name_input, 1)
        token_row.addWidget(generate_button)
        self.token_list = QListWidget()
        card.body.addLayout(token_row)
        card.body.addWidget(self.token_list)
        examples = self._card("api_ready_examples", "api_examples_hint")
        self.example_layout = QVBoxLayout()
        examples.body.addLayout(self.example_layout)
        layout.addWidget(card)
        layout.addWidget(examples)
        layout.addStretch(1)
        self._refresh_tokens()
        self._populate_examples()
        return page

    def _build_sessions_page(self) -> QScrollArea:
        page, layout = self._page("sessions", "sessions_subtitle")
        card = self._card("session_history", "session_history_hint")
        search_row = QHBoxLayout()
        self.session_search_input = self._line_edit("search_sessions")
        self.session_search_input.textChanged.connect(self._refresh_sessions)
        save_button = self._button("save_current", True)
        load_button = self._button("load_selected")
        delete_button = self._button("delete_selected")
        save_button.clicked.connect(lambda: self._save_session(self.tr("manual_session")))
        load_button.clicked.connect(self._load_selected_session)
        delete_button.clicked.connect(self._delete_selected_session)
        search_row.addWidget(self.session_search_input, 1)
        search_row.addWidget(save_button)
        search_row.addWidget(load_button)
        search_row.addWidget(delete_button)
        self.session_list = QListWidget()
        card.body.addLayout(search_row)
        card.body.addWidget(self.session_list)
        layout.addWidget(card)
        layout.addStretch(1)
        self._refresh_sessions()
        return page

    def retranslate_ui(self) -> None:
        self.setWindowTitle(self.tr("app_name"))
        self.title_label.setText(self.tr("app_name"))
        self.badge_label.setText(self.tr("privacy_badge"))
        self.api_button.setText(self.tr("api_key"))
        self.lang.apply_app_direction(QApplication.instance())
        for button in self.nav_buttons:
            key = button.property("i18n_key")
            icon = button.property("icon_text")
            button.setText(f"{icon}  {self.tr(key)}")
        for widget in self.findChildren(QWidget):
            key = widget.property("i18n_key")
            if key and hasattr(widget, "setText"):
                widget.setText(self.tr(key))
            placeholder_key = widget.property("placeholder_key")
            if placeholder_key and hasattr(widget, "setPlaceholderText"):
                widget.setPlaceholderText(self.tr(placeholder_key))
        for card in self.translatable_cards:
            card.retranslate()
        for drop in self.translatable_drops:
            drop.retranslate()
        for result_card in self.findChildren(HashResultCard):
            result_card.retranslate()
        if self.current_vt_selected_name:
            self.vt_hash_input.setPlaceholderText(
                self.tr("selected_dynamic", name=self.current_vt_selected_name)
            )
        self._refresh_match_labels()
        self._set_info_tiles(self.session_state.get("file_info", {}))
        self._refresh_tokens()
        self._refresh_sessions()
        self._update_export_preview()

    def _language_changed(self, index: int) -> None:
        language = list(LANGUAGES.keys())[index]
        self.lang.set_language(language)
        self.settings["language"] = language
        save_settings(self.settings)
        self.retranslate_ui()

    def set_page(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        self._update_export_preview()
        for i, button in enumerate(self.nav_buttons):
            button.setChecked(i == index)
            button.setProperty("active", i == index)
            self._refresh_style(button)

    def _open_api_key_dialog(self) -> None:
        if ApiKeyDialog(self).exec():
            self.toast.show_message(self.tr("vt_api_saved"))

    def copy_text(self, text: str) -> None:
        QApplication.clipboard().setText(text)
        self.toast.show_message(self.tr("copied"))

    def _clear_layout(self, layout) -> None:
        while layout.count():
            item = layout.takeAt(0)
            widget = item.widget()
            child_layout = item.layout()
            if widget:
                widget.deleteLater()
            elif child_layout:
                self._clear_layout(child_layout)

    def _show_hash_results(self, results: dict[str, str], target_layout) -> None:
        self._clear_layout(target_layout)
        for algorithm, digest in results.items():
            card = HashResultCard(self, algorithm, digest)
            target_layout.addWidget(card)

    def _file_summary(self, details: FileDetails) -> dict[str, str]:
        return {
            "name": details.name,
            "size": details.readable_size,
            "type": self.tr_error(details.file_type),
            "extension": self.tr_error(details.extension),
            "last_modified": details.readable_modified_at,
            "path": str(details.path),
        }

    def _set_card_summary(self, card: Card, details: FileDetails | None) -> None:
        while card.body.count() > 2:
            item = card.body.takeAt(2)
            if item.widget():
                item.widget().deleteLater()
        if not details:
            return
        grid = QGridLayout()
        summary = self._file_summary(details)
        for index, (label, value) in enumerate(summary.items()):
            grid.addWidget(QLabel(self.tr(label)), index, 0)
            value_label = QLabel(value)
            value_label.setWordWrap(True)
            value_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            grid.addWidget(value_label, index, 1)
        card.body.addLayout(grid)

    def _get_file(self, path_text: str) -> Path | None:
        try:
            return get_file_details(path_text).path
        except Exception as exc:
            self.toast.show_message(self.tr_error(str(exc)), success=False)
            return None

    def _update_hash_file_details(self, path: str) -> None:
        try:
            details = get_file_details(path)
            self._set_card_summary(self.hash_preview_card, details)
            self.session_state["file_info"] = self._file_summary(details)
            self.toast.show_message(self.tr("file_loaded"))
            self._autosave()
        except Exception as exc:
            self.toast.show_message(self.tr_error(str(exc)), success=False)

    def _update_compare_file_details(self, path: str) -> None:
        try:
            self._set_card_summary(self.compare_preview, get_file_details(path))
        except Exception as exc:
            self.toast.show_message(self.tr_error(str(exc)), success=False)

    def _update_crypto_file_details(self, path: str) -> None:
        try:
            details = get_file_details(path)
            self._set_card_summary(self.crypto_preview, details)
            self.output_path_input.setText(str(default_encrypted_path(details.path)))
        except Exception as exc:
            self.toast.show_message(self.tr_error(str(exc)), success=False)

    def _update_vt_file(self, path: str) -> None:
        try:
            details = get_file_details(path)
            self.current_vt_selected_name = details.name
            self.vt_hash_input.setPlaceholderText(self.tr("selected_dynamic", name=details.name))
            self.toast.show_message(self.tr("file_ready_vt"))
        except Exception as exc:
            self.toast.show_message(self.tr_error(str(exc)), success=False)

    def generate_file_hashes(self) -> None:
        path = self._get_file(self.hash_file_picker.path())
        algorithms = self._selected_algorithms(self.hash_algorithm_checks)
        if not path or not algorithms:
            self.toast.show_message(self.tr("choose_file_algorithm"), success=False)
            return
        self.generate_hash_button.setEnabled(False)
        self.hash_progress.setValue(0)
        self._clear_layout(self.hash_results_layout)
        worker = HashWorker(path, algorithms)
        self.workers.append(worker)
        worker.progress.connect(self.hash_progress.setValue)
        worker.finished.connect(self._file_hash_finished)
        worker.failed.connect(lambda message: self._worker_failed(message, self.generate_hash_button))
        worker.start()

    def _file_hash_finished(self, results: dict) -> None:
        self.generate_hash_button.setEnabled(True)
        self.session_state["hashes"] = dict(results)
        self._show_hash_results(dict(results), self.hash_results_layout)
        self.toast.show_message(self.tr("hash_generated"))
        self._autosave()

    def compare_hash(self) -> None:
        path = self._get_file(self.compare_file_picker.path())
        expected = normalize_hash(self.expected_hash_input.text())
        if not path or not expected:
            self.toast.show_message(self.tr("choose_file_expected"), success=False)
            return
        self.compare_button.setEnabled(False)
        self.compare_progress.setValue(0)
        self.compare_result_label.setText(self.tr("checking"))
        self.compare_result_label.setObjectName("Muted")
        self._refresh_style(self.compare_result_label)
        self._clear_layout(self.compare_hash_layout)
        worker = HashWorker(path, [self.compare_algorithm.currentText()])
        self.workers.append(worker)
        worker.progress.connect(self.compare_progress.setValue)
        worker.finished.connect(self._compare_finished)
        worker.failed.connect(lambda message: self._worker_failed(message, self.compare_button))
        worker.start()

    def _compare_finished(self, results: dict) -> None:
        self.compare_button.setEnabled(True)
        algorithm = self.compare_algorithm.currentText()
        generated = results[algorithm]
        matched = normalize_hash(generated) == normalize_hash(self.expected_hash_input.text())
        self.last_compare_matched = matched
        self._refresh_match_labels()
        self._show_hash_results({algorithm: generated}, self.compare_hash_layout)
        self.session_state["integrity"] = {
            "algorithm": algorithm,
            "expected": self.expected_hash_input.text(),
            "generated": generated,
            "result": self.tr("match") if matched else self.tr("not_match"),
        }
        self.toast.show_message(self.tr("integrity_complete"), success=matched)
        self._autosave()

    def choose_output_path(self) -> None:
        suggested = self.output_path_input.text() or "output.enc"
        path, _ = QFileDialog.getSaveFileName(self, self.tr("choose_output_file"), suggested)
        if path:
            self.output_path_input.setText(path)

    def run_crypto(self, operation: str) -> None:
        path = self._get_file(self.crypto_file_picker.path())
        if not path:
            return
        password = self.password_input.text()
        if not password:
            self.toast.show_message(self.tr("enter_password"), success=False)
            return
        if operation == "encrypt" and password != self.confirm_password_input.text():
            self.toast.show_message(self.tr("passwords_do_not_match"), success=False)
            return
        output_text = self.output_path_input.text().strip()
        if not output_text:
            output_text = str(default_encrypted_path(path) if operation == "encrypt" else default_decrypted_path(path))
            self.output_path_input.setText(output_text)
        output_path = Path(output_text).expanduser().resolve()
        self.encrypt_button.setEnabled(False)
        self.decrypt_button.setEnabled(False)
        self.crypto_status.setText(self.tr("encrypting" if operation == "encrypt" else "decrypting"))
        self.crypto_progress.setValue(0)
        worker = CryptoWorker(operation, path, output_path, password)
        self.workers.append(worker)
        worker.progress.connect(self.crypto_progress.setValue)
        worker.finished.connect(lambda result: self._crypto_finished(operation, result))
        worker.failed.connect(self._crypto_failed)
        worker.start()

    def _crypto_finished(self, operation: str, result: str) -> None:
        self.encrypt_button.setEnabled(True)
        self.decrypt_button.setEnabled(True)
        status_key = "encrypt_complete" if operation == "encrypt" else "decrypt_complete"
        self.crypto_status.setText(f"{self.tr(status_key)}: {result}")
        self.session_state.setdefault("encryption", []).append(
            {"operation": self.tr(status_key), "output": result, "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")}
        )
        self.toast.show_message(self.tr(status_key))
        self._autosave()

    def _crypto_failed(self, message: str) -> None:
        self.encrypt_button.setEnabled(True)
        self.decrypt_button.setEnabled(True)
        text = self.tr_error(message)
        self.crypto_status.setText(text)
        self.toast.show_message(text, success=False)

    def generate_text_hashes(self) -> None:
        algorithms = self._selected_algorithms(self.text_algorithm_checks)
        if not algorithms:
            self.toast.show_message(self.tr("select_algorithm"), success=False)
            return
        results = hash_text(self.text_input.toPlainText(), algorithms)
        self._show_hash_results(results, self.text_results_layout)
        self.session_state["text_hashes"] = results
        self.toast.show_message(self.tr("text_hashed"))
        self._autosave()

    def run_password_job(self, operation: str) -> None:
        self.hash_password_button.setEnabled(False)
        self.verify_password_button.setEnabled(False)
        self._clear_layout(self.password_result_layout)
        worker = PasswordWorker(operation, self.password_hash_input.text(), self.existing_bcrypt_input.toPlainText().strip())
        self.workers.append(worker)
        worker.finished.connect(lambda result: self._password_finished(operation, result))
        worker.failed.connect(self._password_failed)
        worker.start()

    def _password_finished(self, operation: str, result: object) -> None:
        self.hash_password_button.setEnabled(True)
        self.verify_password_button.setEnabled(True)
        if operation == "hash":
            self._show_hash_results({"bcrypt": str(result)}, self.password_result_layout)
            self.toast.show_message(self.tr("password_hash_generated"))
        else:
            self.last_password_matched = bool(result)
            self._refresh_match_labels()
            self.toast.show_message(self.tr("password_verified"), success=bool(result))

    def _password_failed(self, message: str) -> None:
        self.hash_password_button.setEnabled(True)
        self.verify_password_button.setEnabled(True)
        self.toast.show_message(self.tr_error(message), success=False)

    def _update_info_file_details(self, path: str) -> None:
        file_path = self._get_file(path)
        if not file_path:
            return
        self.info_progress.setValue(0)
        self._clear_layout(self.info_hash_layout)
        worker = FileInfoWorker(file_path)
        self.workers.append(worker)
        worker.progress.connect(self.info_progress.setValue)
        worker.finished.connect(self._info_finished)
        worker.failed.connect(lambda message: self.toast.show_message(self.tr_error(message), success=False))
        worker.start()

    def _set_info_tiles(self, info: dict[str, Any]) -> None:
        if not hasattr(self, "file_info_grid"):
            return
        self._clear_layout(self.file_info_grid)
        data = info or {
            "file_name": self.tr("no_file_selected"),
            "file_size": "-",
            "file_extension": "-",
            "mime_type": "-",
            "last_modified": "-",
            "entropy": "-",
        }
        for index, (label, value) in enumerate(data.items()):
            if label in {"sha256", "path"}:
                continue
            tile = QFrame()
            tile.setObjectName("InfoTile")
            tile_layout = QVBoxLayout(tile)
            tile_layout.setContentsMargins(16, 14, 16, 14)
            title = QLabel(
                self.tr(label)
                if label
                in {
                    "file_name",
                    "file_size",
                    "file_extension",
                    "mime_type",
                    "last_modified",
                    "entropy",
                    "name",
                    "size",
                    "type",
                    "extension",
                    "path",
                }
                else label.replace("_", " ").title()
            )
            title.setObjectName("Muted")
            body = QLabel(str(value))
            body.setWordWrap(True)
            body.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            tile_layout.addWidget(title)
            tile_layout.addWidget(body)
            self.file_info_grid.addWidget(tile, index // 2, index % 2)

    def _info_finished(self, info: dict) -> None:
        self.session_state["file_info"] = dict(info)
        self._set_info_tiles(dict(info))
        self._show_hash_results({"SHA-256": info["sha256"]}, self.info_hash_layout)
        self.toast.show_message(self.tr("file_info_ready"))
        self._autosave()

    def run_virustotal(self, mode: str) -> None:
        api_key = load_virustotal_api_key()
        if not api_key:
            self.toast.show_message(self.tr("add_vt_key"), success=False)
            self._open_api_key_dialog()
            return
        value = self.vt_file_picker.path() if mode == "file" else self.vt_hash_input.text().strip()
        if not value:
            self.toast.show_message(self.tr("choose_file_or_hash"), success=False)
            return
        self.vt_hash_button.setEnabled(False)
        self.vt_file_button.setEnabled(False)
        self.vt_progress.setValue(0)
        self._clear_layout(self.vt_results_layout)
        worker = VirusTotalWorker(api_key, mode, value)
        self.workers.append(worker)
        worker.progress.connect(self.vt_progress.setValue)
        worker.finished.connect(self._vt_finished)
        worker.failed.connect(self._vt_failed)
        worker.start()

    def _vt_finished(self, summary: dict) -> None:
        self.vt_hash_button.setEnabled(True)
        self.vt_file_button.setEnabled(True)
        translated = self._translate_summary(summary)
        self.session_state["virustotal"] = dict(translated)
        self._render_key_value_panel(self.vt_results_layout, translated, "vt_summary")
        vendors = summary.get("vendor_detections") or []
        if vendors:
            vendors_card = self._card("vendor_detections", "vendor_detections_hint")
            for vendor in vendors:
                label = QLabel(vendor)
                label.setWordWrap(True)
                vendors_card.body.addWidget(label)
            self.vt_results_layout.addWidget(vendors_card)
        self.toast.show_message(self.tr("vt_scan_complete"))
        self._autosave()

    def _vt_failed(self, message: str) -> None:
        self.vt_hash_button.setEnabled(True)
        self.vt_file_button.setEnabled(True)
        self.toast.show_message(self.tr_error(message), success=False)

    def export_report(self, format_name: str) -> None:
        suffix = "pdf" if format_name == "pdf" else "txt"
        path, _ = QFileDialog.getSaveFileName(self, self.tr("export_report"), f"hashguard-report.{suffix}")
        if not path:
            return
        self.session_state["_language"] = self.lang.language
        worker = ExportWorker(Path(path), self.session_state, format_name)
        self.workers.append(worker)
        worker.finished.connect(lambda result: self.toast.show_message(self.tr("exported", path=result)))
        worker.failed.connect(lambda message: self.toast.show_message(self.tr_error(message), success=False))
        worker.start()

    def _update_export_preview(self) -> None:
        if hasattr(self, "export_preview"):
            self.export_preview.setPlainText(json.dumps(self.session_state, indent=2, ensure_ascii=False))

    def generate_token(self) -> None:
        record = generate_developer_token(self.token_name_input.text().strip() or "local")
        self._refresh_tokens()
        self.copy_text(record["token"])

    def _refresh_tokens(self) -> None:
        if not hasattr(self, "token_list"):
            return
        self.token_list.clear()
        for record in load_settings().get("developer_tokens", []):
            item = QListWidgetItem(f"{record.get('name')}: {record.get('token')}")
            item.setData(Qt.ItemDataRole.UserRole, record.get("token"))
            self.token_list.addItem(item)

    def _populate_examples(self) -> None:
        for title_key, code in EXAMPLES:
            card = self._card(title_key)
            label = QLabel(code)
            label.setObjectName("HashText")
            label.setWordWrap(True)
            button = self._button("copy_example")
            button.clicked.connect(lambda _, text=code: self.copy_text(text))
            card.body.addWidget(label)
            card.body.addWidget(button, alignment=Qt.AlignmentFlag.AlignRight)
            self.example_layout.addWidget(card)

    def _save_session(self, title: str) -> None:
        record = self.session_store.save_session(self.session_state, title)
        self.session_state["id"] = record["id"]
        self.toast.show_message(self.tr("session_saved"))
        self._refresh_sessions()

    def _autosave(self) -> None:
        self.session_store.save_session(self.session_state, self.tr("autosaved_session"))
        self._update_export_preview()
        self._refresh_sessions()

    def _refresh_sessions(self) -> None:
        if not hasattr(self, "session_list"):
            return
        self.session_list.clear()
        query = self.session_search_input.text() if hasattr(self, "session_search_input") else ""
        for session in self.session_store.search(query):
            updated = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(session.get("updated_at", 0)))
            item = QListWidgetItem(f"{session.get('title')} | {updated}")
            item.setData(Qt.ItemDataRole.UserRole, session)
            self.session_list.addItem(item)

    def _load_selected_session(self) -> None:
        item = self.session_list.currentItem()
        if not item:
            self.toast.show_message(self.tr("select_session_first"), success=False)
            return
        session = item.data(Qt.ItemDataRole.UserRole)
        self.session_state = session.get("state", {})
        self._update_export_preview()
        self.toast.show_message(self.tr("session_loaded"))

    def _delete_selected_session(self) -> None:
        item = self.session_list.currentItem()
        if not item:
            return
        session = item.data(Qt.ItemDataRole.UserRole)
        self.session_store.delete_session(session.get("id"))
        self._refresh_sessions()
        self.toast.show_message(self.tr("session_deleted"))

    def _restore_last_session(self) -> None:
        last = self.session_store.last_session()
        if last:
            self.session_state = last.get("state", self.session_state)
            self._update_export_preview()

    def _render_key_value_panel(self, layout, values: dict, title_key: str) -> None:
        card = self._card(title_key)
        grid = QGridLayout()
        row = 0
        for key, value in values.items():
            if key == "vendor_detections":
                continue
            grid.addWidget(
                QLabel(
                    self.tr(key)
                    if key
                    in {
                        "verdict",
                        "detection_ratio",
                        "threats_detected",
                        "suspicious",
                        "harmless",
                        "undetected",
                        "scan_date",
                    }
                    else key.replace("_", " ").title()
                ),
                row,
                0,
            )
            label = QLabel(str(value))
            label.setWordWrap(True)
            grid.addWidget(label, row, 1)
            row += 1
        card.body.addLayout(grid)
        layout.addWidget(card)

    def _translate_summary(self, summary: dict) -> dict:
        result = dict(summary)
        verdict_map = {
            "Malicious": self.tr("malicious"),
            "Suspicious": self.tr("suspicious"),
            "No threats detected": self.tr("no_threats"),
            "Pending or unavailable": self.tr("pending_unavailable"),
        }
        if result.get("verdict") in verdict_map:
            result["verdict"] = verdict_map[result["verdict"]]
        if result.get("scan_date") in verdict_map:
            result["scan_date"] = verdict_map[result["scan_date"]]
        return result

    def _refresh_match_labels(self) -> None:
        if self.last_compare_matched is not None:
            self.compare_result_label.setText(self.tr("match" if self.last_compare_matched else "not_match"))
            self.compare_result_label.setObjectName("SuccessText" if self.last_compare_matched else "ErrorText")
            self._refresh_style(self.compare_result_label)
        if self.last_password_matched is not None:
            self._clear_layout(self.password_result_layout)
            label = QLabel(self.tr("password_matches" if self.last_password_matched else "password_not_match"))
            label.setObjectName("SuccessText" if self.last_password_matched else "ErrorText")
            self.password_result_layout.addWidget(label)

    def _worker_failed(self, message: str, button: QPushButton) -> None:
        button.setEnabled(True)
        self.toast.show_message(self.tr_error(message), success=False)

    def _refresh_style(self, widget: QWidget) -> None:
        widget.style().unpolish(widget)
        widget.style().polish(widget)


def run() -> None:
    setup_logging()
    enable_windows_taskbar_icon()
    app = QApplication(sys.argv)
    app.setWindowIcon(app_icon())
    app.setStyle("Fusion")
    app.setStyleSheet(APP_STYLESHEET)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())

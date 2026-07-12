APP_STYLESHEET = """
* {
    font-family: "Segoe UI", "Inter", Arial, sans-serif;
    font-size: 14px;
    letter-spacing: 0px;
}
QMainWindow, QWidget#AppRoot {
    background: #0f172a;
    color: #e5edf7;
}
QFrame#TopBar, QFrame#Sidebar, QFrame#GlassCard, QFrame#ResultCard, QFrame#InfoTile {
    background: rgba(30, 41, 59, 0.72);
    border: 1px solid rgba(148, 163, 184, 0.18);
    border-radius: 18px;
}
QLabel#AppTitle {
    color: #f8fafc;
    font-size: 24px;
    font-weight: 800;
}
QLabel#PageTitle {
    color: #f8fafc;
    font-size: 28px;
    font-weight: 800;
}
QLabel#Muted, QLabel#CardHint {
    color: #94a3b8;
}
QLabel#Badge {
    background: rgba(20, 184, 166, 0.12);
    border: 1px solid rgba(45, 212, 191, 0.35);
    border-radius: 14px;
    color: #99f6e4;
    padding: 7px 12px;
    font-weight: 700;
}
QLabel#PillRecommended {
    background: rgba(34, 197, 94, 0.14);
    border: 1px solid rgba(74, 222, 128, 0.32);
    border-radius: 12px;
    color: #86efac;
    padding: 4px 8px;
    font-size: 12px;
    font-weight: 700;
}
QLabel#PillWeak {
    background: rgba(245, 158, 11, 0.14);
    border: 1px solid rgba(251, 191, 36, 0.32);
    border-radius: 12px;
    color: #fcd34d;
    padding: 4px 8px;
    font-size: 12px;
    font-weight: 700;
}
QLabel#PillBad {
    background: rgba(239, 68, 68, 0.14);
    border: 1px solid rgba(248, 113, 113, 0.32);
    border-radius: 12px;
    color: #fca5a5;
    padding: 4px 8px;
    font-size: 12px;
    font-weight: 700;
}
QLabel#DropZone {
    background: rgba(15, 23, 42, 0.72);
    border: 1px dashed rgba(125, 211, 252, 0.38);
    border-radius: 16px;
    color: #bfdbfe;
    padding: 18px;
}
QLabel#HashText {
    color: #e2e8f0;
    font-family: "Consolas", "Cascadia Mono", monospace;
    background: rgba(15, 23, 42, 0.48);
    border: 1px solid rgba(148, 163, 184, 0.15);
    border-radius: 12px;
    padding: 12px;
}
QLabel#SuccessText {
    color: #86efac;
    font-size: 20px;
    font-weight: 800;
}
QLabel#ErrorText {
    color: #fca5a5;
    font-size: 20px;
    font-weight: 800;
}
QPushButton {
    background: rgba(51, 65, 85, 0.92);
    border: 1px solid rgba(148, 163, 184, 0.2);
    border-radius: 12px;
    color: #f8fafc;
    padding: 10px 14px;
    font-weight: 700;
}
QPushButton:hover {
    background: rgba(71, 85, 105, 0.96);
    border-color: rgba(125, 211, 252, 0.42);
}
QPushButton:pressed {
    background: rgba(30, 41, 59, 1);
}
QPushButton:disabled {
    color: #64748b;
    background: rgba(30, 41, 59, 0.55);
}
QPushButton#PrimaryButton {
    background: #2563eb;
    border-color: #3b82f6;
}
QPushButton#PrimaryButton:hover {
    background: #1d4ed8;
}
QPushButton#SidebarButton {
    background: transparent;
    border: 1px solid transparent;
    border-radius: 14px;
    color: #cbd5e1;
    font-weight: 700;
    padding: 13px 14px;
    text-align: left;
}
QPushButton#SidebarButton:hover {
    background: rgba(51, 65, 85, 0.68);
}
QPushButton#SidebarButton[active="true"] {
    background: rgba(37, 99, 235, 0.22);
    border-color: rgba(96, 165, 250, 0.42);
    color: #f8fafc;
}
QLineEdit, QPlainTextEdit, QComboBox {
    background: rgba(15, 23, 42, 0.76);
    border: 1px solid rgba(148, 163, 184, 0.2);
    border-radius: 12px;
    color: #f8fafc;
    padding: 10px 12px;
    selection-background-color: #2563eb;
}
QDialog {
    background: #0f172a;
    color: #e5edf7;
}
QListWidget {
    background: rgba(15, 23, 42, 0.76);
    border: 1px solid rgba(148, 163, 184, 0.2);
    border-radius: 12px;
    color: #f8fafc;
    padding: 8px;
}
QListWidget::item {
    border-radius: 10px;
    padding: 10px;
    margin: 3px;
}
QListWidget::item:hover {
    background: rgba(51, 65, 85, 0.72);
}
QListWidget::item:selected {
    background: rgba(37, 99, 235, 0.36);
}
QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus {
    border-color: #60a5fa;
}
QPlainTextEdit {
    min-height: 120px;
}
QCheckBox {
    color: #dbeafe;
    spacing: 8px;
}
QCheckBox::indicator {
    width: 18px;
    height: 18px;
    border-radius: 5px;
    border: 1px solid rgba(148, 163, 184, 0.4);
    background: rgba(15, 23, 42, 0.76);
}
QCheckBox::indicator:checked {
    background: #2563eb;
    border-color: #60a5fa;
}
QProgressBar {
    border: 1px solid rgba(148, 163, 184, 0.2);
    border-radius: 10px;
    background: rgba(15, 23, 42, 0.76);
    color: #dbeafe;
    text-align: center;
    min-height: 18px;
}
QProgressBar::chunk {
    background: #38bdf8;
    border-radius: 9px;
}
QScrollArea {
    border: none;
    background: transparent;
}
QScrollBar:vertical {
    background: transparent;
    width: 10px;
    margin: 4px 0;
}
QScrollBar::handle:vertical {
    background: rgba(148, 163, 184, 0.35);
    border-radius: 5px;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0;
}
"""

import sys, base64, hashlib, string, secrets
from PyQt5.QtWidgets import (
    QApplication, QWidget, QLabel, QLineEdit, QPushButton,
    QVBoxLayout, QHBoxLayout, QMessageBox, QTableWidget, QTableWidgetItem, QDialog, QInputDialog
)
from PyQt5.QtCore import Qt, QTimer
import sqlite3
from cryptography.fernet import Fernet


def get_db_connection():
    conn = sqlite3.connect("vault.db")
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS vault (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        site TEXT,
        username TEXT,
        password TEXT
    )""")
    conn.commit()
    return conn

def derive_key(master_password: str) -> Fernet:
    hashed = hashlib.sha256(master_password.encode()).digest()
    key_base64 = base64.urlsafe_b64encode(hashed)
    return Fernet(key_base64)

def generate_password(length=12, symbols=True, numbers=True):
    chars = string.ascii_letters
    if numbers: chars += string.digits
    if symbols: chars += "!@#$%^&*()-_=+[]{}"
    return ''.join(secrets.choice(chars) for _ in range(length))

class SecureVaultApp(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("🔐 SecureVault")
        self.setGeometry(200, 200, 700, 450)
        self.conn = get_db_connection()
        self.master_password = "1234"
        self.key = derive_key(self.master_password)
        self.passwords_visible = False
        self.idle_timer = QTimer()
        self.idle_timer.timeout.connect(self.auto_lock)
        self.idle_timer.start(5*60*1000)  # 5 minutes
        self.init_login_ui()

    def init_login_ui(self):
        self.clear_layout()
        layout = QVBoxLayout()
        self.setLayout(layout)

        title = QLabel("🔐 SecureVault Login")
        title.setAlignment(Qt.AlignCenter)
        title.setStyleSheet("font-size: 22px; font-weight: bold; color: #333;")

        self.master_input = QLineEdit()
        self.master_input.setEchoMode(QLineEdit.Password)
        self.master_input.setPlaceholderText("Enter Master Password")

        login_btn = QPushButton("Unlock Vault")
        login_btn.clicked.connect(self.unlock_vault)

        layout.addWidget(title)
        layout.addWidget(self.master_input)
        layout.addWidget(login_btn)
        self.setStyleSheet(self.global_styles())

    def unlock_vault(self):
        entered_password = self.master_input.text()
        if entered_password == self.master_password:
            self.key = derive_key(entered_password)
            self.init_main_ui()
        else:
            QMessageBox.warning(self, "Error", "Incorrect master password.")

    def init_main_ui(self):
        self.clear_layout()
        layout = QVBoxLayout()
        self.setLayout(layout)
        title = QLabel("🔐 SecureVault")
        title.setAlignment(Qt.AlignCenter)
        title.setStyleSheet("font-size: 22px; font-weight: bold; color: #333; margin: 10px;")
        self.site_input = QLineEdit(); self.site_input.setPlaceholderText("Website / App")
        self.username_input = QLineEdit(); self.username_input.setPlaceholderText("Username / Email")
        pass_layout = QHBoxLayout()
        self.password_input = QLineEdit(); self.password_input.setPlaceholderText("Password")
        self.password_input.setEchoMode(QLineEdit.Password)

        show_btn = QPushButton("👁"); show_btn.setCheckable(True); show_btn.toggled.connect(self.toggle_password_visibility)
        generate_btn = QPushButton("Generate"); generate_btn.clicked.connect(self.generate_new_password)

        pass_layout.addWidget(self.password_input)
        pass_layout.addWidget(show_btn)
        pass_layout.addWidget(generate_btn)

        add_btn = QPushButton("Add Password"); add_btn.clicked.connect(self.add_password)
        change_master_btn = QPushButton("Change Master Password"); change_master_btn.clicked.connect(self.change_master_password)
        self.table = QTableWidget(); self.table.setColumnCount(5)
        self.table.setHorizontalHeaderLabels(["Site", "Username", "Password", "Edit", "Delete"])
        self.table.setColumnWidth(0,150); self.table.setColumnWidth(1,150); self.table.setColumnWidth(2,150)
        self.table.setColumnWidth(3,50); self.table.setColumnWidth(4,50)

        layout.addWidget(title)
        layout.addWidget(self.site_input)
        layout.addWidget(self.username_input)
        layout.addLayout(pass_layout)
        layout.addWidget(add_btn)
        layout.addWidget(change_master_btn)
        layout.addWidget(self.table)

        self.setStyleSheet(self.global_styles())
        self.load_passwords()

   
    def add_password(self):
        site = self.site_input.text(); username = self.username_input.text(); password = self.password_input.text()
        if not site or not username or not password: QMessageBox.warning(self,"Error","All fields required"); return
        encrypted = self.key.encrypt(password.encode()).decode()
        c = self.conn.cursor(); c.execute("INSERT INTO vault (site,username,password) VALUES (?,?,?)",(site,username,encrypted)); self.conn.commit()
        self.site_input.clear(); self.username_input.clear(); self.password_input.clear()
        self.load_passwords()

    def load_passwords(self):
        self.table.setRowCount(0)
        c = self.conn.cursor(); c.execute("SELECT id,site,username,password FROM vault")
        for row_index,row_data in enumerate(c.fetchall()):
            _id, site, username, password_enc = row_data
            try: password = self.key.decrypt(password_enc.encode()).decode()
            except: password = "(locked)"
            if not self.passwords_visible: password="●●●●●●●●●"
            self.table.insertRow(row_index)
            self.table.setItem(row_index,0,QTableWidgetItem(site))
            self.table.setItem(row_index,1,QTableWidgetItem(username))
            self.table.setItem(row_index,2,QTableWidgetItem(password))

            edit_btn = QPushButton("✏️"); edit_btn.clicked.connect(lambda _,id=_id: self.edit_entry(id))
            self.table.setCellWidget(row_index,3,edit_btn)
            del_btn = QPushButton("🗑️"); del_btn.clicked.connect(lambda _,id=_id: self.delete_entry(id))
            self.table.setCellWidget(row_index,4,del_btn)

    def edit_entry(self,id):
        c = self.conn.cursor(); c.execute("SELECT site,username,password FROM vault WHERE id=?",(id,))
        row = c.fetchone(); site, username, password_enc = row
        try: password = self.key.decrypt(password_enc.encode()).decode()
        except: password=""

        new_site, ok1 = QInputDialog.getText(self,"Edit Site","Site:",text=site)
        if not ok1: return
        new_user, ok2 = QInputDialog.getText(self,"Edit Username","Username:",text=username)
        if not ok2: return
        new_pass, ok3 = QInputDialog.getText(self,"Edit Password","Password:",text=password)
        if not ok3: return

        encrypted = self.key.encrypt(new_pass.encode()).decode()
        c.execute("UPDATE vault SET site=?,username=?,password=? WHERE id=?",(new_site,new_user,encrypted,id)); self.conn.commit()
        self.load_passwords()

    def delete_entry(self,id):
        reply = QMessageBox.question(self,"Delete","Are you sure?",QMessageBox.Yes|QMessageBox.No)
        if reply==QMessageBox.Yes:
            c=self.conn.cursor(); c.execute("DELETE FROM vault WHERE id=?",(id,)); self.conn.commit()
            self.load_passwords()

  
    def toggle_password_visibility(self,checked): self.passwords_visible=checked; self.load_passwords()
    def generate_new_password(self): self.password_input.setText(generate_password())
    def auto_lock(self): QMessageBox.information(self,"Auto-Lock","Vault locked due to inactivity"); self.init_login_ui()
    def change_master_password(self):
        old_pw, ok1 = QInputDialog.getText(self,"Change Master Password","Enter current password:",QLineEdit.Password)
        if not ok1 or old_pw!=self.master_password: QMessageBox.warning(self,"Error","Incorrect password"); return
        new_pw, ok2 = QInputDialog.getText(self,"Change Master Password","Enter new password:",QLineEdit.Password)
        if not ok2: return
        new_key = derive_key(new_pw)
        c=self.conn.cursor(); c.execute("SELECT id,password FROM vault")
        for _id,password_enc in c.fetchall():
            decrypted=self.key.decrypt(password_enc.encode()).decode()
            re_encrypted = new_key.encrypt(decrypted.encode()).decode()
            c.execute("UPDATE vault SET password=? WHERE id=?",(re_encrypted,_id))
        self.conn.commit()
        self.master_password=new_pw
        self.key=new_key
        QMessageBox.information(self,"Success","Master password changed successfully!")
        self.load_passwords()

    def clear_layout(self):
        layout = self.layout()
        if layout is not None:
            while layout.count():
                item=layout.takeAt(0)
                widget=item.widget()
                if widget is not None: widget.deleteLater()
            QWidget().setLayout(layout)

    def global_styles(self):
        return """
            QWidget { background-color: #f4f4f4; }
            QLineEdit { background-color:white; border:1px solid #ccc; border-radius:6px; padding:6px; color:#333; }
            QLineEdit:focus { border-color:#0078d7; }
            QPushButton { background-color:#0078d7; color:white; border-radius:6px; padding:6px 10px; font-weight:bold; }
            QPushButton:hover { background-color:#005fa3; }
            QTableWidget { background-color:white; border:1px solid #ccc; border-radius:6px; gridline-color:#ddd; }
            QHeaderView::section { background-color:#0078d7; color:white; font-weight:bold; padding:4px; border:none; }
        """


if __name__=="__main__":
    app=QApplication(sys.argv)
    window=SecureVaultApp()
    window.show()
    sys.exit(app.exec_())

import sys
from PyQt5.QtWidgets import QApplication
from ui import SecureVaultApp
from database import init_db, add_entry, get_all_entries
from encryption import generate_key, encrypt_password, decrypt_password

def main():
    print("=== SecureVault Password Manager ===")
    master_pw = input("Enter master password: ")
    key = generate_key(master_pw)
    init_db()

    while True:
        print("\n1. Add new password")
        print("2. View saved passwords")
        print("3. Exit")

        choice = input("Choose: ")
        if choice == "1":
            site = input("Site: ")
            username = input("Username: ")
            password = input("Password: ")
            encrypted_pw = encrypt_password(password, key)
            add_entry(site, username, encrypted_pw)
            print("✅ Password added securely!")
        elif choice == "2":
            for row in get_all_entries():
                id, site, username, encrypted_pw = row
                try:
                    decrypted = decrypt_password(encrypted_pw, key)
                except:
                    decrypted = "(Invalid master password)"
                print(f"[{id}] {site} | {username} | {decrypted}")
        elif choice == "3":
            print("Goodbye 👋")
            break
        else:
            print("Invalid choice")

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = SecureVaultApp()
    window.show()
    sys.exit(app.exec_())

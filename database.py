import sqlite3

def init_db():
    conn = sqlite3.connect("securevault.db")
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS passwords (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    site TEXT NOT NULL,
                    username TEXT NOT NULL,
                    password_encrypted BLOB NOT NULL
                )''')
    conn.commit()
    conn.close()

def add_entry(site, username, password_encrypted):
    conn = sqlite3.connect("securevault.db")
    c = conn.cursor()
    c.execute("INSERT INTO passwords (site, username, password_encrypted) VALUES (?, ?, ?)",
              (site, username, password_encrypted))
    conn.commit()
    conn.close()

def get_all_entries():
    conn = sqlite3.connect("securevault.db")
    c = conn.cursor()
    c.execute("SELECT id, site, username, password_encrypted FROM passwords")
    rows = c.fetchall()
    conn.close()
    return rows

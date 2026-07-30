import sqlite3
from datetime import datetime

# The name of the file that will store all our data
DB_FILE = "waf_logs.db"

def setup_database():
    """
    Creates the database file and the attack_logs table if they don't already exist.
    """
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    
    # Create the table with our chosen schema
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS attack_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            ip_address TEXT,
            url TEXT,
            payload TEXT,
            engine TEXT
        )
    """)
    
    conn.commit()
    conn.close()
    print("[+] Database initialized successfully.")

def log_attack(ip_address: str, url: str, payload: str, engine: str):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    
    current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    cursor.execute("""
        INSERT INTO attack_logs (timestamp, ip_address, url, payload, engine)
        VALUES (?, ?, ?, ?, ?)
    """, (current_time, ip_address, url, payload, engine))
    
    conn.commit()
    conn.close()


def get_recent_logs(limit: int = 10):
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row 
    cursor = conn.cursor()
    
    cursor.execute("""
        SELECT * FROM attack_logs 
        ORDER BY id DESC 
        LIMIT ?
    """, (limit,))
    
    rows = cursor.fetchall()
    conn.close()
    
    return [dict(row) for row in rows]
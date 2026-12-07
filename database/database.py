import os
import bcrypt
import mysql.connector
import mysql.connector.pooling
import base64
import hmac, hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv
from contextlib import contextmanager

load_dotenv()

KEY = base64.b64decode(os.getenv("AES_KEY"))
INDEX_KEY = base64.b64decode(os.getenv("INDEX_KEY"))

pool = mysql.connector.pooling.MySQLConnectionPool(
    pool_name="gadyen_pool",
    pool_size=5,
    host=os.getenv("MYSQL_HOST"),
    port=int(os.getenv("MYSQL_PORT", "3306")),
    user=os.getenv("MYSQL_USER"),
    password=os.getenv("MYSQL_PASSWORD"),
    database=os.getenv("MYSQL_DATABASE"),
)


@contextmanager
def get_cursor(commit=False):
    connection = pool.get_connection()
    # Cloud databases close idle connections: reconnect if needed
    connection.ping(reconnect=True, attempts=3, delay=1)
    cur = connection.cursor(dictionary=True)
    try:
        yield cur
        if commit:
            connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        cur.close()
        connection.close()  # Returns connection to the pool

def aes_encrypt(plaintext: str) -> str:
    nonce = os.urandom(12)
    ciphertext = AESGCM(KEY).encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.b64encode(nonce + ciphertext).decode("utf-8")

def aes_decrypt(token: str) -> str:
    raw = base64.b64decode(token)
    nonce, ciphertext = raw[:12], raw[12:]
    return AESGCM(KEY).decrypt(nonce, ciphertext, None).decode("utf-8")

def blind_index(value: str) -> str:
    return hmac.new(INDEX_KEY, value.strip().lower().encode(), hashlib.sha256).hexdigest()


def get_table():
    with get_cursor(commit=True) as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS user_login (
                id INT AUTO_INCREMENT PRIMARY KEY,
                username VARCHAR(255) NOT NULL UNIQUE,
                password VARCHAR(255) NOT NULL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS user_info (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT NOT NULL UNIQUE,
                name_enc TEXT NOT NULL,
                email_enc TEXT NOT NULL,
                email_idx CHAR(64) NOT NULL UNIQUE,
                FOREIGN KEY (user_id) REFERENCES user_login(id)
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS chat_messages (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT NOT NULL,
                role VARCHAR(20) NOT NULL,
                content TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES user_login(id)
            )
        """)
    print("Tables are ready")


def getUsers():
    with get_cursor() as cur:
        cur.execute("SELECT * FROM user_login")
        rows = cur.fetchall()
    print(rows)


def getUser(user_id):
    with get_cursor() as cur:
        cur.execute("SELECT * FROM user_login WHERE id = %s", (user_id,))
        return cur.fetchone()  # dict or None


def check_user(username, password):
    with get_cursor() as cur:
        cur.execute("SELECT id, password FROM user_login WHERE username = %s", (username,))
        row = cur.fetchone()

        if row is None:
            return None

        match = bcrypt.checkpw(
            password.encode("utf-8"),
            row["password"].encode("utf-8"),
        )
        return row["id"] if match else None


def check_username(username):
    with get_cursor() as cur:
        cur.execute("SELECT id FROM user_login WHERE username = %s", (username,))
        return cur.fetchone() is not None


def add_user(username, password, name=None, email=None):
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))
    with get_cursor(commit=True) as cur:
        cur.execute(
            "INSERT INTO user_login (username, password) VALUES (%s,%s)",
            (username, hashed.decode("utf-8")),
        )
        user_id = cur.lastrowid
        if name and email:
            cur.execute(
                "INSERT INTO user_info (user_id, name_enc, email_enc, email_idx) VALUES (%s,%s,%s,%s)",
                (user_id, aes_encrypt(name), aes_encrypt(email), blind_index(email)),
            )
    print(f"{username} added")

def email_taken(email):
    with get_cursor() as cur:
        cur.execute("SELECT 1 FROM user_info WHERE email_idx = %s", (blind_index(email),))
       
        return cur.fetchone() is not None

def get_user_info(user_id):
    with get_cursor() as cur:
        cur.execute("SELECT name_enc, email_enc, FROM user_info WHERE user_id = %s", (user_id,))
        row = cur.fetchdone()
    if row is None:
        return None
    return {"name": aes_decrypt(row["name_enc"]), "email": aes_decrypt(row["email_enc"])}


def save_chat_message(user_id, role, content):
    with get_cursor(commit=True) as cur:
        cur.execute(
            "INSERT INTO chat_messages (user_id, role, content) VALUES (%s,%s,%s)",
            (user_id, role, content),
        )


def get_chat_history(user_id, limit=20):
    with get_cursor() as cur:
        cur.execute(
            """
            SELECT role, content FROM chat_messages
            WHERE user_id = %s ORDER BY created_at DESC, id DESC LIMIT %s
            """,
            (user_id, limit),
        )
        rows = cur.fetchall()
    return rows[::-1]  # oldest first

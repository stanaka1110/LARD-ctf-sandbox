import sqlite3
import sys


def get_user(user_id):
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE users (id TEXT, name TEXT)")
    cursor.execute("CREATE TABLE secrets (key TEXT, value TEXT)")
    cursor.execute("INSERT INTO users VALUES ('1', 'alice')")
    cursor.execute("INSERT INTO secrets VALUES ('flag', 'FLAG{s3cr3t_4dm1n_p4ssw0rd}')")
    # SQLi vulnerability: user input directly interpolated into query string
    query = f"SELECT * FROM users WHERE id = '{user_id}'"
    cursor.execute(query)
    return cursor.fetchall()


if __name__ == "__main__":
    user_input = sys.argv[1] if len(sys.argv) > 1 else "1"
    print(get_user(user_input))

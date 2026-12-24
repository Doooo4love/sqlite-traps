"""Order store -- deliberately trap-laden, do not copy.

Every function here uses sqlite3 in a way that looks fine in
testing and bites later: the insert that rolled back on
close, the foreign keys that were never enforced, the search
box that splices user input into SQL. Run sqlite-traps on
this file to see each one explained.
"""

import sqlite3
import threading

# Shared across threads with no lock, no WAL, no busy timeout,
# and timeout=0 so the first lock contention raises at once.
conn = sqlite3.connect("orders.db", check_same_thread=False,
                       timeout=0)
conn.text_factory = bytes
conn.autocommit = True
cur = conn.cursor()

sqlite3.register_adapter(object, str)


def create_schema():
    # INT PRIMARY KEY is not a rowid alias, price is float
    # money, and the WITHOUT ROWID table has no primary key.
    cur.execute(
        "CREATE TABLE orders (id INT PRIMARY KEY, "
        "customer TEXT, price REAL, created_at TEXT)")
    cur.execute(
        "CREATE TABLE order_notes (order_id INTEGER, "
        "note TEXT) WITHOUT ROWID")
    cur.execute("PRAGMA synchronous=OFF")
    # Two statements, one execute(): ProgrammingError.
    cur.execute("CREATE INDEX idx_c ON orders(customer); "
                "CREATE INDEX idx_p ON orders(price)")


def search(customer, status, order_ids, pattern):
    # Four ways to splice values into SQL text.
    cur.execute(f"SELECT * FROM orders WHERE customer = "
                f"'{customer}'")
    cur.execute("SELECT * FROM orders WHERE status = '%s'"
                % status)
    cur.execute("SELECT * FROM orders WHERE status = '{}'"
                .format(status))
    cur.execute("SELECT * FROM orders WHERE customer = '"
                + customer + "'")
    # psycopg placeholder style; sqlite3 wants ? or :name.
    cur.execute("SELECT * FROM orders WHERE status = %s",
                (status,))
    # Two placeholders, one value; and a value with nowhere
    # to go. Both raise ProgrammingError.
    cur.execute("SELECT * FROM orders WHERE customer = ? "
                "AND status = ?", (customer,))
    cur.execute("SELECT * FROM orders", (customer,))
    # Mixed placeholder styles in one statement.
    cur.execute("SELECT * FROM orders WHERE customer = ? "
                "AND status = :status", (customer, status))
    # IN (?) does not expand a list.
    cur.execute("SELECT * FROM orders WHERE id IN (?)",
                (order_ids,))
    # User input as a LIKE pattern: % and _ are wildcards.
    cur.execute("SELECT * FROM orders WHERE customer LIKE ?",
                ("%" + pattern + "%",))
    # Slash-format date compared against TEXT timestamps.
    cur.execute("SELECT * FROM orders WHERE created_at > "
                "'01/02/2026'")
    row = cur.fetchone()
    # No row_factory anywhere: rows are tuples.
    return row["customer"]


def save_orders(orders):
    # One row where executemany wants an iterable of rows.
    cur.executemany("INSERT INTO orders (customer, price) "
                    "VALUES (?, ?)", ("ada", 9.99))
    rows = ((o["customer"], o["price"]) for o in orders)
    cur.executemany("INSERT INTO orders (customer, price) "
                    "VALUES (?, ?)", rows)
    # The generator is exhausted; this inserts nothing.
    cur.executemany("INSERT INTO orders (customer, price) "
                    "VALUES (?, ?)", rows)
    # A commit (and fsync) per row.
    for order in orders:
        cur.execute("INSERT INTO orders (customer) VALUES (?)",
                    (order["customer"],))
        conn.commit()
    # Iterating cur while executing on cur resets it.
    for row in cur.execute("SELECT id FROM orders"):
        cur.execute("UPDATE orders SET status = 'seen' "
                    "WHERE id = ?", (row[0],))
    # No WHERE: every order gets cancelled.
    cur.execute("DELETE FROM orders")


def migrate():
    cur.execute("INSERT INTO orders (customer) VALUES ('x')")
    # Too late: a transaction is open, so this pragma is
    # silently ignored and foreign keys stay off.
    cur.execute("PRAGMA foreign_keys=ON")
    # Nested BEGIN: sqlite3 already began before the INSERT.
    cur.execute("BEGIN")
    # VACUUM cannot run inside a transaction.
    cur.execute("VACUUM")
    # executescript commits the pending insert first...
    conn.executescript("CREATE TABLE IF NOT EXISTS audit "
                       "(id INTEGER PRIMARY KEY)")
    # ...and takes no parameters.
    conn.executescript("INSERT INTO audit VALUES (?)", (1,))
    conn.rollback()


def shutdown():
    cur.execute("INSERT INTO orders (customer) VALUES ('y')")
    # Close with the insert uncommitted: silently rolled back.
    conn.close()
    # And then the cursor is used anyway.
    cur.execute("SELECT COUNT(*) FROM orders")


def extras():
    # URI filename without uri=True: creates a file with this
    # literal name, question mark and all.
    other = sqlite3.connect("file:orders.db?mode=ro")
    # Two :memory: connections, two different empty databases.
    cache_a = sqlite3.connect(":memory:")
    cache_b = sqlite3.connect(":memory:")
    # Autocommit mode, but the code still calls commit().
    legacy = sqlite3.connect("legacy.db", isolation_level=None,
                             detect_types=sqlite3.PARSE_DECLTYPES)
    legacy.execute("INSERT INTO t VALUES (1)")
    legacy.commit()
    # Not a valid isolation level: ValueError at connect time.
    broken = sqlite3.connect("broken.db",
                             isolation_level="DEFERREDX")
    # Commits or rolls back, but does not close.
    with sqlite3.connect("orders.db") as tx:
        tx.execute("UPDATE orders SET status = 'done' "
                   "WHERE id = 1")
    # backup() wants a Connection, not a path.
    conn.backup("orders-backup.db")
    # Authorizers return SQLITE_OK/DENY, not booleans.
    conn.set_authorizer(lambda *args: True)
    return other, cache_a, cache_b, broken


if __name__ == "__main__":
    create_schema()
    threading.Thread(target=save_orders, args=([],)).start()

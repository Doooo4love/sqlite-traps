# sqlite-traps

The bug report said orders were vanishing. Not crashing --
vanishing. The insert ran, no exception, the process exited
cleanly, and the row was not there in the morning. It turned
out one code path called `conn.close()` without
`conn.commit()`, so the transaction rolled back on close,
while another path ran `conn.executescript(...)` for a schema
tweak, which in the default legacy transaction mode commits
whatever transaction was pending first -- so half-finished
orders were committed early instead, which is the same bug
wearing the opposite hat. Foreign keys were declared all over
the schema and enforced nowhere, because
`PRAGMA foreign_keys=ON` is off by default and
per-connection, and the one place that did set it ran the
pragma after an insert had already opened a transaction,
where SQLite silently ignores it. And the search box built
its query with an f-string, so a customer named O'Brien broke
the page and a less friendly customer could have done
considerably worse.

The quieter versions are worse, because nothing raises where
you can see it. `IN (?)` with a list parameter does not
expand the way everyone expects. `id INT PRIMARY KEY` is not
a rowid alias -- only the exact spelling
`INTEGER PRIMARY KEY` is -- so the column happily accepts
NULLs, several of them. `with sqlite3.connect(...) as conn:`
commits or rolls back, but it does not close the connection.
`check_same_thread=False` without a lock lets two threads
interleave statements on one connection. A second
`connect(":memory:")` is a second, empty database. Money in
a `REAL` column accumulates floating-point error a fraction
of a cent at a time. `LIKE ?` with raw user input lets `%`
and `_` act as wildcards. A generator handed to
`executemany` twice inserts zero rows the second time, with
no error. Iterating a cursor while executing on that same
cursor silently skips rows.

sqlite-traps parses Python source with the standard library
`ast` module and flags the shapes that produce those bugs,
explaining in plain English what SQLite and the sqlite3
module actually do and what to do instead -- usually `?`
placeholders with parameters, an explicit commit (or the
connection context manager for the transaction plus a real
close), `PRAGMA foreign_keys=ON` right after connecting,
WAL mode and a busy timeout when threads share a file, and
integer cents instead of float money. Point it at files, a
directory, or stdin. Standard-library Python 3.9+, no
dependencies, and it never imports or executes the code it
scans.

It is a focused trap-finder, not a type checker or a linter.
It does not know your types or where your values came from;
it knows names and literal shapes. A receiver called `conn`
or `cur` (or assigned from `sqlite3.connect(...)` /
`.cursor()`, or `self.conn`) gets sqlite3 rules, a receiver
called `x` mostly does not, and
`cur.execute("... WHERE id = ?", (id,))`,
`PRAGMA foreign_keys=ON` right after connecting, and
`with conn:` around a batch of writes are left alone because
all three are fine.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/sqlite-traps
sqlite-traps order_store.py
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/sqlite-traps
cd sqlite-traps
python3 -m sqlite_traps order_store.py
```

## What it looks like

There's a deliberately trap-laden order store in `examples/`.
Checking it (output trimmed) gives:

```console
$ sqlite-traps examples/order_store.py
...
examples/order_store.py:41: error sql-string-formatting: SQL built with an f-string and passed to execute(): values are spliced into the statement text, so a quote in the data breaks the query (O'Brien) and crafted input rewrites it -- this is the classic SQL injection shape, and it also defeats statement caching. Use ? placeholders and pass values as parameters: execute('... WHERE name = ?', (name,)). Table/column names cannot be parameters; pick those from a fixed allowlist
...
examples/order_store.py:101: warning pragma-in-transaction: PRAGMA foreign_keys inside a transaction is silently ignored by SQLite: the setting does not change and no error is raised, so the code believes foreign keys (or WAL) are on when they are not. Run this pragma immediately after connect(), before any statement opens a transaction
...
examples/order_store.py:117: warning missing-commit-before-close: close() with uncommitted writes open on this connection: closing rolls the transaction back, so the INSERT/UPDATE/DELETE work above is silently discarded -- no exception, the rows are just not there later. Call commit() before close(), or wrap the writes in 'with conn:' so the transaction commits on success
...
sqlite-traps: 1 file(s), 15 error(s), 27 warning(s), 3 info
```

## Usage

```bash
sqlite-traps order_store.py              # one file
sqlite-traps a.py b.py                   # several
sqlite-traps src/                        # a directory: *.py, recursively
sqlite-traps - < order_store.py          # stdin
sqlite-traps --format json order_store.py  # machine-readable findings
```

Findings print as `file:line: severity rule-id: explanation`,
followed by a one-line summary. Exit codes: 0 if everything is
clean (info findings don't count), 1 if any warning or error
trap was found, 2 for usage problems and unreadable files.
That makes it easy to drop into CI or a pre-commit hook. A
file that does not parse is reported as a `syntax-error`
finding rather than silently skipped. Directory scans skip
`.git`, `__pycache__`, `venv`/`.venv` and friends.

## What it checks

| Rule | Severity | What it catches |
| --- | --- | --- |
| `syntax-error` | error | The file does not parse, so nothing in it was scanned; reported instead of skipped |
| `sql-string-formatting` | error | SQL built with an f-string, `%`, `.format()` or `+` concatenation and passed to `execute`/`executemany`/`executescript`: quotes in the data break the query and crafted input rewrites it. `?` placeholders with parameters are the fix; table/column names come from an allowlist |
| `wrong-placeholder-style` | error | `%s` / `%(name)s` placeholders (psycopg/MySQL style) in sqlite3 SQL: sqlite3 binds `?` or `:name`, so `%s` reaches SQLite as syntax and raises `OperationalError` |
| `placeholder-count-mismatch` | error | Literal SQL whose `?` count disagrees with a literal tuple, named placeholders with a tuple (or a dict missing the key), `?` with a dict, placeholders with no parameters, or parameters with no placeholders: `ProgrammingError` when the line runs |
| `mixed-placeholder-styles` | error | `?` and `:name` placeholders in one statement: sqlite3 binds one style per statement, so one set of values is left unbound |
| `in-placeholder-list` | warning | `IN (?)` does not expand a list parameter: a list raises `ProgrammingError`, a scalar matches at most one row. Build one `?` per value |
| `execute-multiple-statements` | error | `execute()` with several statements in one string: `ProgrammingError('You can only execute one statement at a time')`. `CREATE TRIGGER` bodies are fine |
| `executescript-with-parameters` | error | `executescript(sql, params)`: it takes no parameters at all and raises `TypeError`; there is no placeholder binding for scripts |
| `executescript-implicit-commit` | warning | `executescript()` while a transaction is open: in the default legacy mode it commits the pending transaction first, so half-finished work becomes durable and a later `rollback()` cannot undo it |
| `missing-commit-before-close` | warning | `close()` with uncommitted INSERT/UPDATE/DELETE work open on the connection: closing rolls back, so the rows silently never existed |
| `with-connect-does-not-close` | info | `with sqlite3.connect(...) as conn:` commits/rolls back but does not close; the connection context manager is a transaction manager. Wrap in `contextlib.closing(...)` |
| `isolation-level-none` | warning/info | `isolation_level=None` is autocommit mode: every statement commits on its own unless you `BEGIN` yourself. Warning when the file also calls `commit()`, which suggests it expects commit to be the durability boundary |
| `invalid-isolation-level` | error | `isolation_level='DEFERREDX'` (or the same assignment): only `None`, `''`, `'DEFERRED'`, `'IMMEDIATE'`, `'EXCLUSIVE'` are valid; anything else raises `ValueError` at connect time |
| `autocommit-attribute` | warning | Assigning `.autocommit` only works on Python 3.12+; on older versions it silently sets a plain attribute and transaction behavior does not change |
| `check-same-thread-false` | warning | `check_same_thread=False` permits cross-thread use but does not make it safe: statements interleave on the shared connection. One lock, or one connection per thread |
| `foreign-keys-not-enabled` | info | The file connects but never runs `PRAGMA foreign_keys=ON`: foreign keys are parsed, not enforced, per-connection and off by default, so orphan rows insert happily |
| `pragma-in-transaction` | warning | `PRAGMA foreign_keys` / `journal_mode` inside an open transaction: SQLite silently ignores it, so the code believes the setting is on when it is not |
| `like-without-escape` | warning | `LIKE` with a bound pattern and no `ESCAPE` clause: `%` and `_` in the value act as wildcards, so `50%` matches more than it should |
| `executemany-single-row` | error | `executemany(sql, ('ada', 1))`, a dict, or a string instead of an iterable of rows: it iterates the row itself, binding one value/key/character at a time |
| `executemany-generator-exhausted` | warning | The same generator variable handed to `executemany` twice: the second call iterates an exhausted generator and inserts zero rows with no error |
| `used-after-close` | warning | `execute`/`commit`/`fetch*` on a connection or cursor already closed earlier in the scope (including a cursor whose connection was closed): `ProgrammingError` when it runs |
| `row-name-access-without-row-factory` | warning | `row['name']` when nothing in the file sets `row_factory`: rows are plain tuples and this raises `TypeError`. `conn.row_factory = sqlite3.Row` |
| `begin-inside-transaction` | warning | `BEGIN` while a transaction is already open (with the default isolation level, sqlite3 already began before the first write): `OperationalError('cannot start a transaction within a transaction')`. `SAVEPOINT` nests |
| `vacuum-in-transaction` | warning | `VACUUM` inside a transaction, including inside `with conn:`: `OperationalError('cannot VACUUM from within a transaction')` |
| `commit-in-loop` | warning | `commit()` inside a loop: per-row commits pay a journal write and fsync per row, the classic "sqlite is slow" report that is really a transaction-boundary bug |
| `cursor-iterated-while-executing` | warning | Executing on a cursor inside a loop iterating that cursor: the new `execute()` resets it and outer rows are silently skipped |
| `wal-not-enabled` | info | Threaded code (threading import or `check_same_thread=False`) sharing a database file with no `PRAGMA journal_mode=WAL`: in rollback-journal mode a writer locks out all readers |
| `busy-timeout-not-set` | info | Threaded code with no busy timeout: `connect()` waits 5 seconds for a lock, then raises `OperationalError('database is locked')`, and nothing retries it |
| `float-money-column` | warning | A money-shaped column (`price`, `balance`, `amount`, ...) declared `REAL`/`FLOAT`/`DOUBLE`: binary floating point drifts by fractions of a cent. Store integer cents |
| `text-date-comparison` | warning | A date/time column compared against a slash-format or `T`-separator literal: TEXT dates compare lexicographically, so only zero-padded ISO format orders correctly; other formats silently match the wrong rows |
| `int-primary-key-not-rowid` | warning | `INT PRIMARY KEY` or `INTEGER PRIMARY KEY DESC`: only the exact spelling `INTEGER PRIMARY KEY` is a rowid alias, so this column accepts NULLs and does not auto-assign ids |
| `without-rowid-without-primary-key` | error | `CREATE TABLE ... WITHOUT ROWID` with no `PRIMARY KEY`: SQLite requires one and raises `OperationalError` |
| `uri-without-uri-true` | warning | `connect('file:app.db?mode=ro')` without `uri=True`: SQLite creates a file literally named that, question mark and all, and never touches the real database |
| `memory-database-per-connection` | warning/info | A second `connect(':memory:')` is a second, empty database (warning); a `:memory:` connect inside a function creates a fresh empty database per call (info). Shared-cache URIs are fine |
| `backup-target-not-connection` | error | `conn.backup('backup.db')`: `backup()` takes another `sqlite3.Connection`, not a path, and raises `TypeError` |
| `text-factory-bytes` | warning | `text_factory = bytes`: every TEXT value comes back as bytes, so comparisons against `str` are silently False and `b''` prefixes leak into output |
| `deprecated-converters` | warning | `detect_types=...`, `register_adapter`, `register_converter`: the adapter/converter machinery deprecated since Python 3.12. Convert explicitly at the boundary |
| `sqlite-callback-returns-bool` | warning | A `set_authorizer` / `set_progress_handler` callback returning `True`/`False`: authorizers must return `SQLITE_OK`/`DENY`/`IGNORE` (`True` is 1, not OK), and a progress handler returning non-zero aborts the statement |
| `pragma-durability-off` | warning | `PRAGMA synchronous=OFF` or `journal_mode=OFF/MEMORY`: a crash can corrupt the database, not merely lose the last transaction. Fine for rebuildable caches only |
| `update-delete-without-where` | warning | `UPDATE`/`DELETE` with no `WHERE` clause touches every row; occasionally intended, more often a lost condition |
| `timeout-zero` | warning | `connect(..., timeout=0)`: do not wait at all for a locked database, so the first concurrent writer raises `database is locked` immediately |

## What it is not

It is not an ORM, a migration tool, a query optimizer, or a
substitute for reading the SQLite and sqlite3 docs. It will
not tell you whether your schema is normalized, whether an
index would help, or whether last month's backup restores.
It finds the places where the code loses rows, commits at
the wrong moment, enforces nothing, or splices user input
into SQL, and explains what each one costs.

## Limitations

Honest ones, so you know where the edges are:

- Detection is name- and shape-based only. It never imports
  or executes scanned code, has no types and no dataflow,
  and follows no imports into other files. Receivers named
  `conn`/`connection`/`db`/`cur`/`cursor` (including
  `self.conn`), variables assigned from
  `sqlite3.connect(...)` / `.cursor()` / `.execute(...)` in
  the same file, and sqlite-only methods
  (`executescript`, `backup`, `set_authorizer`, ...) in a
  file that imports sqlite3 get sqlite3 rules; a connection
  hiding behind a name like `x` or a wrapper three modules
  away is invisible, and a non-database object that happens
  to be called `conn` can draw a finding you have to dismiss
  by eye.
- Transaction state is tracked per scope, in line order,
  with no branch analysis. A write in one function and the
  `commit()` or `close()` in another are not connected;
  a bare `cur` is assumed to belong to the bare `conn` in
  the same scope; a commit inside an `if` counts as a
  commit. Whole-file rules (`foreign-keys-not-enabled`,
  `wal-not-enabled`, `busy-timeout-not-set`) look at one
  file: pragmas set in a shared connection factory in
  another module are invisible, and one
  `PRAGMA foreign_keys=ON` anywhere silences the info for
  the file even if a second connection never sets it.
- Only literal shapes are second-guessed. SQL assembled in a
  variable, parameters passed as a variable, an
  `isolation_level` from config, or options arriving via
  `**kwargs` are accepted as deliberate, even if the value
  is wrong in another file. Placeholder counting strips
  string literals but does not parse SQL, so exotic quoting
  can confuse it, and `CREATE TABLE` checks read the literal
  text rather than a schema.
- Some traps are not reliably detectable by shape and are
  not attempted: a missing index, `SELECT` without `LIMIT`
  feeding `fetchall()`, `rowcount` after a `SELECT` (always
  -1), `lastrowid` after `executemany`, connections leaked
  without close in long-running processes, or two processes
  writing the same file over NFS. `commit-in-loop` and
  `update-delete-without-where` are heuristics: chunked
  commits and deliberate table clears are legitimate, and
  the rules cannot know.
- SQLAlchemy, Django's ORM, APSW, pysqlite3 and other
  drivers are not covered; the rules are built around the
  standard library `sqlite3` module and SQLite itself.
- Only `*.py` files are picked up when scanning a directory.
  Notebooks and templates have to be extracted first -- or
  piped in through stdin.

## Contributing

Issues and pull requests are welcome. A new rule needs a
positive and a negative test, a stable rule id, and a message
that explains the actual SQLite/sqlite3 behavior -- what
happens to the data, and when -- plus the fix. Rules that
would fire on ordinary code that merely mentions a
connection will be asked to narrow themselves by name or
shape first; keeping false positives low is the whole point.

## Development

```bash
python3 -m unittest discover -s tests -v
# or, if you have pytest:
python3 -m pytest tests/
```

MIT licensed.

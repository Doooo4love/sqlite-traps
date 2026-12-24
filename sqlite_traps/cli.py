"""Scan Python for sqlite3 mistakes that lose data quietly.

The bug report said orders were vanishing. Not crashing --
vanishing. The insert ran, no exception, the process exited
cleanly, and the row was not there in the morning. It turned
out the code called ``conn.close()`` without ``conn.commit()``
on one path, and on another path it ran
``conn.executescript(...)`` for a schema tweak, which in the
default legacy transaction mode commits whatever transaction
was pending first -- so half-finished orders were committed
early instead, which is the same bug wearing the opposite
hat. Foreign keys were declared all over the schema and
enforced nowhere, because ``PRAGMA foreign_keys=ON`` is off
by default and per-connection, and the one place that did set
it ran the pragma after an insert had already opened a
transaction, where SQLite silently ignores it. And the
search box built its query with an f-string, so a customer
named O'Brien broke the page and a less friendly customer
could have done considerably worse.

That is the family this tool hunts. ``IN (?)`` with a list
parameter does not expand the way everyone expects.
``id INT PRIMARY KEY`` is not a rowid alias -- only the exact
spelling ``INTEGER PRIMARY KEY`` is -- so the column happily
accepts NULLs, twice. ``with sqlite3.connect(...) as conn:``
commits or rolls back, but it does not close the connection.
``check_same_thread=False`` without a lock lets two threads
interleave statements on one connection. A second
``connect(":memory:")`` is a second, empty database. Money
in a ``REAL`` column accumulates floating-point error one
cent at a time. ``LIKE ?`` with raw user input lets ``%`` and
``_`` act as wildcards. None of these raise where you can
see them; they fail late, or never, which is worse.

sqlite-traps parses Python source with the standard library
``ast`` module and flags the shapes that produce those bugs,
explaining in plain English what SQLite and the sqlite3
module actually do and what to do instead -- usually ``?``
placeholders with parameters, an explicit commit (or the
connection context manager for the transaction plus a real
close), ``PRAGMA foreign_keys=ON`` right after connecting,
WAL mode and a busy timeout when threads share a file, and
integer cents instead of float money. It never imports or
executes the code it scans, and it only knows what names and
literal shapes tell it: a receiver called ``conn`` or ``cur``
(or assigned from ``sqlite3.connect(...)`` / ``.cursor()``)
gets sqlite3 rules, a receiver called ``x`` mostly does not.
Standard library only, Python 3.9+.
"""

import argparse
import ast
import json
import os
import re
import sys
from typing import Dict, List, NamedTuple, Optional, Set

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}


class Finding(NamedTuple):
    file: str
    line: int
    severity: str  # "error", "warning" or "info"
    code: str
    message: str

    def __str__(self):
        return "%s:%d: %s %s: %s" % (self.file, self.line,
                                     self.severity, self.code,
                                     self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "severity": self.severity, "code": self.code,
                "message": self.message}


# ------------------------------------------------------------------
# Name classification. Detection is name- and shape-based only:
# the tool has no types and follows no imports into other files,
# so it leans on the names sqlite3 code conventionally uses.
# ------------------------------------------------------------------

EXECUTE_METHODS = {"execute", "executemany", "executescript"}
CONN_TOKENS = {"conn", "connection", "db", "database", "con",
               "sqlite"}
CURSOR_TOKENS = {"cur", "cursor"}
FETCH_METHODS = {"fetchone", "fetchall", "fetchmany"}
# Methods that only really exist on sqlite3 connections/cursors;
# on these, an sqlite3 import in the file is evidence enough
# even if the receiver name is unhelpful.
SQLITE_ONLY_METHODS = {"executescript", "set_authorizer",
                       "set_progress_handler", "iterdump",
                       "create_function", "create_aggregate",
                       "create_collation", "backup"}
VALID_ISOLATION = {"", "DEFERRED", "IMMEDIATE", "EXCLUSIVE"}
MONEY_TOKENS = {"price", "amount", "balance", "cost", "total",
                "money", "salary", "fee", "revenue", "cents",
                "payment", "charge", "refund"}
SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", ".tox",
             "node_modules", ".mypy_cache", ".pytest_cache"}

_SQL_STRING_RE = re.compile(r"'(?:[^']|'')*'")
_NAMED_PARAM_RE = re.compile(r"(?<!:):([A-Za-z_][A-Za-z0-9_]*)")
_LIKE_RE = re.compile(r"\bLIKE\b", re.IGNORECASE)
_IN_QMARK_RE = re.compile(r"\bIN\s*\(\s*\?\s*\)", re.IGNORECASE)
_FK_PRAGMA_RE = re.compile(
    r"PRAGMA\s+foreign_keys\s*=\s*(ON|1|TRUE)\b", re.IGNORECASE)
_WAL_RE = re.compile(
    r"PRAGMA\s+journal_mode\s*=\s*['\"]?WAL\b", re.IGNORECASE)
_BUSY_RE = re.compile(r"PRAGMA\s+busy_timeout\b", re.IGNORECASE)
_PRAGMA_TXN_RE = re.compile(
    r"PRAGMA\s+(foreign_keys|journal_mode)\b", re.IGNORECASE)
_SYNC_OFF_RE = re.compile(
    r"PRAGMA\s+(?:synchronous\s*=\s*(?:OFF|0)\b"
    r"|journal_mode\s*=\s*['\"]?(?:OFF|MEMORY)\b)",
    re.IGNORECASE)
_INT_PK_RE = re.compile(r"\bINT\s+PRIMARY\s+KEY\b",
                        re.IGNORECASE)
_INT_PK_DESC_RE = re.compile(
    r"\bINTEGER\s+PRIMARY\s+KEY\s+DESC\b", re.IGNORECASE)
_WITHOUT_ROWID_RE = re.compile(r"\bWITHOUT\s+ROWID\b",
                               re.IGNORECASE)
_PRIMARY_KEY_RE = re.compile(r"\bPRIMARY\s+KEY\b",
                             re.IGNORECASE)
_FLOAT_COL_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s+"
    r"(REAL|FLOAT|DOUBLE(?:\s+PRECISION)?)\b", re.IGNORECASE)
_DATE_COMPARE_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*(?:_at|_date|_time|date|time))"
    r"\s*(?:=|!=|<>|>=|<=|>|<)\s*"
    r"'(\d{1,2}/\d{1,2}/\d{2,4}[^']*"
    r"|\d{4}-\d{2}-\d{2}T[^']*)'",
    re.IGNORECASE)


def _tokens(name):
    parts = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name or "")
    out = []
    for tok in re.split(r"[^A-Za-z]+", parts):
        tok = tok.lower()
        if not tok:
            continue
        if tok.endswith("ies") and len(tok) > 3:
            tok = tok[:-3] + "y"
        elif tok.endswith("s") and len(tok) > 3:
            tok = tok[:-1]
        out.append(tok)
    return out


def _str_literal(node):
    if isinstance(node, ast.Constant) and \
            isinstance(node.value, str):
        return node.value
    return None


def _num_literal(node):
    if isinstance(node, ast.Constant) and \
            isinstance(node.value, (int, float)) and \
            not isinstance(node.value, bool):
        return node.value
    return None


def _folded_str(node):
    """Literal string, folding 'a' + 'b' concatenations."""
    value = _str_literal(node)
    if value is not None:
        return value
    if isinstance(node, ast.BinOp) and \
            isinstance(node.op, ast.Add):
        left = _folded_str(node.left)
        right = _folded_str(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _call_name(node):
    """Dotted name of a call's function, e.g. 'sqlite3.connect'."""
    parts = []
    cur = node.func if isinstance(node, ast.Call) else node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


def _short_name(node):
    name = _call_name(node)
    if name:
        return name.rsplit(".", 1)[-1]
    func = node.func if isinstance(node, ast.Call) else node
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return None


def _receiver(node):
    """The object a method call is made on, or None."""
    if isinstance(node, ast.Call) and \
            isinstance(node.func, ast.Attribute):
        return node.func.value
    return None


def _expr_name(node):
    """Best-effort name for an expression: 'conn', 'self.cur'."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _expr_name(node.value)
        return (base + "." + node.attr) if base else node.attr
    return None


def _keyword(node, name):
    for kw in node.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _has_star_kwargs(node):
    return any(kw.arg is None for kw in node.keywords)


def _is_true(node):
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node):
    return isinstance(node, ast.Constant) and node.value is False


def _is_none(node):
    return isinstance(node, ast.Constant) and node.value is None


def _strip_sql_strings(sql):
    return _SQL_STRING_RE.sub("''", sql)


def _sql_keyword(sql):
    """First SQL keyword, skipping comments and parentheses."""
    text = re.sub(r"--[^\n]*", " ", sql)
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    match = re.match(r"[\s(]*([A-Za-z]+)", text)
    return match.group(1).upper() if match else ""


class _Scanner(ast.NodeVisitor):
    def __init__(self, text, filename):
        self.text = text
        self.filename = filename
        self.findings = []
        # Import aliases: local name -> what it really is.
        self.sqlite_modules = {"sqlite3"}  # import sqlite3 [as x]
        self.from_sqlite = {}    # connect -> "connect" etc.
        self.imports_sqlite = False
        self.imports_threading = False
        # Names known to hold a connection / cursor.
        self.conn_vars = set()
        self.cursor_vars = set()
        # Whole-file facts gathered in the prescan.
        self.has_fk_pragma = False
        self.has_wal = False
        self.has_busy_timeout = False
        self.row_factory_set = False
        self.commit_called = False
        self.bool_returning_funcs = set()
        self.gen_vars = set()
        self.connect_calls = []  # (node, in_function, target)
        # Visitor context.
        self.function_names = []
        self.loop_depth = 0
        self.loop_iter_names = []
        self.with_conn_depth = 0
        # Sequential per-receiver state, keyed by
        # (scope, short receiver name). Order-by-line within a
        # scope; see the README limitations.
        self.state = {}
        self.closed_names = set()
        self.cursor_parent = {}  # cursor short name -> conn name
        self.gen_uses = {}

    def add(self, node, severity, code, message):
        line = getattr(node, "lineno", 1) or 1
        self.findings.append(Finding(self.filename, line,
                                     severity, code, message))

    def run(self):
        try:
            tree = ast.parse(self.text)
        except SyntaxError as exc:
            self.findings.append(Finding(
                self.filename, exc.lineno or 1, "error",
                "syntax-error",
                "file does not parse (%s), so nothing in it "
                "was scanned; fix the syntax error and run "
                "sqlite-traps again" % (exc.msg or exc)))
            return self.findings
        self._prescan(tree)
        self.visit(tree)
        self._whole_file_checks()
        self.findings.sort(key=lambda f: (
            f.line, SEVERITY_RANK[f.severity], f.code))
        return self.findings

    # ----------------------------------------------------------
    # Prescan: imports, connection/cursor variables, facts.
    # ----------------------------------------------------------

    def _prescan(self, tree):
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "sqlite3":
                        self.imports_sqlite = True
                        self.sqlite_modules.add(
                            alias.asname or "sqlite3")
                    elif alias.name in ("threading",
                                        "concurrent.futures"):
                        self.imports_threading = True
            elif isinstance(node, ast.ImportFrom):
                if node.module == "sqlite3":
                    self.imports_sqlite = True
                    for alias in node.names:
                        self.from_sqlite[alias.asname
                                         or alias.name] = \
                            alias.name
                elif node.module in ("threading",
                                     "concurrent.futures"):
                    self.imports_threading = True
            elif isinstance(node, ast.Constant) and \
                    isinstance(node.value, str):
                if _FK_PRAGMA_RE.search(node.value):
                    self.has_fk_pragma = True
                if _WAL_RE.search(node.value):
                    self.has_wal = True
                if _BUSY_RE.search(node.value):
                    self.has_busy_timeout = True
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Attribute) and \
                            target.attr == "row_factory":
                        self.row_factory_set = True
                    name = _expr_name(target)
                    if name and isinstance(node.value,
                                           ast.GeneratorExp):
                        self.gen_vars.add(
                            name.rsplit(".", 1)[-1])
            elif isinstance(node, (ast.FunctionDef,
                                   ast.AsyncFunctionDef)):
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Return) and \
                            isinstance(sub.value,
                                       ast.Constant) and \
                            isinstance(sub.value.value, bool):
                        self.bool_returning_funcs.add(node.name)
                        break
            elif isinstance(node, ast.Call):
                if _short_name(node) == "commit":
                    self.commit_called = True
        # Variables holding connections/cursors, and connect
        # calls with their scope. Needs the import aliases.
        self._prescan_walk(tree, in_function=False)

    def _prescan_walk(self, node, in_function):
        for child in ast.iter_child_nodes(node):
            child_in_function = in_function or isinstance(
                child, (ast.FunctionDef, ast.AsyncFunctionDef,
                        ast.Lambda))
            if isinstance(child, (ast.Assign, ast.AnnAssign)):
                value = child.value
                targets = child.targets if isinstance(
                    child, ast.Assign) else [child.target]
                kind = self._assigned_kind(value)
                if kind:
                    for target in targets:
                        name = _expr_name(target)
                        if name:
                            bucket = self.conn_vars \
                                if kind == "conn" \
                                else self.cursor_vars
                            bucket.add(name)
                            bucket.add(name.rsplit(".", 1)[-1])
                            if kind == "cursor":
                                parent = _expr_name(
                                    _receiver(value))
                                if parent:
                                    self.cursor_parent[
                                        name.rsplit(".", 1)[-1]] = \
                                        parent.rsplit(".", 1)[-1]
            elif isinstance(child, ast.With):
                for item in child.items:
                    kind = self._assigned_kind(item.context_expr)
                    if kind and item.optional_vars is not None:
                        name = _expr_name(item.optional_vars)
                        if name:
                            bucket = self.conn_vars \
                                if kind == "conn" \
                                else self.cursor_vars
                            bucket.add(name)
                            bucket.add(name.rsplit(".", 1)[-1])
            if isinstance(child, ast.Call) and \
                    self._is_connect_call(child):
                self.connect_calls.append(
                    (child, in_function))
            self._prescan_walk(child, child_in_function)

    def _assigned_kind(self, value):
        """'conn'/'cursor' if value creates one, else None."""
        if not isinstance(value, ast.Call):
            return None
        if self._is_connect_call(value):
            return "conn"
        short = _short_name(value)
        if short == "cursor":
            return "cursor"
        if short in EXECUTE_METHODS:
            return "cursor"
        return None

    def _is_connect_call(self, node):
        name = _call_name(node)
        if not name:
            return False
        parts = name.split(".")
        if len(parts) == 2 and parts[0] in self.sqlite_modules \
                and parts[1] == "connect":
            return True
        return len(parts) == 1 and \
            self.from_sqlite.get(parts[0]) == "connect"

    def _whole_file_checks(self):
        if not self.connect_calls:
            return
        first_node, _ = self.connect_calls[0]
        if not self.has_fk_pragma:
            self.add(
                first_node, "info", "foreign-keys-not-enabled",
                "this file connects but never runs PRAGMA "
                "foreign_keys=ON: SQLite parses FOREIGN KEY "
                "clauses but does not enforce them unless that "
                "pragma is set, and it is per-connection and "
                "off by default, so orphan rows insert happily "
                "and only surface later as joins that quietly "
                "drop data. Run conn.execute('PRAGMA "
                "foreign_keys=ON') immediately after every "
                "connect(), before any transaction starts")
        concurrent = self.imports_threading or any(
            self._connect_kw(node, "check_same_thread", 4)
            is not None and _is_false(
                self._connect_kw(node, "check_same_thread", 4))
            for node, _ in self.connect_calls)
        file_backed = [(node, in_fn)
                       for node, in_fn in self.connect_calls
                       if not self._is_memory_connect(node)]
        if concurrent and file_backed:
            node = file_backed[0][0]
            if not self.has_wal:
                self.add(
                    node, "info", "wal-not-enabled",
                    "threads share this database file but "
                    "nothing sets PRAGMA journal_mode=WAL: in "
                    "the default rollback-journal mode a writer "
                    "locks out all readers, so concurrent code "
                    "sees 'database is locked' far more often "
                    "than it needs to. WAL lets readers proceed "
                    "while one writer writes; set it once after "
                    "connecting (it persists in the file)")
            timeouts = [self._connect_kw(n, "timeout", 1)
                        for n, _ in self.connect_calls]
            if not self.has_busy_timeout and all(
                    t is None or _num_literal(t) == 0
                    for t in timeouts):
                self.add(
                    node, "info", "busy-timeout-not-set",
                    "threads share this database but no busy "
                    "timeout is set: connect() defaults to "
                    "waiting 5 seconds for a lock and then "
                    "raising OperationalError('database is "
                    "locked'), and nothing here retries that. "
                    "Pass a deliberate timeout= to connect() or "
                    "run PRAGMA busy_timeout, and still handle "
                    "the locked error around writes")
        memory = [(node, in_fn)
                  for node, in_fn in self.connect_calls
                  if self._is_memory_connect(node)]
        if len(memory) > 1:
            self.add(
                memory[1][0], "warning",
                "memory-database-per-connection",
                "second connect(':memory:') in this file: "
                "every :memory: connection is its own private, "
                "empty database, so tables created and rows "
                "inserted through the first connection are "
                "invisible here and queries fail with 'no such "
                "table' (or worse, succeed against an empty "
                "schema you recreated). Share one connection, "
                "or use a shared-cache URI "
                "(file::memory:?cache=shared with uri=True) "
                "and keep one anchor connection open")
        elif memory and memory[0][1]:
            self.add(
                memory[0][0], "info",
                "memory-database-per-connection",
                "connect(':memory:') inside a function: every "
                "call creates a brand-new empty database, so "
                "anything stored through a previous call's "
                "connection is gone. That is exactly right for "
                "a self-contained test fixture; if callers "
                "expect data to survive between calls, create "
                "the connection once and pass it around")

    def _connect_kw(self, node, name, position):
        value = _keyword(node, name)
        if value is None and len(node.args) > position:
            value = node.args[position]
        return value

    def _is_memory_connect(self, node):
        if not node.args:
            return False
        target = _folded_str(node.args[0])
        if target is None:
            return False
        if target == ":memory:":
            return True
        return "mode=memory" in target and \
            "cache=shared" not in target

    # ----------------------------------------------------------
    # Receiver classification.
    # ----------------------------------------------------------

    def _receiver_kind(self, recv):
        """'conn', 'cursor' or None for a method receiver."""
        if recv is None:
            return None
        if isinstance(recv, ast.Call):
            # sqlite3.connect(...).execute(...),
            # conn.cursor().execute(...)
            return self._assigned_kind(recv)
        name = _expr_name(recv)
        if name is None:
            return None
        short = name.rsplit(".", 1)[-1]
        if name in self.conn_vars or short in self.conn_vars:
            return "conn"
        if name in self.cursor_vars or \
                short in self.cursor_vars:
            return "cursor"
        toks = set(_tokens(short))
        if toks & CURSOR_TOKENS:
            return "cursor"
        if toks & CONN_TOKENS:
            return "conn"
        return None

    def _is_db_receiver(self, node, method):
        kind = self._receiver_kind(_receiver(node))
        if kind is not None:
            return kind
        if method in SQLITE_ONLY_METHODS and \
                self.imports_sqlite:
            return "conn"
        return None

    def _scope(self):
        return self.function_names[-1] \
            if self.function_names else "<module>"

    def _root_name(self, recv):
        """Connection name a receiver belongs to, if known.

        A cursor's writes open a transaction on its connection,
        so transaction state is keyed by the connection.
        """
        name = _expr_name(recv)
        short = name.rsplit(".", 1)[-1] if name else "?"
        if short in self.cursor_parent:
            return self.cursor_parent[short]
        if short in ("cur", "cursor"):
            # The conventional pair: a bare cur belongs to the
            # bare conn in the same scope.
            return "conn"
        return short

    def _state_for(self, recv):
        key = (self._scope(), self._root_name(recv))
        if key not in self.state:
            self.state[key] = {"txn_open": False,
                               "txn_kind": None,
                               "last_sql_kind": None}
        return self.state[key]

    def _is_closed(self, recv):
        name = _expr_name(recv)
        short = name.rsplit(".", 1)[-1] if name else "?"
        scope = self._scope()
        return (scope, short) in self.closed_names or \
            (scope, self._root_name(recv)) in self.closed_names

    # ----------------------------------------------------------
    # Context tracking.
    # ----------------------------------------------------------

    def visit_FunctionDef(self, node):
        self.function_names.append(node.name)
        saved_loop = self.loop_depth
        saved_iters = self.loop_iter_names
        saved_with = self.with_conn_depth
        # A function defined inside a loop or with-block runs
        # later, outside it; that context does not carry in.
        self.loop_depth = 0
        self.loop_iter_names = []
        self.with_conn_depth = 0
        self.generic_visit(node)
        self.loop_depth = saved_loop
        self.loop_iter_names = saved_iters
        self.with_conn_depth = saved_with
        self.function_names.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_For(self, node):
        iter_name = _expr_name(node.iter)
        if iter_name is None and isinstance(node.iter, ast.Call):
            # for row in cur.execute(...): iterating the cursor
            iter_name = _expr_name(_receiver(node.iter))
        # The iterable expression itself runs before the loop;
        # only the body is "inside" it.
        self.visit(node.iter)
        self.visit(node.target)
        self.loop_depth += 1
        if iter_name:
            self.loop_iter_names.append(
                iter_name.rsplit(".", 1)[-1])
        for stmt in node.body + node.orelse:
            self.visit(stmt)
        if iter_name:
            self.loop_iter_names.pop()
        self.loop_depth -= 1

    visit_AsyncFor = visit_For

    def visit_While(self, node):
        self.loop_depth += 1
        self.generic_visit(node)
        self.loop_depth -= 1

    def visit_With(self, node):
        conn_ctx = False
        for item in node.items:
            if isinstance(item.context_expr, ast.Call) and \
                    self._is_connect_call(item.context_expr):
                conn_ctx = True
                self.add(
                    node, "info", "with-connect-does-not-close",
                    "'with sqlite3.connect(...) as conn:' "
                    "commits on success and rolls back on "
                    "exception, but it does not close the "
                    "connection -- the connection context "
                    "manager is a transaction manager, not a "
                    "resource manager, so the file handle (and "
                    "any lock) stays open until garbage "
                    "collection. Wrap it: with "
                    "contextlib.closing(sqlite3.connect(...)) "
                    "as conn:, and use 'with conn:' inside for "
                    "the transaction")
            elif self._receiver_kind(item.context_expr) == \
                    "conn":
                conn_ctx = True
            if item.optional_vars is not None:
                self._reset_state(item.optional_vars)
        if conn_ctx:
            self.with_conn_depth += 1
        self.generic_visit(node)
        if conn_ctx:
            self.with_conn_depth -= 1
            # Leaving 'with conn:' commits or rolls back, so
            # no transaction is open afterwards.
            for item in node.items:
                target = item.optional_vars or item.context_expr
                if self._receiver_kind(item.context_expr) == \
                        "conn" or item.optional_vars is not None:
                    state = self._state_for(target)
                    state["txn_open"] = False
                    state["txn_kind"] = None

    def _reset_state(self, target):
        name = _expr_name(target)
        if not name:
            return
        short = name.rsplit(".", 1)[-1]
        self.state.pop((self._scope(), short), None)
        self.closed_names.discard((self._scope(), short))

    # ----------------------------------------------------------
    # Calls.
    # ----------------------------------------------------------

    def visit_Call(self, node):
        short = _short_name(node)
        if self._is_connect_call(node):
            self._check_connect(node)
        elif short in EXECUTE_METHODS and \
                self._is_db_receiver(node, short):
            self._check_execute(node, short)
        elif short in ("commit", "rollback") and \
                self._is_db_receiver(node, short):
            self._check_commit(node, short)
        elif short == "close" and \
                self._is_db_receiver(node, short):
            self._check_close(node)
        elif short == "backup" and \
                self._is_db_receiver(node, short):
            self._check_backup(node)
        elif short in ("set_authorizer",
                       "set_progress_handler") and \
                self._is_db_receiver(node, short):
            self._check_callback(node, short)
        elif short in ("register_adapter",
                       "register_converter") and \
                self._is_module_call(node):
            self.add(
                node, "warning", "deprecated-converters",
                "sqlite3.%s() is deprecated since Python 3.12: "
                "the default adapters/converters for date and "
                "datetime already emit DeprecationWarning, and "
                "custom ones registered this way are global, "
                "process-wide state that surprises every other "
                "connection. Convert values explicitly at the "
                "boundary (store ISO strings or epoch numbers, "
                "parse on the way out) instead" % short)
        elif short in FETCH_METHODS and \
                self._is_db_receiver(node, short):
            self._check_not_closed(node, short)
        self.generic_visit(node)

    def _is_module_call(self, node):
        name = _call_name(node)
        if not name:
            return False
        parts = name.split(".")
        if len(parts) == 2 and parts[0] in self.sqlite_modules:
            return True
        return len(parts) == 1 and \
            parts[0] in self.from_sqlite

    def visit_Assign(self, node):
        for target in node.targets:
            self._check_assign_target(node, target, node.value)
            if self._assigned_kind(node.value):
                self._reset_state(target)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self._check_assign_target(node, node.target,
                                      node.value)
            if self._assigned_kind(node.value):
                self._reset_state(node.target)
        self.generic_visit(node)

    def _check_assign_target(self, node, target, value):
        if not isinstance(target, ast.Attribute):
            return
        if target.attr == "text_factory" and \
                _expr_name(value) in ("bytes",):
            self.add(
                node, "warning", "text-factory-bytes",
                "text_factory = bytes makes every TEXT value "
                "come back as bytes: comparisons against str "
                "literals are silently False, JSON "
                "serialization breaks, and 'b' prefixes leak "
                "into output far from here. It is occasionally "
                "needed for legacy databases with mixed "
                "encodings; otherwise leave the default str "
                "factory and fix the encoding at the source")
        elif target.attr == "autocommit":
            self.add(
                node, "warning", "autocommit-attribute",
                "assigning .autocommit only does something on "
                "Python 3.12+, where the attribute exists; on "
                "older versions this silently sets a plain "
                "Python attribute and transaction behavior "
                "does not change at all, so code tested on "
                "3.12 quietly commits differently on 3.11. "
                "For portable behavior control transactions "
                "through isolation_level at connect() time "
                "and explicit commit()/rollback()")
        elif target.attr == "isolation_level":
            self._check_isolation_value(node, value)

    def visit_Subscript(self, node):
        # row["name"] with no row_factory anywhere in the file.
        if self.imports_sqlite and not self.row_factory_set \
                and isinstance(node.value, ast.Name) and \
                "row" in _tokens(node.value.id) and \
                _str_literal(node.slice) is not None:
            self.add(
                node, "warning",
                "row-name-access-without-row-factory",
                "%s[%r] indexes a row by column name, but "
                "nothing in this file sets row_factory: rows "
                "come back as plain tuples and tuple indices "
                "must be integers, so this raises TypeError "
                "when it runs. Set conn.row_factory = "
                "sqlite3.Row after connecting (then row[%r] "
                "and row.%s both work), or index by position"
                % (node.value.id, node.slice.value,
                   node.slice.value, node.slice.value))
        self.generic_visit(node)

    # ----------------------------------------------------------
    # connect()
    # ----------------------------------------------------------

    def _check_connect(self, node):
        isolation = self._connect_kw(node, "isolation_level", 3)
        if isolation is not None:
            self._check_isolation_value(node, isolation)
        same_thread = self._connect_kw(
            node, "check_same_thread", 4)
        if same_thread is not None and _is_false(same_thread):
            self.add(
                node, "warning", "check-same-thread-false",
                "check_same_thread=False lets this connection "
                "be used from threads other than the one that "
                "created it, but it does not make it safe: "
                "statements from two threads can interleave "
                "on the shared connection and its cursors, "
                "mixing result sets and transaction "
                "boundaries. Guard every use with one lock, "
                "or give each thread its own connection "
                "(with WAL mode, readers scale fine)")
        timeout = self._connect_kw(node, "timeout", 1)
        if timeout is not None and _num_literal(timeout) == 0:
            self.add(
                node, "warning", "timeout-zero",
                "timeout=0 means 'do not wait at all' for a "
                "locked database: the first concurrent writer "
                "makes this connection raise "
                "OperationalError('database is locked') "
                "immediately instead of waiting the default "
                "5 seconds. Unless failing fast is the "
                "deliberate design (with a retry around it), "
                "pass a real timeout")
        detect = self._connect_kw(node, "detect_types", 2)
        if detect is not None and not (
                _num_literal(detect) == 0):
            self.add(
                node, "warning", "deprecated-converters",
                "detect_types turns on the adapter/converter "
                "machinery deprecated since Python 3.12: the "
                "default date/datetime converters emit "
                "DeprecationWarning and PARSE_COLNAMES keys "
                "off column aliases in ways that break when a "
                "query is edited. Convert values explicitly "
                "at the boundary instead of relying on "
                "declared-type magic")
        uri_kw = _keyword(node, "uri")
        if node.args:
            target = _folded_str(node.args[0])
            if target is not None and \
                    target.startswith("file:") and \
                    not (uri_kw is not None and _is_true(uri_kw)):
                self.add(
                    node, "warning", "uri-without-uri-true",
                    "connect(%r) passes a URI filename without "
                    "uri=True: SQLite treats it as a literal "
                    "path, so it creates (or opens) a file "
                    "actually named that, question mark and "
                    "all, in the working directory -- the "
                    "mode/cache parameters do nothing and the "
                    "real database is never touched. Pass "
                    "uri=True so the URI is parsed" % target)

    def _check_isolation_value(self, node, value):
        if _is_none(value):
            severity = "warning" if self.commit_called \
                else "info"
            self.add(
                node, severity, "isolation-level-none",
                "isolation_level=None puts the connection in "
                "autocommit mode: sqlite3 stops issuing BEGIN "
                "before INSERT/UPDATE/DELETE, so every "
                "statement commits on its own unless you "
                "execute BEGIN yourself%s. That is a "
                "legitimate design when transactions are "
                "managed explicitly in SQL; it is a data-loss "
                "bug when the code still expects commit() to "
                "be the moment work becomes durable"
                % (" -- and this file does call commit(), "
                   "which is a no-op for work already "
                   "autocommitted statement by statement"
                   if self.commit_called else ""))
            return
        level = _str_literal(value)
        if level is not None and \
                level.upper() not in VALID_ISOLATION:
            self.add(
                node, "error", "invalid-isolation-level",
                "isolation_level=%r is not a valid value: it "
                "must be None (autocommit), '' or one of "
                "'DEFERRED', 'IMMEDIATE', 'EXCLUSIVE', and "
                "anything else raises ValueError when "
                "connect() runs. The value names the BEGIN "
                "mode sqlite3 uses before write statements"
                % level)

    # ----------------------------------------------------------
    # execute / executemany / executescript
    # ----------------------------------------------------------

    def _check_not_closed(self, node, method):
        state = self._state_for(_receiver(node))
        if self._is_closed(_receiver(node)):
            self.add(
                node, "warning", "used-after-close",
                "%s() on a connection/cursor already closed "
                "earlier in this scope: sqlite3 raises "
                "ProgrammingError('Cannot operate on a closed "
                "database/cursor') when this runs, usually on "
                "a retry or error path that testing did not "
                "reach. Reopen it, or restructure so the "
                "close happens after the last use" % method)
        return state

    def _check_execute(self, node, method):
        recv = _receiver(node)
        state = self._check_not_closed(node, method)
        recv_name = _expr_name(recv)
        short_recv = recv_name.rsplit(".", 1)[-1] \
            if recv_name else None
        if short_recv and short_recv in self.loop_iter_names:
            self.add(
                node, "warning",
                "cursor-iterated-while-executing",
                "executing on %s inside a loop that is "
                "iterating %s: the new execute() resets the "
                "cursor, so the outer iteration silently "
                "stops or jumps to the new result set -- rows "
                "are skipped with no error. Fetch the outer "
                "rows first (fetchall), or use a second "
                "cursor for the inner query"
                % (short_recv, short_recv))
        if not node.args:
            return
        sql_node = node.args[0]
        sql = _folded_str(sql_node)
        if sql is None:
            self._check_sql_shape(node, method, sql_node)
            # Unknown SQL: assume a write may have opened a
            # transaction only for plain execute(); saying
            # nothing beats guessing for the stateful rules.
            return
        keyword = _sql_keyword(sql)
        params = node.args[1] if len(node.args) > 1 else None
        self._check_literal_sql(node, method, sql, keyword,
                                params)
        self._apply_sql_state(node, method, sql, keyword, state)

    def _check_sql_shape(self, node, method, sql_node):
        kind = None
        if isinstance(sql_node, ast.JoinedStr):
            kind = "an f-string"
        elif isinstance(sql_node, ast.BinOp) and \
                isinstance(sql_node.op, ast.Mod):
            kind = "'%' formatting"
        elif isinstance(sql_node, ast.Call) and \
                _short_name(sql_node) in ("format", "format_map"):
            kind = ".format()"
        elif isinstance(sql_node, ast.BinOp) and \
                isinstance(sql_node.op, ast.Add):
            kind = "string concatenation"
        if kind is None:
            return
        self.add(
            node, "error", "sql-string-formatting",
            "SQL built with %s and passed to %s(): values are "
            "spliced into the statement text, so a quote in "
            "the data breaks the query (O'Brien) and crafted "
            "input rewrites it -- this is the classic SQL "
            "injection shape, and it also defeats statement "
            "caching. Use ? placeholders and pass values as "
            "parameters: %s('... WHERE name = ?', (name,)). "
            "Table/column names cannot be parameters; pick "
            "those from a fixed allowlist"
            % (kind, method, method))

    def _check_literal_sql(self, node, method, sql, keyword,
                           params):
        bare = _strip_sql_strings(sql)
        if method == "executescript" and params is not None:
            self.add(
                node, "error", "executescript-with-parameters",
                "executescript() takes no parameters: passing "
                "a second argument raises TypeError when this "
                "runs, and there is no placeholder binding for "
                "scripts at all. Run parameterized statements "
                "with execute()/executemany() in a loop, and "
                "keep executescript for fixed schema/setup "
                "text")
        if method == "execute":
            body = bare.strip().rstrip(";")
            if ";" in body and not re.search(
                    r"CREATE\s+TRIGGER", bare, re.IGNORECASE):
                self.add(
                    node, "error", "execute-multiple-statements",
                    "execute() with more than one statement in "
                    "the string: sqlite3 raises "
                    "ProgrammingError('You can only execute "
                    "one statement at a time') -- a guard that "
                    "also blocks stacked-query injection. Split "
                    "the statements into separate execute() "
                    "calls, or use executescript() for fixed "
                    "setup text with no parameters")
        if re.search(r"%s|%\([A-Za-z_][A-Za-z0-9_]*\)s", bare):
            self.add(
                node, "error", "wrong-placeholder-style",
                "SQL uses %s placeholders, which are "
                "psycopg/MySQL style: sqlite3 binds ? (qmark) "
                "or :name (named) placeholders, so %s reaches "
                "SQLite as syntax and raises OperationalError "
                "near '%'. Rewrite as '... WHERE id = ?' "
                "with a tuple parameter, or ':id' with a dict")
        self._check_placeholders(node, method, bare, params)
        if _IN_QMARK_RE.search(bare):
            self.add(
                node, "warning", "in-placeholder-list",
                "IN (?) with a single placeholder does not "
                "expand a list parameter: sqlite3 binds one "
                "value, so passing a list raises "
                "ProgrammingError('type list is not "
                "supported') and passing a scalar matches at "
                "most one row. Build one placeholder per "
                "value -- 'IN (%s)' % ','.join('?' * "
                "len(ids)) -- with the values as parameters; "
                "the placeholder count is not user data, so "
                "that formatting is safe")
        if _LIKE_RE.search(bare) and \
                ("?" in bare or _NAMED_PARAM_RE.search(bare)
                 or "||" in bare) and \
                not re.search(r"\bESCAPE\b", bare,
                              re.IGNORECASE):
            self.add(
                node, "warning", "like-without-escape",
                "LIKE with a bound pattern and no ESCAPE "
                "clause: % and _ in the value act as wildcards, "
                "so a search for '50%' or 'a_b' matches rows "
                "it should not, and a lone '%' matches "
                "everything. Escape %, _ and the escape "
                "character in the value and add ESCAPE '\\' "
                "to the LIKE")
        if keyword in ("UPDATE", "DELETE") and \
                not re.search(r"\bWHERE\b", bare,
                              re.IGNORECASE):
            self.add(
                node, "warning", "update-delete-without-where",
                "%s with no WHERE clause touches every row in "
                "the table. That is occasionally the intent "
                "(clearing a cache table), but far more often "
                "the WHERE was lost in an edit or a variable "
                "that was supposed to be interpolated. Add "
                "the WHERE, or make the all-rows intent "
                "obvious with a comment" % keyword)
        if keyword == "CREATE":
            self._check_create_table(node, sql)
        if _SYNC_OFF_RE.search(sql):
            self.add(
                node, "warning", "pragma-durability-off",
                "this pragma trades durability for speed: "
                "synchronous=OFF (or journal_mode=OFF/MEMORY) "
                "means a crash or power loss can corrupt the "
                "database, not merely lose the last "
                "transaction. Fine for a rebuildable cache or "
                "a bulk import you can rerun; dangerous for "
                "the only copy of anything. WAL with "
                "synchronous=NORMAL is the usual fast-and-"
                "safe setting")
        match = _DATE_COMPARE_RE.search(sql)
        if match:
            self.add(
                node, "warning", "text-date-comparison",
                "column %s is compared against the literal "
                "%r: dates stored as TEXT compare "
                "lexicographically, so only zero-padded ISO "
                "format (YYYY-MM-DD, ideally with a space "
                "before the time to match datetime('now')) "
                "orders and compares correctly -- slash "
                "formats and 'T' separators silently match "
                "the wrong rows instead of erroring. Store "
                "ISO text (or epoch numbers) and compare in "
                "the same format" % (match.group(1),
                                     match.group(2)))

    def _check_create_table(self, node, sql):
        if _INT_PK_RE.search(sql) or _INT_PK_DESC_RE.search(sql):
            self.add(
                node, "warning", "int-primary-key-not-rowid",
                "this PRIMARY KEY is not a rowid alias: only "
                "the exact spelling INTEGER PRIMARY KEY (not "
                "INT, and not INTEGER PRIMARY KEY DESC) makes "
                "the column an alias for the rowid, so this "
                "column accepts NULLs -- several of them -- "
                "and does not auto-assign ids on insert. If "
                "you want autoincrementing ids, spell it "
                "INTEGER PRIMARY KEY")
        if _WITHOUT_ROWID_RE.search(sql) and \
                not _PRIMARY_KEY_RE.search(sql):
            self.add(
                node, "error",
                "without-rowid-without-primary-key",
                "CREATE TABLE ... WITHOUT ROWID with no "
                "PRIMARY KEY: SQLite requires one and raises "
                "OperationalError('PRIMARY KEY missing on "
                "table ...') when this runs. Add a PRIMARY "
                "KEY, or drop WITHOUT ROWID")
        for match in _FLOAT_COL_RE.finditer(sql):
            column = match.group(1)
            if set(_tokens(column)) & MONEY_TOKENS:
                self.add(
                    node, "warning", "float-money-column",
                    "column %s is declared %s: binary floating "
                    "point cannot represent most decimal "
                    "amounts exactly, so balances drift by "
                    "fractions of a cent and equality checks "
                    "fail unpredictably. Store money as INTEGER "
                    "cents (or the smallest unit) and format "
                    "at display time"
                    % (column, match.group(2).upper()))
                break

    def _check_placeholders(self, node, method, bare, params):
        if method == "executescript":
            return
        qmarks = bare.count("?")
        named = _NAMED_PARAM_RE.findall(bare)
        if qmarks and named:
            self.add(
                node, "error", "mixed-placeholder-styles",
                "SQL mixes ? placeholders with :%s named "
                "placeholders: sqlite3 binds one style per "
                "statement, so one set of values is left "
                "unbound and the call raises "
                "ProgrammingError. Pick one style -- ? with a "
                "tuple, or :name with a dict" % named[0])
            return
        if method == "executemany":
            self._check_executemany_params(node, qmarks, named,
                                           params)
            return
        if params is None:
            if qmarks or named:
                self.add(
                    node, "error", "placeholder-count-mismatch",
                    "SQL has %s placeholder(s) but no "
                    "parameters are passed: sqlite3 raises "
                    "ProgrammingError('Incorrect number of "
                    "bindings supplied') when this runs. Pass "
                    "the values as the second argument"
                    % (qmarks or len(set(named))))
            return
        if isinstance(params, (ast.Tuple, ast.List)) and \
                not any(isinstance(elt, ast.Starred)
                        for elt in params.elts):
            if named:
                self.add(
                    node, "error", "placeholder-count-mismatch",
                    "SQL uses :%s named placeholders but the "
                    "parameters are a tuple: named placeholders "
                    "bind from a dict, so this raises "
                    "ProgrammingError. Pass {%r: value, ...}, "
                    "or switch the SQL to ? placeholders"
                    % (named[0], named[0]))
            elif qmarks != len(params.elts):
                self.add(
                    node, "error", "placeholder-count-mismatch",
                    "SQL has %d ? placeholder(s) but %d "
                    "parameter value(s) are passed: sqlite3 "
                    "raises ProgrammingError('Incorrect number "
                    "of bindings supplied') when this runs. "
                    "Count the ?s against the tuple"
                    % (qmarks, len(params.elts)))
        elif isinstance(params, ast.Dict) and \
                not any(key is None for key in params.keys):
            keys = {_str_literal(key) for key in params.keys}
            if qmarks and not named:
                self.add(
                    node, "error", "placeholder-count-mismatch",
                    "SQL uses ? placeholders but the parameters "
                    "are a dict: ? binds positionally from a "
                    "tuple/list, so this raises "
                    "ProgrammingError. Pass a tuple, or switch "
                    "the SQL to :name placeholders")
            elif named:
                missing = [name for name in set(named)
                           if name not in keys]
                if missing:
                    self.add(
                        node, "error",
                        "placeholder-count-mismatch",
                        "SQL asks for :%s but the parameter "
                        "dict has no such key: sqlite3 raises "
                        "ProgrammingError when this runs. Fix "
                        "the placeholder name or add the key"
                        % sorted(missing)[0])
        elif not qmarks and not named and \
                not (isinstance(params, (ast.Tuple, ast.List,
                                         ast.Dict))
                     and not getattr(params, "elts",
                                     getattr(params, "keys",
                                             []))):
            # Parameters supplied for placeholder-free SQL.
            if isinstance(params, (ast.Tuple, ast.List,
                                   ast.Dict)):
                self.add(
                    node, "error", "placeholder-count-mismatch",
                    "parameters are passed but the SQL has no "
                    "placeholders: sqlite3 raises "
                    "ProgrammingError('Incorrect number of "
                    "bindings supplied') when this runs. The "
                    "values probably belong in ? placeholders "
                    "that were edited out of the SQL")

    def _check_executemany_params(self, node, qmarks, named,
                                  params):
        if params is None:
            if qmarks or named:
                self.add(
                    node, "error", "placeholder-count-mismatch",
                    "executemany() SQL has placeholders but no "
                    "parameter sequence is passed: sqlite3 "
                    "raises TypeError when this runs. Pass an "
                    "iterable of tuples/dicts, one per row")
            return
        if isinstance(params, ast.Name):
            name = params.id
            if name in self.gen_vars:
                uses = self.gen_uses.get(name, 0) + 1
                self.gen_uses[name] = uses
                if uses > 1:
                    self.add(
                        node, "warning",
                        "executemany-generator-exhausted",
                        "executemany() is given the generator "
                        "%r again: a generator is consumed by "
                        "the first pass, so this call iterates "
                        "an exhausted generator and inserts "
                        "zero rows with no error. Materialize "
                        "the rows in a list if they are needed "
                        "twice, or rebuild the generator"
                        % name)
            return
        if isinstance(params, ast.Dict) or \
                _str_literal(params) is not None:
            self.add(
                node, "error", "executemany-single-row",
                "executemany() is given a single %s instead of "
                "an iterable of rows: it iterates the %s "
                "itself, binding one key/character at a time "
                "and failing or inserting garbage. Wrap the "
                "row: executemany(sql, [row]) -- or use "
                "execute() for one row"
                % ("dict" if isinstance(params, ast.Dict)
                   else "string",
                   "dict's keys" if isinstance(params, ast.Dict)
                   else "string"))
            return
        if isinstance(params, ast.Tuple) and params.elts and \
                not any(isinstance(elt, (ast.Tuple, ast.List,
                                         ast.Dict))
                        for elt in params.elts):
            self.add(
                node, "error", "executemany-single-row",
                "executemany() is given one row %s instead of "
                "an iterable of rows: it iterates the tuple "
                "itself, treating each value as a row, which "
                "raises or binds nonsense. Wrap it in a list "
                "-- executemany(sql, [(...), (...)]) -- or "
                "use execute() for a single row"
                % ("with %d value(s)" % len(params.elts)))

    def _apply_sql_state(self, node, method, sql, keyword,
                         state):
        if method == "executescript":
            if state["txn_open"]:
                self.add(
                    node, "warning",
                    "executescript-implicit-commit",
                    "executescript() while a transaction is "
                    "open: in the default legacy transaction "
                    "mode it commits the pending transaction "
                    "before running the script, so the work "
                    "above becomes durable early and a later "
                    "rollback() cannot undo it -- half-finished "
                    "work survives exactly when the script was "
                    "supposed to be a separate step. Commit or "
                    "roll back explicitly first, so the "
                    "boundary is visible")
            state["txn_open"] = False
            state["txn_kind"] = None
            state["last_sql_kind"] = "script"
            return
        if keyword == "BEGIN":
            if state["txn_open"]:
                self.add(
                    node, "warning", "begin-inside-transaction",
                    "BEGIN while a transaction is already open "
                    "on this connection: SQLite raises "
                    "OperationalError('cannot start a "
                    "transaction within a transaction'). With "
                    "the default isolation_level, sqlite3 "
                    "already issues BEGIN before the first "
                    "INSERT/UPDATE/DELETE, so a manual BEGIN "
                    "after a write is always nested. Use "
                    "SAVEPOINT for nesting, or manage the "
                    "whole transaction explicitly with "
                    "isolation_level=None")
            state["txn_open"] = True
            state["txn_kind"] = "begin"
        elif keyword in ("COMMIT", "END", "ROLLBACK"):
            state["txn_open"] = False
            state["txn_kind"] = None
        elif keyword == "VACUUM":
            if state["txn_open"] or self.with_conn_depth > 0:
                self.add(
                    node, "warning", "vacuum-in-transaction",
                    "VACUUM inside a transaction: SQLite "
                    "raises OperationalError('cannot VACUUM "
                    "from within a transaction'), and the "
                    "connection context manager counts -- "
                    "'with conn:' has a transaction open for "
                    "the block. Commit first and run VACUUM "
                    "outside any transaction (autocommit "
                    "isolation_level=None makes this easiest)")
        elif keyword == "PRAGMA":
            match = _PRAGMA_TXN_RE.search(sql)
            if match and state["txn_open"]:
                self.add(
                    node, "warning", "pragma-in-transaction",
                    "PRAGMA %s inside a transaction is silently "
                    "ignored by SQLite: the setting does not "
                    "change and no error is raised, so the code "
                    "believes foreign keys (or WAL) are on when "
                    "they are not. Run this pragma immediately "
                    "after connect(), before any statement "
                    "opens a transaction"
                    % match.group(1).lower())
        elif keyword in ("INSERT", "UPDATE", "DELETE",
                         "REPLACE"):
            if not state["txn_open"]:
                state["txn_open"] = True
                state["txn_kind"] = "dml"
        state["last_sql_kind"] = keyword.lower()

    # ----------------------------------------------------------
    # commit / close / backup / callbacks
    # ----------------------------------------------------------

    def _check_commit(self, node, method):
        state = self._check_not_closed(node, method)
        if method == "commit" and self.loop_depth > 0:
            self.add(
                node, "warning", "commit-in-loop",
                "commit() inside a loop: if this commits per "
                "row, every iteration pays a journal write "
                "and fsync, which is typically 10-100x slower "
                "than one transaction for the batch -- the "
                "classic 'sqlite is slow' report that is "
                "really a transaction-boundary bug. Insert "
                "the batch (executemany helps), then commit "
                "once; commit in chunks only if the batch is "
                "genuinely huge")
        state["txn_open"] = False
        state["txn_kind"] = None

    def _check_close(self, node):
        state = self._state_for(_receiver(node))
        if state["txn_open"] and state["txn_kind"] == "dml":
            self.add(
                node, "warning", "missing-commit-before-close",
                "close() with uncommitted writes open on this "
                "connection: closing rolls the transaction "
                "back, so the INSERT/UPDATE/DELETE work above "
                "is silently discarded -- no exception, the "
                "rows are just not there later. Call commit() "
                "before close(), or wrap the writes in "
                "'with conn:' so the transaction commits on "
                "success")
        name = _expr_name(_receiver(node))
        if name:
            self.closed_names.add(
                (self._scope(), name.rsplit(".", 1)[-1]))
        state["txn_open"] = False
        state["txn_kind"] = None

    def _check_backup(self, node):
        if not node.args:
            return
        target = node.args[0]
        name = _expr_name(target)
        if _str_literal(target) is not None or (
                name and set(_tokens(
                    name.rsplit(".", 1)[-1]))
                & {"path", "file", "filename", "name"}):
            self.add(
                node, "error", "backup-target-not-connection",
                "backup() takes another sqlite3.Connection as "
                "its target, not a path: passing a string "
                "raises TypeError when this runs. Open the "
                "destination first -- dest = "
                "sqlite3.connect('backup.db'); "
                "conn.backup(dest) -- and close dest after")

    def _check_callback(self, node, method):
        if not node.args:
            return
        callback = node.args[0]
        returns_bool = False
        if isinstance(callback, ast.Lambda) and \
                isinstance(callback.body, ast.Constant) and \
                isinstance(callback.body.value, bool):
            returns_bool = True
        elif isinstance(callback, ast.Name) and \
                callback.id in self.bool_returning_funcs:
            returns_bool = True
        if not returns_bool:
            return
        if method == "set_authorizer":
            detail = ("an authorizer must return "
                      "sqlite3.SQLITE_OK, SQLITE_DENY or "
                      "SQLITE_IGNORE; True is 1, which is not "
                      "SQLITE_OK (0), so statements are denied "
                      "or ignored in ways that look like random "
                      "permission errors")
        else:
            detail = ("a progress handler aborts the running "
                      "statement by returning non-zero, and "
                      "True is 1, so every statement long "
                      "enough to trigger the handler is "
                      "interrupted with OperationalError")
        self.add(
            node, "warning", "sqlite-callback-returns-bool",
            "%s() callback returns a bool: %s. Return the "
            "documented integer constants instead"
            % (method, detail))


def scan_text(text, filename="<stdin>"):
    """Scan Python source *text* and return a list of Finding.

    A file that does not parse yields one ``syntax-error`` finding
    rather than an exception or a silent skip.
    """
    return _Scanner(text, filename).run()


def scan_file(path):
    """Read and scan one file. Raises OSError if unreadable."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return scan_text(raw.decode("utf-8", errors="replace"),
                     filename=path)


def _collect_paths(paths):
    """Expand directories to their *.py files, recursively."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs
                                 if d not in SKIP_DIRS)
                for name in sorted(names):
                    if name.endswith(".py"):
                        found.append(os.path.join(root, name))
            if not found:
                errors.append("sqlite-traps: no *.py files "
                              "under %s" % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append(
                "sqlite-traps: %s: no such file or directory"
                % path)
    return files, errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="sqlite-traps",
        description="Scan Python for sqlite3 mistakes that "
                    "lose data, corrupt quietly, or fail late: "
                    "SQL built with f-strings, missing commits, "
                    "executescript committing early, foreign "
                    "keys never enabled (or enabled inside a "
                    "transaction, where the pragma is ignored), "
                    "placeholder mismatches, IN (?) lists, "
                    "INT PRIMARY KEY that is not a rowid alias, "
                    "float money, shared connections across "
                    "threads. Exit code: 0 clean (info findings "
                    "don't count), 1 findings, 2 usage problems "
                    "or unreadable files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="Python files to scan; a directory "
                             "is scanned recursively for *.py, "
                             "and - reads standard input")
    parser.add_argument("--format", choices=("text", "json"),
                        default="text", help="output format")
    parser.add_argument("--version", action="version",
                        version="sqlite-traps " + __version__)
    args = parser.parse_args(argv)
    if not args.paths:
        parser.error("give at least one Python file, directory, "
                     "or - for stdin")

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = bool(errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>")
            else:
                found = scan_file(path)
        except OSError as exc:
            print("sqlite-traps: %s: %s"
                  % (path, exc.strerror or exc), file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        all_findings.extend(found)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if args.format == "json":
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2, ensure_ascii=True))
    else:
        for finding in all_findings:
            print(finding)
        print("sqlite-traps: %d file(s), %d error(s), %d "
              "warning(s), %d info"
              % (scanned, counts["error"], counts["warning"],
                 counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

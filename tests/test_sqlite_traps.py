import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sqlite_traps import main, scan_file, scan_text  # noqa: E402


def codes(source):
    return [f.code for f in scan_text(source)]


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin_text is None:
            rc = main(argv)
        else:
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(stdin_text)):
                rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class SyntaxErrorRule(unittest.TestCase):
    def test_unparseable(self):
        self.assertIn("syntax-error", codes("def broken(:\n"))

    def test_parseable_clean(self):
        self.assertEqual([], codes("x = 1\n"))

    def test_syntax_error_is_error(self):
        findings = scan_text("def broken(:\n")
        self.assertEqual("error", findings[0].severity)


class SqlStringFormatting(unittest.TestCase):
    def test_fstring(self):
        src = "cur.execute(f\"SELECT * FROM t WHERE n='{n}'\")\n"
        self.assertIn("sql-string-formatting", codes(src))

    def test_percent(self):
        src = "cur.execute(\"SELECT * FROM t WHERE n='%s'\" % n)\n"
        self.assertIn("sql-string-formatting", codes(src))

    def test_format_method(self):
        src = "conn.execute(\"DELETE FROM t WHERE id={}\".format(i))\n"
        self.assertIn("sql-string-formatting", codes(src))

    def test_concatenation(self):
        src = "cur.execute(\"SELECT * FROM t WHERE n='\" + n + \"'\")\n"
        self.assertIn("sql-string-formatting", codes(src))

    def test_executescript_fstring(self):
        src = "conn.executescript(f\"CREATE TABLE {name} (x)\")\n"
        self.assertIn("sql-string-formatting", codes(src))

    def test_placeholder_ok(self):
        src = "cur.execute(\"SELECT * FROM t WHERE n=?\", (n,))\n"
        self.assertNotIn("sql-string-formatting", codes(src))

    def test_literal_concat_ok(self):
        src = "cur.execute(\"SELECT * FROM t \" \"WHERE n=?\", (n,))\n"
        self.assertNotIn("sql-string-formatting", codes(src))

    def test_variable_sql_ok(self):
        src = "cur.execute(query, (n,))\n"
        self.assertNotIn("sql-string-formatting", codes(src))

    def test_unknown_receiver_ok(self):
        src = "x.execute(f\"SELECT {n}\")\n"
        self.assertNotIn("sql-string-formatting", codes(src))

    def test_self_conn(self):
        src = "self.conn.execute(f\"SELECT {n}\")\n"
        self.assertIn("sql-string-formatting", codes(src))

    def test_assigned_cursor(self):
        src = ("import sqlite3\n"
               "c = sqlite3.connect('a.db')\n"
               "q = c.cursor()\n"
               "q.execute(f\"SELECT {n}\")\n")
        self.assertIn("sql-string-formatting", codes(src))


class PlaceholderRules(unittest.TestCase):
    def test_wrong_style_percent_s(self):
        src = "cur.execute(\"SELECT * FROM t WHERE id=%s\", (i,))\n"
        self.assertIn("wrong-placeholder-style", codes(src))

    def test_wrong_style_named_percent(self):
        src = "cur.execute(\"SELECT * FROM t WHERE id=%(id)s\", d)\n"
        self.assertIn("wrong-placeholder-style", codes(src))

    def test_qmark_ok(self):
        src = "cur.execute(\"SELECT * FROM t WHERE id=?\", (i,))\n"
        self.assertNotIn("wrong-placeholder-style", codes(src))

    def test_count_mismatch_too_few(self):
        src = "cur.execute(\"SELECT * FROM t WHERE a=? AND b=?\", (1,))\n"
        self.assertIn("placeholder-count-mismatch", codes(src))

    def test_count_mismatch_too_many(self):
        src = "cur.execute(\"SELECT * FROM t WHERE a=?\", (1, 2))\n"
        self.assertIn("placeholder-count-mismatch", codes(src))

    def test_params_without_placeholders(self):
        src = "cur.execute(\"SELECT * FROM t\", (1,))\n"
        self.assertIn("placeholder-count-mismatch", codes(src))

    def test_placeholders_without_params(self):
        src = "cur.execute(\"SELECT * FROM t WHERE a=?\")\n"
        self.assertIn("placeholder-count-mismatch", codes(src))

    def test_named_missing_key(self):
        src = ("cur.execute(\"SELECT * FROM t WHERE a=:a\", "
               "{'b': 1})\n")
        self.assertIn("placeholder-count-mismatch", codes(src))

    def test_named_ok(self):
        src = ("cur.execute(\"SELECT * FROM t WHERE a=:a\", "
               "{'a': 1})\n")
        self.assertNotIn("placeholder-count-mismatch", codes(src))

    def test_named_with_tuple(self):
        src = "cur.execute(\"SELECT * FROM t WHERE a=:a\", (1,))\n"
        self.assertIn("placeholder-count-mismatch", codes(src))

    def test_qmark_with_dict(self):
        src = "cur.execute(\"SELECT * FROM t WHERE a=?\", {'a': 1})\n"
        self.assertIn("placeholder-count-mismatch", codes(src))

    def test_variable_params_ok(self):
        src = "cur.execute(\"SELECT * FROM t WHERE a=?\", params)\n"
        self.assertNotIn("placeholder-count-mismatch", codes(src))

    def test_question_mark_in_string_literal_ok(self):
        src = "cur.execute(\"SELECT * FROM t WHERE a='?'\")\n"
        self.assertNotIn("placeholder-count-mismatch", codes(src))

    def test_mixed_styles(self):
        src = ("cur.execute(\"SELECT * FROM t WHERE a=? AND "
               "b=:b\", (1, 2))\n")
        self.assertIn("mixed-placeholder-styles", codes(src))

    def test_single_style_ok(self):
        src = "cur.execute(\"SELECT * FROM t WHERE a=?\", (1,))\n"
        self.assertNotIn("mixed-placeholder-styles", codes(src))

    def test_in_placeholder(self):
        src = "cur.execute(\"SELECT * FROM t WHERE id IN (?)\", (ids,))\n"
        self.assertIn("in-placeholder-list", codes(src))

    def test_in_multiple_placeholders_ok(self):
        src = ("cur.execute(\"SELECT * FROM t WHERE id IN (?,?)\", "
               "(1, 2))\n")
        self.assertNotIn("in-placeholder-list", codes(src))


class ExecuteShapeRules(unittest.TestCase):
    def test_multiple_statements(self):
        src = "cur.execute(\"INSERT INTO t VALUES (1); DELETE FROM t WHERE id=2\")\n"
        self.assertIn("execute-multiple-statements", codes(src))

    def test_single_statement_trailing_semicolon_ok(self):
        src = "cur.execute(\"SELECT * FROM t;\")\n"
        self.assertNotIn("execute-multiple-statements", codes(src))

    def test_trigger_body_ok(self):
        src = ("cur.execute(\"CREATE TRIGGER trg AFTER INSERT ON t "
               "BEGIN UPDATE u SET x=1; DELETE FROM u WHERE id=2; "
               "END\")\n")
        self.assertNotIn("execute-multiple-statements", codes(src))

    def test_executescript_with_params(self):
        src = "conn.executescript(\"INSERT INTO t VALUES (?)\", (1,))\n"
        self.assertIn("executescript-with-parameters", codes(src))

    def test_executescript_no_params_ok(self):
        src = "conn.executescript(\"CREATE TABLE t (x)\")\n"
        self.assertNotIn("executescript-with-parameters", codes(src))

    def test_executescript_implicit_commit(self):
        src = ("cur.execute(\"INSERT INTO t VALUES (1)\")\n"
               "conn.executescript(\"CREATE TABLE u (x)\")\n")
        self.assertIn("executescript-implicit-commit", codes(src))

    def test_executescript_after_commit_ok(self):
        src = ("cur.execute(\"INSERT INTO t VALUES (1)\")\n"
               "conn.commit()\n"
               "conn.executescript(\"CREATE TABLE u (x)\")\n")
        self.assertNotIn("executescript-implicit-commit", codes(src))

    def test_executescript_no_txn_ok(self):
        src = "conn.executescript(\"CREATE TABLE u (x)\")\n"
        self.assertNotIn("executescript-implicit-commit", codes(src))


class TransactionRules(unittest.TestCase):
    def test_missing_commit_before_close(self):
        src = ("cur.execute(\"INSERT INTO t VALUES (1)\")\n"
               "conn.close()\n")
        self.assertIn("missing-commit-before-close", codes(src))

    def test_commit_before_close_ok(self):
        src = ("cur.execute(\"INSERT INTO t VALUES (1)\")\n"
               "conn.commit()\n"
               "conn.close()\n")
        self.assertNotIn("missing-commit-before-close", codes(src))

    def test_with_conn_before_close_ok(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db')\n"
               "with conn:\n"
               "    conn.execute(\"INSERT INTO t VALUES (1)\")\n"
               "conn.close()\n")
        self.assertNotIn("missing-commit-before-close", codes(src))

    def test_select_before_close_ok(self):
        src = ("cur.execute(\"SELECT * FROM t\")\n"
               "conn.close()\n")
        self.assertNotIn("missing-commit-before-close", codes(src))

    def test_rollback_before_close_ok(self):
        src = ("cur.execute(\"DELETE FROM t WHERE id=1\")\n"
               "conn.rollback()\n"
               "conn.close()\n")
        self.assertNotIn("missing-commit-before-close", codes(src))

    def test_cursor_write_conn_close(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db')\n"
               "cur = conn.cursor()\n"
               "cur.execute(\"UPDATE t SET x=1 WHERE id=2\")\n"
               "conn.close()\n")
        self.assertIn("missing-commit-before-close", codes(src))

    def test_begin_inside_transaction(self):
        src = ("cur.execute(\"INSERT INTO t VALUES (1)\")\n"
               "cur.execute(\"BEGIN\")\n")
        self.assertIn("begin-inside-transaction", codes(src))

    def test_double_begin(self):
        src = ("cur.execute(\"BEGIN IMMEDIATE\")\n"
               "cur.execute(\"BEGIN\")\n")
        self.assertIn("begin-inside-transaction", codes(src))

    def test_begin_first_ok(self):
        src = ("cur.execute(\"BEGIN\")\n"
               "cur.execute(\"INSERT INTO t VALUES (1)\")\n"
               "cur.execute(\"COMMIT\")\n")
        self.assertNotIn("begin-inside-transaction", codes(src))

    def test_vacuum_in_transaction(self):
        src = ("cur.execute(\"INSERT INTO t VALUES (1)\")\n"
               "cur.execute(\"VACUUM\")\n")
        self.assertIn("vacuum-in-transaction", codes(src))

    def test_vacuum_in_with_conn(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db')\n"
               "with conn:\n"
               "    conn.execute(\"VACUUM\")\n")
        self.assertIn("vacuum-in-transaction", codes(src))

    def test_vacuum_after_commit_ok(self):
        src = ("cur.execute(\"INSERT INTO t VALUES (1)\")\n"
               "conn.commit()\n"
               "cur.execute(\"VACUUM\")\n")
        self.assertNotIn("vacuum-in-transaction", codes(src))

    def test_commit_in_loop(self):
        src = ("for row in rows:\n"
               "    cur.execute(\"INSERT INTO t VALUES (?)\", row)\n"
               "    conn.commit()\n")
        self.assertIn("commit-in-loop", codes(src))

    def test_commit_after_loop_ok(self):
        src = ("for row in rows:\n"
               "    cur.execute(\"INSERT INTO t VALUES (?)\", row)\n"
               "conn.commit()\n")
        self.assertNotIn("commit-in-loop", codes(src))

    def test_pragma_foreign_keys_in_transaction(self):
        src = ("cur.execute(\"INSERT INTO t VALUES (1)\")\n"
               "cur.execute(\"PRAGMA foreign_keys=ON\")\n")
        self.assertIn("pragma-in-transaction", codes(src))

    def test_pragma_journal_mode_in_transaction(self):
        src = ("cur.execute(\"BEGIN\")\n"
               "cur.execute(\"PRAGMA journal_mode=WAL\")\n")
        self.assertIn("pragma-in-transaction", codes(src))

    def test_pragma_before_txn_ok(self):
        src = ("conn.execute(\"PRAGMA foreign_keys=ON\")\n"
               "conn.execute(\"INSERT INTO t VALUES (1)\")\n")
        self.assertNotIn("pragma-in-transaction", codes(src))


class ConnectRules(unittest.TestCase):
    def test_foreign_keys_not_enabled(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db')\n")
        self.assertIn("foreign-keys-not-enabled", codes(src))

    def test_foreign_keys_enabled_ok(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db')\n"
               "conn.execute(\"PRAGMA foreign_keys=ON\")\n")
        self.assertNotIn("foreign-keys-not-enabled", codes(src))

    def test_foreign_keys_info_severity(self):
        src = "import sqlite3\nconn = sqlite3.connect('a.db')\n"
        found = [f for f in scan_text(src)
                 if f.code == "foreign-keys-not-enabled"]
        self.assertEqual("info", found[0].severity)

    def test_no_connect_no_fk_info(self):
        self.assertNotIn("foreign-keys-not-enabled",
                         codes("cur.execute(\"SELECT 1\")\n"))

    def test_check_same_thread_false(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db', "
               "check_same_thread=False)\n")
        self.assertIn("check-same-thread-false", codes(src))

    def test_check_same_thread_default_ok(self):
        src = "import sqlite3\nconn = sqlite3.connect('a.db')\n"
        self.assertNotIn("check-same-thread-false", codes(src))

    def test_isolation_level_none_with_commit(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db', "
               "isolation_level=None)\n"
               "conn.commit()\n")
        found = [f for f in scan_text(src)
                 if f.code == "isolation-level-none"]
        self.assertEqual(1, len(found))
        self.assertEqual("warning", found[0].severity)

    def test_isolation_level_none_info_without_commit(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db', "
               "isolation_level=None)\n")
        found = [f for f in scan_text(src)
                 if f.code == "isolation-level-none"]
        self.assertEqual("info", found[0].severity)

    def test_isolation_level_deferred_ok(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db', "
               "isolation_level='IMMEDIATE')\n")
        self.assertNotIn("isolation-level-none", codes(src))
        self.assertNotIn("invalid-isolation-level", codes(src))

    def test_invalid_isolation_level(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db', "
               "isolation_level='DEFERREDX')\n")
        self.assertIn("invalid-isolation-level", codes(src))

    def test_invalid_isolation_assignment(self):
        src = "conn.isolation_level = 'SOMETIMES'\n"
        self.assertIn("invalid-isolation-level", codes(src))

    def test_timeout_zero(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db', timeout=0)\n")
        self.assertIn("timeout-zero", codes(src))

    def test_timeout_positive_ok(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db', timeout=30)\n")
        self.assertNotIn("timeout-zero", codes(src))

    def test_uri_without_uri_true(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('file:a.db?mode=ro')\n")
        self.assertIn("uri-without-uri-true", codes(src))

    def test_uri_with_uri_true_ok(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('file:a.db?mode=ro', "
               "uri=True)\n")
        self.assertNotIn("uri-without-uri-true", codes(src))

    def test_plain_path_ok(self):
        src = "import sqlite3\nconn = sqlite3.connect('a.db')\n"
        self.assertNotIn("uri-without-uri-true", codes(src))

    def test_detect_types_deprecated(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db', "
               "detect_types=sqlite3.PARSE_DECLTYPES)\n")
        self.assertIn("deprecated-converters", codes(src))

    def test_register_adapter_deprecated(self):
        src = ("import sqlite3\n"
               "sqlite3.register_adapter(Point, adapt_point)\n")
        self.assertIn("deprecated-converters", codes(src))

    def test_register_converter_deprecated(self):
        src = ("import sqlite3\n"
               "sqlite3.register_converter('point', convert)\n")
        self.assertIn("deprecated-converters", codes(src))

    def test_from_import_connect(self):
        src = ("from sqlite3 import connect\n"
               "conn = connect('a.db', check_same_thread=False)\n")
        self.assertIn("check-same-thread-false", codes(src))

    def test_aliased_module(self):
        src = ("import sqlite3 as sql\n"
               "conn = sql.connect('a.db', timeout=0)\n")
        self.assertIn("timeout-zero", codes(src))


class ConcurrencyInfoRules(unittest.TestCase):
    def test_wal_not_enabled_threaded(self):
        src = ("import sqlite3, threading\n"
               "conn = sqlite3.connect('a.db')\n")
        self.assertIn("wal-not-enabled", codes(src))

    def test_wal_enabled_ok(self):
        src = ("import sqlite3, threading\n"
               "conn = sqlite3.connect('a.db')\n"
               "conn.execute(\"PRAGMA journal_mode=WAL\")\n")
        self.assertNotIn("wal-not-enabled", codes(src))

    def test_wal_not_flagged_single_thread(self):
        src = "import sqlite3\nconn = sqlite3.connect('a.db')\n"
        self.assertNotIn("wal-not-enabled", codes(src))

    def test_busy_timeout_not_set_threaded(self):
        src = ("import sqlite3, threading\n"
               "conn = sqlite3.connect('a.db')\n")
        self.assertIn("busy-timeout-not-set", codes(src))

    def test_busy_timeout_via_timeout_kw_ok(self):
        src = ("import sqlite3, threading\n"
               "conn = sqlite3.connect('a.db', timeout=30)\n")
        self.assertNotIn("busy-timeout-not-set", codes(src))

    def test_busy_timeout_via_pragma_ok(self):
        src = ("import sqlite3, threading\n"
               "conn = sqlite3.connect('a.db')\n"
               "conn.execute(\"PRAGMA busy_timeout=5000\")\n")
        self.assertNotIn("busy-timeout-not-set", codes(src))

    def test_memory_db_not_wal(self):
        src = ("import sqlite3, threading\n"
               "conn = sqlite3.connect(':memory:')\n")
        self.assertNotIn("wal-not-enabled", codes(src))


class MemoryDatabaseRules(unittest.TestCase):
    def test_two_memory_connects(self):
        src = ("import sqlite3\n"
               "a = sqlite3.connect(':memory:')\n"
               "b = sqlite3.connect(':memory:')\n")
        self.assertIn("memory-database-per-connection",
                      codes(src))

    def test_one_memory_connect_module_ok(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect(':memory:')\n")
        self.assertNotIn("memory-database-per-connection",
                         codes(src))

    def test_memory_connect_in_function_info(self):
        src = ("import sqlite3\n"
               "def get_conn():\n"
               "    return sqlite3.connect(':memory:')\n")
        found = [f for f in scan_text(src)
                 if f.code == "memory-database-per-connection"]
        self.assertEqual(1, len(found))
        self.assertEqual("info", found[0].severity)

    def test_shared_cache_memory_ok(self):
        src = ("import sqlite3\n"
               "a = sqlite3.connect('file::memory:?cache=shared',"
               " uri=True)\n"
               "b = sqlite3.connect('file::memory:?cache=shared',"
               " uri=True)\n")
        self.assertNotIn("memory-database-per-connection",
                         codes(src))


class SchemaRules(unittest.TestCase):
    def test_int_primary_key(self):
        src = "cur.execute(\"CREATE TABLE t (id INT PRIMARY KEY)\")\n"
        self.assertIn("int-primary-key-not-rowid", codes(src))

    def test_integer_primary_key_desc(self):
        src = ("cur.execute(\"CREATE TABLE t (id INTEGER "
               "PRIMARY KEY DESC)\")\n")
        self.assertIn("int-primary-key-not-rowid", codes(src))

    def test_integer_primary_key_ok(self):
        src = ("cur.execute(\"CREATE TABLE t (id INTEGER "
               "PRIMARY KEY, name TEXT)\")\n")
        self.assertNotIn("int-primary-key-not-rowid", codes(src))

    def test_without_rowid_no_pk(self):
        src = ("cur.execute(\"CREATE TABLE t (name TEXT) "
               "WITHOUT ROWID\")\n")
        self.assertIn("without-rowid-without-primary-key",
                      codes(src))

    def test_without_rowid_with_pk_ok(self):
        src = ("cur.execute(\"CREATE TABLE t (name TEXT "
               "PRIMARY KEY) WITHOUT ROWID\")\n")
        self.assertNotIn("without-rowid-without-primary-key",
                         codes(src))

    def test_float_money(self):
        src = ("cur.execute(\"CREATE TABLE t (id INTEGER "
               "PRIMARY KEY, price REAL)\")\n")
        self.assertIn("float-money-column", codes(src))

    def test_float_balance_double(self):
        src = "cur.execute(\"CREATE TABLE t (balance DOUBLE)\")\n"
        self.assertIn("float-money-column", codes(src))

    def test_integer_cents_ok(self):
        src = "cur.execute(\"CREATE TABLE t (price_cents INTEGER)\")\n"
        self.assertNotIn("float-money-column", codes(src))

    def test_float_non_money_ok(self):
        src = "cur.execute(\"CREATE TABLE t (latitude REAL)\")\n"
        self.assertNotIn("float-money-column", codes(src))

    def test_synchronous_off(self):
        src = "cur.execute(\"PRAGMA synchronous=OFF\")\n"
        self.assertIn("pragma-durability-off", codes(src))

    def test_journal_mode_memory(self):
        src = "cur.execute(\"PRAGMA journal_mode=MEMORY\")\n"
        self.assertIn("pragma-durability-off", codes(src))

    def test_synchronous_normal_ok(self):
        src = "cur.execute(\"PRAGMA synchronous=NORMAL\")\n"
        self.assertNotIn("pragma-durability-off", codes(src))


class QueryShapeRules(unittest.TestCase):
    def test_like_without_escape(self):
        src = ("cur.execute(\"SELECT * FROM t WHERE name "
               "LIKE ?\", (pattern,))\n")
        self.assertIn("like-without-escape", codes(src))

    def test_like_with_escape_ok(self):
        src = ("cur.execute(\"SELECT * FROM t WHERE name "
               "LIKE ? ESCAPE '\\\\'\", (pattern,))\n")
        self.assertNotIn("like-without-escape", codes(src))

    def test_like_literal_pattern_ok(self):
        src = "cur.execute(\"SELECT * FROM t WHERE name LIKE 'a%'\")\n"
        self.assertNotIn("like-without-escape", codes(src))

    def test_update_without_where(self):
        src = "cur.execute(\"UPDATE t SET x=1\")\n"
        self.assertIn("update-delete-without-where", codes(src))

    def test_delete_without_where(self):
        src = "cur.execute(\"DELETE FROM t\")\n"
        self.assertIn("update-delete-without-where", codes(src))

    def test_delete_with_where_ok(self):
        src = "cur.execute(\"DELETE FROM t WHERE id=?\", (i,))\n"
        self.assertNotIn("update-delete-without-where", codes(src))

    def test_text_date_slash_comparison(self):
        src = ("cur.execute(\"SELECT * FROM t WHERE created_at "
               "> '01/02/2026'\")\n")
        self.assertIn("text-date-comparison", codes(src))

    def test_text_date_iso_comparison_ok(self):
        src = ("cur.execute(\"SELECT * FROM t WHERE created_at "
               "> '2026-01-02'\")\n")
        self.assertNotIn("text-date-comparison", codes(src))

    def test_row_name_without_row_factory(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db')\n"
               "row = conn.execute(\"SELECT name FROM t\").fetchone()\n"
               "print(row['name'])\n")
        self.assertIn("row-name-access-without-row-factory",
                      codes(src))

    def test_row_name_with_row_factory_ok(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db')\n"
               "conn.row_factory = sqlite3.Row\n"
               "row = conn.execute(\"SELECT name FROM t\").fetchone()\n"
               "print(row['name'])\n")
        self.assertNotIn("row-name-access-without-row-factory",
                         codes(src))

    def test_row_index_ok(self):
        src = ("import sqlite3\n"
               "row = cur.fetchone()\n"
               "print(row[0])\n")
        self.assertNotIn("row-name-access-without-row-factory",
                         codes(src))


class ExecutemanyRules(unittest.TestCase):
    def test_single_tuple_row(self):
        src = ("cur.executemany(\"INSERT INTO t VALUES (?,?)\", "
               "('ada', 1))\n")
        self.assertIn("executemany-single-row", codes(src))

    def test_list_of_rows_ok(self):
        src = ("cur.executemany(\"INSERT INTO t VALUES (?,?)\", "
               "[('ada', 1), ('bob', 2)])\n")
        self.assertNotIn("executemany-single-row", codes(src))

    def test_dict_params(self):
        src = ("cur.executemany(\"INSERT INTO t VALUES (:a)\", "
               "{'a': 1})\n")
        self.assertIn("executemany-single-row", codes(src))

    def test_string_params(self):
        src = "cur.executemany(\"INSERT INTO t VALUES (?)\", 'ada')\n"
        self.assertIn("executemany-single-row", codes(src))

    def test_generator_reused(self):
        src = ("rows = ((r,) for r in data)\n"
               "cur.executemany(\"INSERT INTO t VALUES (?)\", rows)\n"
               "cur.executemany(\"INSERT INTO t VALUES (?)\", rows)\n")
        self.assertIn("executemany-generator-exhausted",
                      codes(src))

    def test_generator_once_ok(self):
        src = ("rows = ((r,) for r in data)\n"
               "cur.executemany(\"INSERT INTO t VALUES (?)\", rows)\n")
        self.assertNotIn("executemany-generator-exhausted",
                         codes(src))

    def test_list_reused_ok(self):
        src = ("rows = [(1,), (2,)]\n"
               "cur.executemany(\"INSERT INTO t VALUES (?)\", rows)\n"
               "cur.executemany(\"INSERT INTO t VALUES (?)\", rows)\n")
        self.assertNotIn("executemany-generator-exhausted",
                         codes(src))


class LifecycleRules(unittest.TestCase):
    def test_used_after_close(self):
        src = ("conn.close()\n"
               "conn.execute(\"SELECT 1\")\n")
        self.assertIn("used-after-close", codes(src))

    def test_cursor_used_after_conn_close(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db')\n"
               "cur = conn.cursor()\n"
               "conn.close()\n"
               "cur.execute(\"SELECT 1\")\n")
        self.assertIn("used-after-close", codes(src))

    def test_reopen_after_close_ok(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db')\n"
               "conn.close()\n"
               "conn = sqlite3.connect('a.db')\n"
               "conn.execute(\"SELECT 1\")\n")
        self.assertNotIn("used-after-close", codes(src))

    def test_cursor_close_conn_still_usable(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db')\n"
               "cur = conn.cursor()\n"
               "cur.close()\n"
               "conn.execute(\"SELECT 1\")\n")
        self.assertNotIn("used-after-close", codes(src))

    def test_with_connect_does_not_close(self):
        src = ("import sqlite3\n"
               "with sqlite3.connect('a.db') as conn:\n"
               "    conn.execute(\"SELECT 1\")\n")
        self.assertIn("with-connect-does-not-close", codes(src))

    def test_with_conn_ok(self):
        src = ("import sqlite3\n"
               "conn = sqlite3.connect('a.db')\n"
               "with conn:\n"
               "    conn.execute(\"INSERT INTO t VALUES (1)\")\n")
        self.assertNotIn("with-connect-does-not-close", codes(src))

    def test_cursor_iterated_while_executing(self):
        src = ("for row in cur.execute(\"SELECT id FROM t\"):\n"
               "    cur.execute(\"UPDATE t SET x=1 WHERE id=?\","
               " (row[0],))\n")
        self.assertIn("cursor-iterated-while-executing",
                      codes(src))

    def test_second_cursor_in_loop_ok(self):
        src = ("for row in cur.execute(\"SELECT id FROM t\"):\n"
               "    other_cur.execute(\"UPDATE t SET x=1 "
               "WHERE id=?\", (row[0],))\n")
        self.assertNotIn("cursor-iterated-while-executing",
                         codes(src))

    def test_fetchall_then_loop_ok(self):
        src = ("for row in cur.execute(\"SELECT id FROM t\")"
               ".fetchall():\n"
               "    cur.execute(\"UPDATE t SET x=1 WHERE id=?\","
               " (row[0],))\n")
        self.assertNotIn("cursor-iterated-while-executing",
                         codes(src))


class AttributeAndCallbackRules(unittest.TestCase):
    def test_text_factory_bytes(self):
        src = "conn.text_factory = bytes\n"
        self.assertIn("text-factory-bytes", codes(src))

    def test_text_factory_str_ok(self):
        src = "conn.text_factory = str\n"
        self.assertNotIn("text-factory-bytes", codes(src))

    def test_autocommit_attribute(self):
        src = "conn.autocommit = True\n"
        self.assertIn("autocommit-attribute", codes(src))

    def test_backup_path_string(self):
        src = "conn.backup('backup.db')\n"
        self.assertIn("backup-target-not-connection", codes(src))

    def test_backup_path_variable(self):
        src = "conn.backup(backup_path)\n"
        self.assertIn("backup-target-not-connection", codes(src))

    def test_backup_connection_ok(self):
        src = ("import sqlite3\n"
               "dest = sqlite3.connect('backup.db')\n"
               "conn.backup(dest)\n")
        self.assertNotIn("backup-target-not-connection",
                         codes(src))

    def test_authorizer_returns_bool_lambda(self):
        src = "conn.set_authorizer(lambda *a: True)\n"
        self.assertIn("sqlite-callback-returns-bool", codes(src))

    def test_authorizer_returns_bool_function(self):
        src = ("def authorizer(*args):\n"
               "    return False\n"
               "conn.set_authorizer(authorizer)\n")
        self.assertIn("sqlite-callback-returns-bool", codes(src))

    def test_authorizer_returns_constant_ok(self):
        src = ("import sqlite3\n"
               "conn.set_authorizer(lambda *a: sqlite3.SQLITE_OK)\n")
        self.assertNotIn("sqlite-callback-returns-bool",
                         codes(src))

    def test_progress_handler_returns_bool(self):
        src = "conn.set_progress_handler(lambda: True, 1000)\n"
        self.assertIn("sqlite-callback-returns-bool", codes(src))


class CliTests(unittest.TestCase):
    def test_clean_file_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "clean.py")
            with open(path, "w") as fh:
                fh.write("x = 1\n")
            rc, out, _ = run_cli([path])
        self.assertEqual(0, rc)
        self.assertIn("0 error(s), 0 warning(s), 0 info", out)

    def test_finding_exit_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.py")
            with open(path, "w") as fh:
                fh.write("cur.execute(f\"SELECT {n}\")\n")
            rc, out, _ = run_cli([path])
        self.assertEqual(1, rc)
        self.assertIn("sql-string-formatting", out)

    def test_info_only_exit_zero(self):
        src = "import sqlite3\nconn = sqlite3.connect('a.db')\n"
        rc, out, _ = run_cli(["-"], stdin_text=src)
        self.assertEqual(0, rc)
        self.assertIn("foreign-keys-not-enabled", out)

    def test_stdin(self):
        rc, out, _ = run_cli(
            ["-"], stdin_text="cur.execute(f\"SELECT {n}\")\n")
        self.assertEqual(1, rc)
        self.assertIn("<stdin>:1:", out)

    def test_missing_file_exit_two(self):
        rc, _, err = run_cli(["/nonexistent/nope.py"])
        self.assertEqual(2, rc)
        self.assertIn("no such file", err)

    def test_directory_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "a.py"), "w") as fh:
                fh.write("cur.execute(f\"SELECT {n}\")\n")
            with open(os.path.join(tmp, "b.txt"), "w") as fh:
                fh.write("cur.execute(f\"SELECT {n}\")\n")
            rc, out, _ = run_cli([tmp])
        self.assertEqual(1, rc)
        self.assertIn("1 file(s)", out)

    def test_json_format(self):
        rc, out, _ = run_cli(
            ["--format", "json", "-"],
            stdin_text="cur.execute(f\"SELECT {n}\")\n")
        self.assertEqual(1, rc)
        data = json.loads(out)
        self.assertEqual(1, data["summary"]["error"])
        self.assertEqual("sql-string-formatting",
                         data["findings"][0]["code"])

    def test_scan_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a.py")
            with open(path, "w") as fh:
                fh.write("def broken(:\n")
            findings = scan_file(path)
        self.assertEqual("syntax-error", findings[0].code)

    def test_findings_sorted_by_line(self):
        src = ("conn.close()\n"
               "conn.execute(f\"SELECT {n}\")\n")
        lines = [f.line for f in scan_text(src)]
        self.assertEqual(sorted(lines), lines)


if __name__ == "__main__":
    unittest.main()

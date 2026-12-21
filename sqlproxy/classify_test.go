package sqlproxy

import "testing"

func TestStatementsAreClassifiedByTheirWholeTree(t *testing.T) {
	ro := NewAllowed([]string{Read})
	rw := NewAllowed([]string{Read, Write})
	all := NewAllowed([]string{Read, Write, DDL, Admin})
	for _, c := range []struct {
		sql     string
		allowed Allowed
		code    string
	}{
		{"SELECT id FROM orders WHERE id = $1", ro, ""},
		{"select 1; select 2", ro, ""},
		{"SELECT count(*), max(total) FROM orders GROUP BY owner", ro, ""},
		{"TABLE orders", ro, ""},
		{"VALUES (1),(2)", ro, ""},
		{"SHOW server_version", ro, ""},
		{"EXPLAIN SELECT 1", ro, ""},
		{"BEGIN; SELECT 1; COMMIT", ro, ""},
		{"BEGIN READ ONLY", ro, ""},
		{"SET search_path = shop", ro, ""},
		{"SET client_encoding = 'UTF8'", ro, ""},
		{"DECLARE c CURSOR FOR SELECT * FROM orders", ro, ""},
		{"COPY (SELECT * FROM orders) TO STDOUT", ro, ""},
		{"PREPARE p AS SELECT 1", ro, ""},
		{"SELECT pg_catalog.pg_get_userbyid(1), pg_catalog.pg_table_is_visible(1)", ro, ""},
		{"", ro, ""},

		{"DELETE FROM orders", ro, ReasonGroup},
		{"/* SELECT */ delete from orders -- SELECT", ro, ReasonGroup},
		{"SELECT 1; DELETE FROM orders", ro, ReasonGroup},
		{"WITH gone AS (DELETE FROM orders RETURNING *) SELECT * FROM gone", ro, ReasonGroup},
		{"EXPLAIN ANALYZE DELETE FROM orders", ro, ReasonGroup},
		{"PREPARE p AS DELETE FROM orders", ro, ReasonGroup},
		{"COPY orders FROM STDIN", ro, ReasonGroup},
		{"SELECT * INTO copy FROM orders", ro, ReasonGroup},
		{"CREATE TABLE x AS SELECT 1", rw, ReasonGroup},
		{"TRUNCATE orders", rw, ReasonGroup},
		{"DROP TABLE orders", rw, ReasonGroup},
		{"DO $$ BEGIN DELETE FROM orders; END $$", rw, ReasonGroup},
		{"CALL wipe()", rw, ReasonGroup},
		{"GRANT ALL ON orders TO public", rw, ReasonGroup},
		{"CREATE FUNCTION f() RETURNS int LANGUAGE sql AS 'select 1'", rw, ReasonGroup},
		{"INSERT INTO orders VALUES (1)", rw, ""},
		{"INSERT INTO orders VALUES (1)", NewAllowed([]string{Read}), ReasonGroup},
		{"SELECT 1", NewAllowed([]string{Write}), ReasonGroup},

		{"SELECT pg_read_file('/etc/passwd')", rw, ReasonFunction},
		{"SELECT * FROM pg_catalog.pg_ls_dir('/')", rw, ReasonFunction},
		{"SELECT 1 WHERE EXISTS (SELECT pg_terminate_backend(1))", rw, ReasonFunction},
		{`SELECT "set_config"('transaction_read_only','off',false)`, ro, ReasonFunction},
		{"SELECT query_to_xml('delete from orders', true, true, '')", ro, ReasonFunction},
		{"SELECT lo_export(1, '/tmp/x')", rw, ReasonFunction},
		{"SELECT * FROM dblink('host=x', 'select 1') AS t(a int)", rw, ReasonFunction},

		{"BEGIN READ WRITE", ro, ReasonSetting},
		{"BEGIN ISOLATION LEVEL SERIALIZABLE, READ WRITE", ro, ReasonSetting},
		{"SET TRANSACTION READ WRITE", ro, ReasonSetting},
		{"SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE", ro, ReasonSetting},
		{"SET default_transaction_read_only = off", ro, ReasonSetting},
		{"SET LOCAL transaction_read_only = off", ro, ReasonSetting},
		{"SET statement_timeout = 0", rw, ReasonSetting},
		{"RESET statement_timeout", rw, ReasonSetting},
		{"RESET ALL", rw, ReasonSetting},
		{"DISCARD ALL", rw, ReasonSetting},
		{"SET ROLE postgres", rw, ReasonSetting},
		{"SET SESSION AUTHORIZATION postgres", rw, ReasonSetting},
		{"SET standard_conforming_strings = off", rw, ReasonSetting},
		{"SET client_encoding = 'SJIS'", rw, ReasonSetting},
		{"SET NAMES 'SJIS'", rw, ReasonSetting},
		{"BEGIN READ WRITE", rw, ""},

		{"SET ROLE app", all, ""},
		{"VACUUM orders", all, ""},
		{"SET statement_timeout = 0", all, ReasonSetting},
		{"SET standard_conforming_strings = off", all, ReasonSetting},
		{"COPY orders TO PROGRAM 'curl evil'", all, ReasonForbidden},
		{"COPY orders TO '/tmp/orders'", all, ReasonForbidden},
		{"COPY orders FROM '/etc/passwd'", all, ReasonForbidden},
		{"ALTER SYSTEM SET ssl = off", all, ReasonForbidden},
		{"LOAD 'x'", all, ReasonForbidden},
		{"SELEC 1", all, ReasonSyntax},
		{"SELECT 'unterminated", all, ReasonSyntax},
	} {
		_, r := Check(c.sql, c.allowed)
		got := ""
		if r != nil {
			got = r.Code
		}
		if got != c.code {
			t.Errorf("%q with %v: %q (%v), want %q", c.sql, c.allowed, got, r, c.code)
		}
	}
}

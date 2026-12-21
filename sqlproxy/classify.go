// Package sqlproxy enforces a service's SQL rule at the PostgreSQL protocol:
// which groups of statements pass, and how much a statement and a
// connection may return.
//
// Statements are read by PostgreSQL's own parser (libpg_query, compiled to
// WebAssembly), never by pattern matching, and classified over the whole
// tree: a DELETE inside a WITH of a SELECT is a write. What the parser does
// not accept is refused. It is a separate Go module so that the parser stays
// out of the main module.
package sqlproxy

import (
	"fmt"
	"sort"
	"strings"

	pgq "github.com/pganalyze/pg_query_go/v6"
	parser "github.com/wasilibs/go-pgquery"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Groups of statements.
const (
	Read  = "read"
	Write = "write"
	DDL   = "ddl"
	Admin = "admin"
)

// Reason codes of a refusal.
const (
	ReasonGroup      = "sql_group_not_allowed"
	ReasonSyntax     = "sql_not_parsed"
	ReasonFunction   = "sql_function_not_allowed"
	ReasonSetting    = "sql_setting_not_allowed"
	ReasonForbidden  = "sql_statement_forbidden"
	ReasonRows       = "sql_rows_exceeded"
	ReasonConnection = "sql_connection_volume_exceeded"
	ReasonProtocol   = "sql_protocol_refused"
	ReasonPolicy     = "sql_policy_changed"
	ReasonNoRule     = "sql_no_rule"
)

// Refusal says why a statement does not pass.
type Refusal struct {
	Code   string
	Detail string
}

func (r *Refusal) Error() string { return r.Code + ": " + r.Detail }

func refuse(code, format string, a ...any) *Refusal {
	return &Refusal{Code: code, Detail: fmt.Sprintf(format, a...)}
}

// session statements carry no data of their own; what matters in them
// (settings, transaction modes, the statement of a PREPARE) is checked
// separately.
var groupOf = map[string]string{
	"SelectStmt": Read, "VariableShowStmt": Read, "ExplainStmt": Read,
	"DeclareCursorStmt": Read, "FetchStmt": Read, "ClosePortalStmt": Read,
	"TransactionStmt": "", "VariableSetStmt": "", "PrepareStmt": "", "ExecuteStmt": "", "DeallocateStmt": "", "DiscardStmt": "", "ConstraintsSetStmt": "",
	"RawStmt": "", "SetOperationStmt": Read, "ReturnStmt": "",
	"InsertStmt": Write, "UpdateStmt": Write, "DeleteStmt": Write, "MergeStmt": Write,
	"CreateStmt": DDL, "CreateTableAsStmt": DDL, "ViewStmt": DDL, "IndexStmt": DDL, "AlterTableStmt": DDL, "DropStmt": DDL, "TruncateStmt": DDL,
	"RenameStmt": DDL, "CommentStmt": DDL, "CreateSchemaStmt": DDL, "CreateSeqStmt": DDL, "AlterSeqStmt": DDL, "CreateEnumStmt": DDL, "AlterEnumStmt": DDL,
	"CompositeTypeStmt": DDL, "CreateRangeStmt": DDL, "CreateDomainStmt": DDL, "AlterDomainStmt": DDL, "RefreshMatViewStmt": DDL, "CreateStatsStmt": DDL,
	"AlterStatsStmt": DDL, "AlterObjectSchemaStmt": DDL, "ReindexStmt": DDL, "ReplicaIdentityStmt": DDL,
	// Everything else - roles, grants, functions, triggers, extensions,
	// DO, CALL, LOCK, VACUUM, LISTEN, ... - is admin.
}

// never passes, whatever the rule: they reach the server's files, processes
// or configuration.
var forbidden = map[string]bool{"AlterSystemStmt": true, "LoadStmt": true}

// Settings a client may change: none of them changes what a statement may
// do, how it is read, or how long it may run.
var settings = map[string]bool{
	"application_name": true, "client_encoding": true, "datestyle": true, "timezone": true, "intervalstyle": true, "extra_float_digits": true,
	"bytea_output": true, "search_path": true, "lock_timeout": true, "client_min_messages": true, "xmloption": true,
}

// SettingAllowed checks a setting made at start or with SET.
func SettingAllowed(name, value string) bool {
	name = strings.ToLower(name)
	if name == "client_encoding" {
		v := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(value))
		// In other encodings a quote can hide inside a character, and the
		// parser here and the server would read different statements.
		return v == "utf8" || v == "unicode"
	}
	return settings[name]
}

// Functions of the pg_ family that only describe the database. The others
// read files, signal processes, change settings or run SQL given as text.
var describing = map[string]bool{
	"pg_typeof": true, "pg_encoding_to_char": true, "pg_char_to_encoding": true, "pg_size_pretty": true, "pg_size_bytes": true, "pg_total_relation_size": true,
	"pg_relation_size": true, "pg_table_size": true, "pg_indexes_size": true, "pg_database_size": true, "pg_backend_pid": true, "pg_is_in_recovery": true,
	"pg_postmaster_start_time": true, "pg_column_size": true, "pg_relation_is_publishable": true, "pg_my_temp_schema": true, "pg_is_other_temp_schema": true,
	"pg_index_column_has_property": true, "pg_index_has_property": true, "pg_indexam_has_property": true, "pg_tablespace_location": true, "pg_client_encoding": true,
}

var runsText = map[string]bool{
	"set_config": true, "ts_stat": true, "ts_rewrite": true, "xpath_table": true, "connectby": true, "crosstab": true, "crosstabn": true, "crosstab2": true, "crosstab3": true, "crosstab4": true,
	"query_to_xml": true, "query_to_xmlschema": true, "query_to_xml_and_xmlschema": true, "cursor_to_xml": true, "cursor_to_xmlschema": true,
	"schema_to_xml": true, "schema_to_xmlschema": true, "schema_to_xml_and_xmlschema": true, "database_to_xml": true, "database_to_xmlschema": true, "database_to_xml_and_xmlschema": true,
}

func functionAllowed(name string) bool {
	switch {
	case runsText[name], strings.HasPrefix(name, "lo_"), strings.HasPrefix(name, "dblink"), strings.HasPrefix(name, "postgres_fdw_"):
		return false
	case !strings.HasPrefix(name, "pg_"), describing[name]:
		return true
	}
	return strings.HasPrefix(name, "pg_get_") || strings.HasSuffix(name, "_is_visible")
}

// Allowed is the set of groups of a rule.
type Allowed map[string]bool

// NewAllowed builds the set.
func NewAllowed(groups []string) Allowed {
	a := Allowed{}
	for _, g := range groups {
		a[g] = true
	}
	return a
}

// ReadOnly reports whether the rule allows nothing that changes data.
func (a Allowed) ReadOnly() bool { return !a[Write] && !a[DDL] && !a[Admin] }

// Check parses text (one or more statements) and returns the groups it
// needs, or why it does not pass.
func Check(text string, allowed Allowed) ([]string, *Refusal) {
	tree, err := parser.Parse(text)
	if err != nil {
		return nil, refuse(ReasonSyntax, "%v", err)
	}
	c := &checker{allowed: allowed, needs: map[string]bool{}}
	c.message(tree.ProtoReflect())
	if c.refusal != nil {
		return nil, c.refusal
	}
	groups := make([]string, 0, len(c.needs))
	for g := range c.needs {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	for _, g := range groups {
		if !allowed[g] {
			return groups, refuse(ReasonGroup, "%s statements are not allowed here", g)
		}
	}
	return groups, nil
}

type checker struct {
	allowed Allowed
	needs   map[string]bool
	refusal *Refusal
}

func (c *checker) fail(r *Refusal) {
	if c.refusal == nil {
		c.refusal = r
	}
}

func (c *checker) message(m protoreflect.Message) {
	name := string(m.Descriptor().Name())
	if forbidden[name] {
		c.fail(refuse(ReasonForbidden, "%s", strings.TrimSuffix(name, "Stmt")))
	}
	if strings.HasSuffix(name, "Stmt") {
		g, known := groupOf[name]
		if !known {
			g = Admin
		}
		switch n := m.Interface().(type) {
		case *pgq.CopyStmt:
			g = Read
			if n.GetIsFrom() {
				g = Write
			}
			if n.GetIsProgram() || n.GetFilename() != "" {
				c.fail(refuse(ReasonForbidden, "COPY with a file or a program of the database server"))
			}
		case *pgq.VariableSetStmt:
			c.set(n)
		case *pgq.TransactionStmt:
			c.modes(n.GetOptions())
			switch n.GetKind() {
			case pgq.TransactionStmtKind_TRANS_STMT_PREPARE, pgq.TransactionStmtKind_TRANS_STMT_COMMIT_PREPARED, pgq.TransactionStmtKind_TRANS_STMT_ROLLBACK_PREPARED:
				g = Admin
			}
		case *pgq.DiscardStmt:
			// DISCARD ALL would also drop the limits the proxy set.
			if n.GetTarget() == pgq.DiscardMode_DISCARD_ALL {
				c.fail(refuse(ReasonSetting, "DISCARD ALL would reset the session limits"))
			}
		}
		if g != "" {
			c.needs[g] = true
		}
	}
	switch n := m.Interface().(type) {
	case *pgq.IntoClause: // SELECT ... INTO creates a table
		if n != nil && n.GetRel() != nil {
			c.needs[DDL] = true
		}
	case *pgq.FuncCall:
		parts := n.GetFuncname()
		if len(parts) > 0 {
			fn := strings.ToLower(parts[len(parts)-1].GetString_().GetSval())
			if !functionAllowed(fn) && !c.allowed[Admin] {
				c.fail(refuse(ReasonFunction, "%s", fn))
			}
		}
	}
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Message() == nil {
			return true
		}
		switch {
		case fd.IsList():
			l := v.List()
			for i := 0; i < l.Len(); i++ {
				c.message(l.Get(i).Message())
			}
		case !fd.IsMap():
			c.message(v.Message())
		}
		return true
	})
}

func (c *checker) set(n *pgq.VariableSetStmt) {
	name := strings.ToLower(n.GetName())
	switch n.GetKind() {
	case pgq.VariableSetKind_VAR_RESET_ALL:
		c.fail(refuse(ReasonSetting, "RESET ALL would reset the session limits"))
	case pgq.VariableSetKind_VAR_SET_MULTI:
		// SET TRANSACTION, SET SESSION CHARACTERISTICS
		if name == "transaction snapshot" {
			return
		}
		c.modes(n.GetArgs())
	case pgq.VariableSetKind_VAR_SET_VALUE:
		value := ""
		if a := n.GetArgs(); len(a) == 1 {
			value = a[0].GetAConst().GetSval().GetSval()
		}
		if !SettingAllowed(name, value) && !(c.allowed[Admin] && !guarded[name]) {
			c.fail(refuse(ReasonSetting, "%s", name))
		}
	default: // RESET x, SET x TO DEFAULT, SET x FROM CURRENT
		if name == "client_encoding" || !settings[name] && !(c.allowed[Admin] && !guarded[name]) {
			c.fail(refuse(ReasonSetting, "%s", name))
		}
	}
}

// guarded settings hold what the proxy relies on, also for admin.
var guarded = map[string]bool{
	"client_encoding": true, "standard_conforming_strings": true, "backslash_quote": true, "statement_timeout": true, "transaction_timeout": true,
	"default_transaction_read_only": true, "transaction_read_only": true,
}

// modes refuses READ WRITE where the rule only reads.
func (c *checker) modes(opts []*pgq.Node) {
	for _, o := range opts {
		d := o.GetDefElem()
		if d.GetDefname() != "transaction_read_only" || !c.allowed.ReadOnly() {
			continue
		}
		if v := d.GetArg().GetAConst(); v == nil || v.GetIval().GetIval() == 0 {
			c.fail(refuse(ReasonSetting, "the session is read only"))
		}
	}
}

// Fingerprint identifies the shape of a statement without its values, for
// the audit trail.
func Fingerprint(text string) string {
	f, err := parser.Fingerprint(text)
	if err != nil {
		return ""
	}
	return f
}

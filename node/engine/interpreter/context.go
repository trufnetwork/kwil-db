package interpreter

import (
	"encoding/hex"
	"fmt"
	"strings"
	"sync"

	"github.com/decred/dcrd/container/lru"
	"github.com/trufnetwork/kwil-db/common"
	"github.com/trufnetwork/kwil-db/core/crypto"
	coreauth "github.com/trufnetwork/kwil-db/core/crypto/auth"
	"github.com/trufnetwork/kwil-db/core/types"
	"github.com/trufnetwork/kwil-db/extensions/precompiles"
	"github.com/trufnetwork/kwil-db/node/engine"
	"github.com/trufnetwork/kwil-db/node/engine/parse"
	pggenerate "github.com/trufnetwork/kwil-db/node/engine/pg_generate"
	"github.com/trufnetwork/kwil-db/node/engine/planner/logical"
	"github.com/trufnetwork/kwil-db/node/types/sql"
)

// leaderCompactIDForAuth converts the proposer public key into the same "CompactID"
// byte shape that the current tx's authenticator uses for tx.Sender.
func leaderCompactIDForAuth(proposer crypto.PublicKey, authType string) ([]byte, error) {
	if proposer == nil {
		return nil, nil
	}
	switch strings.ToLower(authType) {
	case coreauth.Ed25519Auth:
		// tx signer is an ed25519 pubkey (32B) → proposer must be ed25519
		if proposer.Type() != crypto.KeyTypeEd25519 {
			// cannot represent leader in this scheme
			return nil, nil
		}
		return proposer.Bytes(), nil
	case coreauth.Secp256k1Auth:
		// tx signer is a compressed secp256k1 pubkey (33B)
		if proposer.Type() != crypto.KeyTypeSecp256k1 {
			return nil, nil
		}
		return proposer.Bytes(), nil // compressed
	case coreauth.EthPersonalSignAuth:
		// tx signer is a 20B Ethereum address derived from secp256k1 pubkey
		if proposer.Type() != crypto.KeyTypeSecp256k1 {
			return nil, nil
		}
		// Reconstruct concrete secp256k1 public key from compressed bytes
		pubKey, err := crypto.UnmarshalPublicKey(proposer.Bytes(), crypto.KeyTypeSecp256k1)
		if err != nil {
			return nil, err
		}
		secpPub, ok := pubKey.(*crypto.Secp256k1PublicKey)
		if !ok {
			return nil, nil
		}
		// Use the same derivation as the Eth authenticator: Keccak(uncompressed pubkey)[12:]
		return crypto.EthereumAddressFromPubKey(secpPub), nil
	default:
		return nil, fmt.Errorf("unsupported authenticator: %s", authType)
	}
}

// executionContext is the context of the entire execution.
type executionContext struct {
	// engineCtx is the transaction context.
	engineCtx *common.EngineContext
	// scope is the current scope.
	scope *scopeContext
	// canMutateState is true if the execution is capable of mutating state.
	// If true, it must also be deterministic.
	canMutateState bool
	// db is the database to execute against.
	db sql.DB
	// interpreter is the interpreter that created this execution context.
	interpreter *baseInterpreter
	// logs are the logs that have been generated.
	// it is a pointer to a slice to allow for child scopes to allocate
	// space for more logs on the parent.
	logs *[]string
	// queryActive is true if a query is currently active.
	// This is used to prevent nested queries, which can cause
	// a deadlock or unexpected behavior.
	queryActive bool
	// queryDepth tracks the nesting level of queries.
	// 0 = no query active, 1 = top-level query, 2+ = nested queries
	queryDepth int
	// savepointCounter generates unique savepoint names for nested queries.
	savepointCounter int
	// inAction is true if the execution is currently in an action.
	inAction bool
	// checkNestedCalls is true if the calls that precompile methods make through
	// their engine must be ones those methods may make. It is decided by the
	// top-level call and passed on to every nested call.
	checkNestedCalls bool
	// callingMethod is the precompile method whose engine made this call, when
	// checkNestedCalls is set. canExecute checks the called action against it.
	callingMethod *callingMethod
}

// subscope creates a new subscope execution context.
// A subscope allows for a new context to exist without
// modifying the original. Unlike a child, a subscope does not
// inherit the parent's variables.
// It is used for when an action calls another action / extension method.
func (e *executionContext) subscope(namespace string) *executionContext {
	return &executionContext{
		engineCtx:        e.engineCtx,
		scope:            newScope(namespace),
		canMutateState:   e.canMutateState,
		db:               e.db,
		interpreter:      e.interpreter,
		logs:             e.logs,
		inAction:         true,
		checkNestedCalls: e.checkNestedCalls,
	}
}

// checkPrivilege checks that the current user has a privilege,
// and returns an error if they do not.
func (e *executionContext) checkPrivilege(priv privilege) error {
	if e.engineCtx.OverrideAuthz {
		return nil
	}

	if e.inAction {
		return nil
	}

	if !e.interpreter.accessController.HasPrivilege(e.engineCtx.TxContext.Caller, &e.scope.namespace, priv) {
		return fmt.Errorf(`%w %s on namespace "%s"`, engine.ErrDoesNotHavePrivilege, priv, e.scope.namespace)
	}

	return nil
}

// isOwner checks if the current user is the owner of the namespace.
func (e *executionContext) isOwner() bool {
	return e.interpreter.accessController.IsOwner(e.engineCtx.TxContext.Caller)
}

// getNamespace gets the specified namespace.
// If the namespace does not exist, it will return an error.
// If the namespace is empty, it will return the current namespace.
func (e *executionContext) getNamespace(namespace string) (*namespace, error) {
	if namespace == "" {
		namespace = e.scope.namespace
	}

	ns, ok := e.interpreter.namespaces[namespace]
	if !ok {
		return nil, fmt.Errorf(`%w: "%s"`, engine.ErrNamespaceNotFound, namespace)
	}

	return ns, nil
}

// getTable gets a table from the interpreter.
// It can optionally be given a namespace to search in.
// If the namespace is empty, it will search the current namespace.
func (e *executionContext) getTable(namespace, tableName string) (*engine.Table, error) {
	ns, err := e.getNamespace(namespace)
	if err != nil {
		return nil, err
	}

	table, ok := ns.tables[tableName]
	if !ok {
		return nil, fmt.Errorf(`%w: table "%s" not found in namespace "%s"`, engine.ErrUnknownTable, tableName, namespace)
	}

	return table, nil
}

// checkNamespaceMutatbility checks if the current namespace is mutable.
// It allows extensions to be overridden, but not the main namespace.
// It does not check for drops; these should be handled separately.
// These rules are not handled in the accessController because they are always
// enforced, regardless of the roles and privileges of the caller.
func (e *executionContext) checkNamespaceMutatbility() error {
	if e.scope.namespace == engine.InfoNamespace {
		return engine.ErrCannotMutateInfoNamespace
	}

	ns2, err := e.getNamespace(e.scope.namespace)
	if err != nil {
		return err
	}

	if ns2.namespaceType == namespaceTypeExtension && !e.engineCtx.OverrideAuthz {
		return fmt.Errorf(`%w: "%s"`, engine.ErrCannotMutateExtension, e.scope.namespace)
	}

	return nil
}

// getVariableType gets the type of a variable.
// If the variable does not exist, it will return an error.
func (e *executionContext) getVariableType(name string) (*types.DataType, error) {
	val, err := e.getVariable(name)
	if err != nil {
		return nil, err
	}

	// if it is a record, then return nil
	if _, ok := val.(*recordValue); ok {
		return nil, engine.ErrUnknownVariable
	}

	return val.Type(), nil
}

// query executes a query.
// It will parse the SQL, create a logical plan, and execute the query.
// Now supports nested queries using PostgreSQL savepoints and row buffering.
func (e *executionContext) query(sql string, fn func(*row) error) error {
	if e.queryActive {
		// Instead of erroring, execute as nested query with savepoint
		return e.nestedQuery(sql, fn)
	}

	e.queryActive = true
	e.queryDepth = 1
	defer func() {
		e.queryActive = false
		e.queryDepth = 0
	}()

	generatedSQL, analyzed, args, err := e.prepareQuery(sql)
	if err != nil {
		return err
	}

	// get the scan values as well:
	var scanValues []any
	for _, field := range analyzed.Plan.Relation().Fields {
		scalar, err := field.Scalar()
		if err != nil {
			return err
		}

		zVal, err := newZeroValue(scalar)
		if err != nil {
			return err
		}

		scanValues = append(scanValues, zVal)
	}

	cols := make([]string, len(analyzed.Plan.Relation().Fields))
	for i, field := range analyzed.Plan.Relation().Fields {
		cols[i] = field.Name
	}

	// Buffer all rows FIRST, then iterate
	// This frees the connection for nested queries
	// NOTE: This changes memory characteristics - all rows are loaded into memory.
	// For very large result sets, this could be memory-intensive. Future optimization
	// could add streaming/limit strategies if needed.
	var bufferedRows []*row
	err = query(e.engineCtx.TxContext.Ctx, e.db, generatedSQL, scanValues, func() error {
		if len(scanValues) != len(cols) {
			return fmt.Errorf("node bug: scan values and columns are not the same length")
		}

		vals, err := fromScanValues(scanValues)
		if err != nil {
			return err
		}

		// Make a DEEP copy of values since scanValues will be reused by pgx
		// We need to create new Value objects, not just copy references
		valsCopy := make([]Value, len(vals))
		for i, v := range vals {
			// Create a new Value based on the raw value and type
			copied, err := copyValue(v)
			if err != nil {
				return fmt.Errorf("failed to copy value: %w", err)
			}
			valsCopy[i] = copied
		}

		bufferedRows = append(bufferedRows, &row{
			columns: cols,
			Values:  valsCopy,
		})
		return nil
	}, args)

	if err != nil {
		return err
	}

	// Connection is now free! Iterate through buffered rows
	// Nested queries can now execute without "conn busy" error
	for _, r := range bufferedRows {
		if err := fn(r); err != nil {
			return err
		}
	}

	return nil
}

// nestedQuery executes a query while another query is active, using PostgreSQL savepoints.
// This allows function calls inside FOR loops since the parent query's rows are already buffered.
func (e *executionContext) nestedQuery(sql string, fn func(*row) error) error {
	// Increment query depth
	e.queryDepth++
	defer func() { e.queryDepth-- }()

	// Create a unique savepoint name
	e.savepointCounter++
	savepointName := fmt.Sprintf("nested_query_%d", e.savepointCounter)

	// Create savepoint for isolation
	_, err := e.db.Execute(e.engineCtx.TxContext.Ctx, fmt.Sprintf("SAVEPOINT %s", savepointName))
	if err != nil {
		return fmt.Errorf("failed to create savepoint: %w", err)
	}

	// Ensure we release or rollback the savepoint
	var queryErr error
	defer func() {
		if queryErr != nil {
			// Rollback savepoint on error
			// Note: Errors from ROLLBACK are intentionally ignored as they would mask
			// the original queryErr. In pathological cases (connection loss), the
			// entire transaction will be rolled back by the database anyway.
			e.db.Execute(e.engineCtx.TxContext.Ctx, fmt.Sprintf("ROLLBACK TO SAVEPOINT %s", savepointName))
		}
		// Always release savepoint (even after rollback)
		// Errors from RELEASE are also ignored for the same reason - the original
		// error is more important for debugging.
		e.db.Execute(e.engineCtx.TxContext.Ctx, fmt.Sprintf("RELEASE SAVEPOINT %s", savepointName))
	}()

	// Prepare the nested query
	generatedSQL, analyzed, args, queryErr := e.prepareQuery(sql)
	if queryErr != nil {
		return queryErr
	}

	// Get scan values
	var scanValues []any
	for _, field := range analyzed.Plan.Relation().Fields {
		scalar, err := field.Scalar()
		if err != nil {
			queryErr = err
			return queryErr
		}

		zVal, err := newZeroValue(scalar)
		if err != nil {
			queryErr = err
			return queryErr
		}

		scanValues = append(scanValues, zVal)
	}

	cols := make([]string, len(analyzed.Plan.Relation().Fields))
	for i, field := range analyzed.Plan.Relation().Fields {
		cols[i] = field.Name
	}

	// Buffer all rows from the nested query as well
	var bufferedRows []*row
	queryErr = query(e.engineCtx.TxContext.Ctx, e.db, generatedSQL, scanValues, func() error {
		if len(scanValues) != len(cols) {
			return fmt.Errorf("node bug: scan values and columns are not the same length")
		}

		vals, err := fromScanValues(scanValues)
		if err != nil {
			return err
		}

		// Make a DEEP copy of values since scanValues will be reused by pgx
		// We need to create new Value objects, not just copy references
		valsCopy := make([]Value, len(vals))
		for i, v := range vals {
			// Create a new Value based on the raw value and type
			copied, err := copyValue(v)
			if err != nil {
				return fmt.Errorf("failed to copy value: %w", err)
			}
			valsCopy[i] = copied
		}

		bufferedRows = append(bufferedRows, &row{
			columns: cols,
			Values:  valsCopy,
		})
		return nil
	}, args)

	if queryErr != nil {
		return queryErr
	}

	// Iterate through buffered rows
	for _, r := range bufferedRows {
		if err := fn(r); err != nil {
			queryErr = err
			return queryErr
		}
	}

	return nil
}

func fromScanValues(scanVals []any) ([]Value, error) {
	scanValues := make([]Value, len(scanVals))
	for i, val := range scanVals {
		var ok bool
		scanValues[i], ok = val.(Value)
		if !ok {
			return nil, fmt.Errorf("node bug: scan Value is not a Value")
		}
	}
	return scanValues, nil
}

// copyValue creates a deep copy of a Value by reconstructing it from its raw value
// This is necessary because pgx reuses scan buffers, so we need new Value objects
func copyValue(v Value) (Value, error) {
	if v.Null() {
		return makeNull(v.Type())
	}

	raw := v.RawValue()
	typ := v.Type()

	// Handle different types
	if !typ.IsArray {
		switch typ.Name {
		case "int", "int8":
			return makeInt8(raw.(int64)), nil
		case "text":
			return makeText(raw.(string)), nil
		case "bool":
			return makeBool(raw.(bool)), nil
		case "blob", "bytea":
			// Make a copy of the byte slice
			orig := raw.([]byte)
			copied := make([]byte, len(orig))
			copy(copied, orig)
			return makeBlob(copied), nil
		case "uuid":
			return makeUUID(raw.(*types.UUID)), nil
		case "decimal", "numeric":
			return makeDecimal(raw.(*types.Decimal)), nil
		default:
			return nil, fmt.Errorf("unsupported type for copying: %s", typ.Name)
		}
	}

	// Handle arrays by converting based on the specific array type
	// For arrays, we need to get the base element type to create proper nulls
	baseType := typ.Copy()
	baseType.IsArray = false

	var copiedSlice []scalarValue

	switch typ.Name {
	case "text":
		textSlice, ok := raw.([]*string)
		if !ok {
			return nil, fmt.Errorf("text array raw value is not []*string: %T", raw)
		}
		copiedSlice = make([]scalarValue, len(textSlice))
		for i, elem := range textSlice {
			if elem == nil {
				nullVal, err := makeNull(baseType)
				if err != nil {
					return nil, fmt.Errorf("failed to create null text: %w", err)
				}
				scalarNull, ok := nullVal.(scalarValue)
				if !ok {
					return nil, fmt.Errorf("null value is not scalar")
				}
				copiedSlice[i] = scalarNull
			} else {
				copiedSlice[i] = makeText(*elem)
			}
		}

	case "int", "int8":
		intSlice, ok := raw.([]*int64)
		if !ok {
			return nil, fmt.Errorf("int array raw value is not []*int64: %T", raw)
		}
		copiedSlice = make([]scalarValue, len(intSlice))
		for i, elem := range intSlice {
			if elem == nil {
				nullVal, err := makeNull(baseType)
				if err != nil {
					return nil, fmt.Errorf("failed to create null int: %w", err)
				}
				scalarNull, ok := nullVal.(scalarValue)
				if !ok {
					return nil, fmt.Errorf("null value is not scalar")
				}
				copiedSlice[i] = scalarNull
			} else {
				copiedSlice[i] = makeInt8(*elem)
			}
		}

	case "bool":
		boolSlice, ok := raw.([]*bool)
		if !ok {
			return nil, fmt.Errorf("bool array raw value is not []*bool: %T", raw)
		}
		copiedSlice = make([]scalarValue, len(boolSlice))
		for i, elem := range boolSlice {
			if elem == nil {
				nullVal, err := makeNull(baseType)
				if err != nil {
					return nil, fmt.Errorf("failed to create null bool: %w", err)
				}
				scalarNull, ok := nullVal.(scalarValue)
				if !ok {
					return nil, fmt.Errorf("null value is not scalar")
				}
				copiedSlice[i] = scalarNull
			} else {
				copiedSlice[i] = makeBool(*elem)
			}
		}

	case "blob", "bytea":
		blobSlice, ok := raw.([][]byte)
		if !ok {
			return nil, fmt.Errorf("blob/bytea array raw value is not [][]byte: %T", raw)
		}
		copiedSlice = make([]scalarValue, len(blobSlice))
		for i, elem := range blobSlice {
			if elem == nil {
				nullVal, err := makeNull(baseType)
				if err != nil {
					return nil, fmt.Errorf("failed to create null blob: %w", err)
				}
				scalarNull, ok := nullVal.(scalarValue)
				if !ok {
					return nil, fmt.Errorf("null value is not scalar")
				}
				copiedSlice[i] = scalarNull
			} else {
				copied := make([]byte, len(elem))
				copy(copied, elem)
				copiedSlice[i] = makeBlob(copied)
			}
		}

	case "uuid":
		uuidSlice, ok := raw.([]*types.UUID)
		if !ok {
			return nil, fmt.Errorf("uuid array raw value is not []*types.UUID: %T", raw)
		}
		copiedSlice = make([]scalarValue, len(uuidSlice))
		for i, elem := range uuidSlice {
			if elem == nil {
				nullVal, err := makeNull(baseType)
				if err != nil {
					return nil, fmt.Errorf("failed to create null uuid: %w", err)
				}
				scalarNull, ok := nullVal.(scalarValue)
				if !ok {
					return nil, fmt.Errorf("null value is not scalar")
				}
				copiedSlice[i] = scalarNull
			} else {
				copiedSlice[i] = makeUUID(elem)
			}
		}

	case "decimal", "numeric":
		decSlice, ok := raw.([]*types.Decimal)
		if !ok {
			return nil, fmt.Errorf("decimal/numeric array raw value is not []*types.Decimal: %T", raw)
		}
		copiedSlice = make([]scalarValue, len(decSlice))
		for i, elem := range decSlice {
			if elem == nil {
				nullVal, err := makeNull(baseType)
				if err != nil {
					return nil, fmt.Errorf("failed to create null decimal: %w", err)
				}
				scalarNull, ok := nullVal.(scalarValue)
				if !ok {
					return nil, fmt.Errorf("null value is not scalar")
				}
				copiedSlice[i] = scalarNull
			} else {
				copiedSlice[i] = makeDecimal(elem)
			}
		}

	default:
		return nil, fmt.Errorf("unsupported array type for copying: %s", typ.Name)
	}

	arrVal, err := makeArray(copiedSlice, typ)
	if err != nil {
		return nil, fmt.Errorf("failed to create array: %w", err)
	}
	return arrVal, nil
}

// getValues gets values of the names
func (e *executionContext) getValues(names []string) ([]Value, error) {
	values := make([]Value, len(names))
	for i, name := range names {
		val, err := e.getVariable(name)
		if err != nil {
			return nil, err
		}
		values[i] = val
	}
	return values, nil
}

// prepareQuery prepares a query for execution.
// It will check the cache for a prepared statement, and if it does not exist,
// it will parse the SQL, create a logical plan, and cache the statement.
//
// A context that uses the legacy SQL generator (see legacySQL) runs the
// statement exactly as releases before the generator upgrade did (see
// prepareLegacy). Every other context runs the statement prepared for the way
// it runs it: with default ordering if it may change state, and generated by
// pggenerate.GenerateSQL. Each of those forms is cached under its own key, so
// a statement prepared for a read-only call is never run in a context that
// may change state.
func (e *executionContext) prepareQuery(sql string) (pgSql string, plan *logical.AnalyzedPlan, args []Value, err error) {
	if e.interpreter.readOnly {
		return e.prepareSnapshotQuery(sql)
	}

	legacy, legacyErr := e.prepareLegacy(sql)
	if e.legacySQL() {
		if legacyErr != nil {
			return "", nil, nil, legacyErr
		}
		return e.bind(legacy)
	}

	key := preparedKey{
		namespace:      e.scope.namespace,
		sql:            sql,
		canMutateState: e.canMutateState,
	}

	cached, ok := statementCache.get(key)
	if !ok {
		cached, err = e.newPreparedStatement(sql, false)
		if err != nil {
			return "", nil, nil, err
		}
		statementCache.set(key, cached)
	}

	return e.bind(cached)
}

// prepareSnapshotQuery prepares a query for a call on a read-only snapshot
// (see readOnlyCopy). Every context on a snapshot is read-only, so it does
// what prepareQuery does for a read-only context: it prepares the statement
// for the legacy cache, ignoring the result, and runs the read-only form. It
// reads and writes the shared statement cache only while useStatementCache
// allows it. Otherwise it prepares the read-only form without reading or
// writing the cache, and leaves the legacy cache alone.
func (e *executionContext) prepareSnapshotQuery(sql string) (string, *logical.AnalyzedPlan, []Value, error) {
	var stmt *preparedStatement
	var err error
	used := e.interpreter.useStatementCache(func() {
		_, _ = e.prepareLegacy(sql)

		key := preparedKey{
			namespace:      e.scope.namespace,
			sql:            sql,
			canMutateState: e.canMutateState,
		}

		cached, ok := statementCache.get(key)
		if !ok {
			cached, err = e.newPreparedStatement(sql, false)
			if err != nil {
				return
			}
			statementCache.set(key, cached)
		}
		stmt = cached
	})
	if !used {
		stmt, err = e.newPreparedStatement(sql, false)
	}
	if err != nil {
		return "", nil, nil, err
	}

	return e.bind(stmt)
}

// prepareLegacy returns the statement that releases before the SQL generator
// upgrade ran in a context that may change state. Those releases cached one
// plan per statement, made with default ordering only if the context that
// first prepared it could change state, and ran that plan in every context
// until the statement left the cache. So a statement first prepared by a
// read-only call ran without default ordering in the blocks that followed.
// Every context goes through this cache, read-only calls included, in the
// same way, so that for the same statements prepared in the same order it
// holds what those releases held, and a block below the upgrade height runs
// what it ran there. Its SQL is generated by pggenerate.GenerateLegacySQL.
func (e *executionContext) prepareLegacy(sql string) (*preparedStatement, error) {
	cached, ok := statementCache.getLegacy(e.scope.namespace, sql)
	if ok {
		return cached, nil
	}

	cached, err := e.newPreparedStatement(sql, true)
	if err != nil {
		return nil, err
	}
	statementCache.setLegacy(e.scope.namespace, sql, cached)
	return cached, nil
}

// bind returns the SQL and plan of a prepared statement with the values of
// its parameters.
func (e *executionContext) bind(stmt *preparedStatement) (string, *logical.AnalyzedPlan, []Value, error) {
	values, err := e.getValues(stmt.params)
	if err != nil {
		return "", nil, nil, err
	}

	return stmt.sql, stmt.plan, values, nil
}

// newPreparedStatement parses, plans and generates a statement.
func (e *executionContext) newPreparedStatement(sql string, legacy bool) (*preparedStatement, error) {
	ast, err := getAST(sql)
	if err != nil {
		return nil, err
	}

	// if this context may change state, the statement must be
	// deterministic, which the default ordering applied by the planner
	// ensures
	analyzed, err := makePlan(e, ast)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", engine.ErrQueryPlanner, err)
	}

	generatedSQL, params, err := e.generateSQL(ast, legacy)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", engine.ErrPGGen, err)
	}

	return &preparedStatement{
		plan:   analyzed,
		sql:    generatedSQL,
		params: params,
	}, nil
}

// legacySQL reports whether this context generates SQL with the legacy
// generator (pggenerate.GenerateLegacySQL). A read-only statement never does.
// A statement that may change state does when it runs in a block below the
// generator upgrade height of the block's chain, and when it runs outside a
// block, so that every block replays with the SQL it was executed with.
func (e *executionContext) legacySQL() bool {
	if !e.canMutateState {
		return false
	}

	ctx := e.engineCtx
	if ctx == nil || ctx.InvalidTxCtx || ctx.TxContext == nil {
		return true
	}
	block := ctx.TxContext.BlockContext
	if block == nil || block.ChainContext == nil {
		return true
	}

	return pggenerate.LegacyAt(block.ChainContext.ChainID, block.Height)
}

// generateSQL generates the Postgres SQL for a statement, with the legacy
// generator if legacy is true.
func (e *executionContext) generateSQL(ast parse.Node, legacy bool) (string, []string, error) {
	if legacy {
		return pggenerate.GenerateLegacySQL(ast, e.scope.namespace, e.getVariableType)
	}
	return pggenerate.GenerateSQL(ast, e.scope.namespace, e.getVariableType)
}

// getAST gets the AST of a SQL statement.
func getAST(sql string) (*parse.SQLStatement, error) {
	res, err := parse.Parse(sql)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid query '%s': %w", engine.ErrParse, sql, err)
	}

	if len(res) != 1 {
		// this is an node bug b/c `query` is only called with a single statement
		// from the interpreter
		return nil, fmt.Errorf("node bug: expected exactly 1 statement, got %d", len(res))
	}

	sqlStmt, ok := res[0].(*parse.SQLStatement)
	if !ok {
		return nil, fmt.Errorf("node bug: expected *parse.SQLStatement, got %T", res[0])
	}

	return sqlStmt, nil
}

// makePlan creates a logical plan from a SQL statement.
func makePlan(e *executionContext, ast *parse.SQLStatement) (*logical.AnalyzedPlan, error) {
	return logical.CreateLogicalPlan(
		ast,
		e.getTable,
		e.getVariableType,
		func(objName string) (obj map[string]*types.DataType, err error) {
			val, err := e.getVariable(objName)
			if err != nil {
				return nil, err
			}

			if rec, ok := val.(*recordValue); ok {
				dt := make(map[string]*types.DataType)
				for _, field := range rec.Order {
					dt[field] = rec.Fields[field].Type()
				}

				return dt, nil
			}

			return nil, engine.ErrUnknownVariable
		},
		func(fnName string) bool {
			ns, err := e.getNamespace("")
			if err != nil {
				// should never happen, as it is getting the current namespace
				panic(err)
			}

			executable, ok := ns.availableFunctions[fnName]
			if !ok {
				return false
			}
			return executable.Type == executableTypeAction || executable.Type == executableTypePrecompile
		},
		e.canMutateState,
		e.scope.namespace,
	)
}

// preparedStatement is a SQL statement that has been parsed, planned
// against a schema (a set of tables with some actions), and generated as
// Postgres SQL. The planner rewrites the AST to make a statement that may
// change state deterministic, so a statement has one form for each way it is
// run; see preparedKey and prepareLegacy.
type preparedStatement struct {
	plan   *logical.AnalyzedPlan
	sql    string
	params []string
}

// preparedKey identifies a form of a prepared statement generated by
// pggenerate.GenerateSQL.
type preparedKey struct {
	namespace string
	sql       string
	// canMutateState is true for the form that may change state,
	// which is planned with default ordering.
	canMutateState bool
}

// statementCache caches parsed statements.
// It is reloaded when schema changes are made to the namespace
type preparedStatements struct {
	cache *lru.Map[preparedKey, *preparedStatement]
	// legacy holds the statements of prepareLegacy, keyed by namespace and
	// statement and limited to 1000, like the cache of the releases before
	// the SQL generator upgrade.
	legacy *lru.Map[[2]string, *preparedStatement]

	// mu guards gen.
	mu sync.Mutex
	// gen is the generation of the cache. It goes up each time the cache is
	// cleared, which is each time a schema change is made, so a read-only
	// snapshot can tell whether the cached statements were planned against
	// its schema (see useStatementCache).
	gen uint64
}

// generation returns the generation of the cache.
func (p *preparedStatements) generation() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.gen
}

// get gets a prepared statement from the cache.
func (p *preparedStatements) get(key preparedKey) (*preparedStatement, bool) {
	return p.cache.Get(key)
}

// set sets a prepared statement in the cache.
func (p *preparedStatements) set(key preparedKey, stmt *preparedStatement) {
	p.cache.Put(key, stmt)
}

// getLegacy gets a statement of prepareLegacy from the cache.
func (p *preparedStatements) getLegacy(namespace, query string) (*preparedStatement, bool) {
	return p.legacy.Get([2]string{namespace, query})
}

// setLegacy sets a statement of prepareLegacy in the cache.
func (p *preparedStatements) setLegacy(namespace, query string, stmt *preparedStatement) {
	p.legacy.Put([2]string{namespace, query}, stmt)
}

// clear clears the cache namespace and starts a new generation.
func (p *preparedStatements) clear() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gen++
	p.cache.Clear()
	p.legacy.Clear()
}

var statementCache = &preparedStatements{
	cache:  lru.NewMap[preparedKey, *preparedStatement](1000),
	legacy: lru.NewMap[[2]string, *preparedStatement](1000),
}

// executable is the interface and function to call a built-in Postgres function,
// a user-defined Kwil action, or a precompile method.
type executable struct {
	// Name is the name of the function.
	Name string
	// Func is a function that executes the function.
	Func execFunc
	// Type is the type of the executable.
	Type executableType
	// ExpectedArgs is the data types of the expected arguments.
	// It is a pointer to a slice because it may be nil;
	// it is only set if the function is a precompile or action.
	ExpectedArgs *[]*types.DataType
}

type executableType string

const (
	// executableTypeFunction is a built-in Postgres function.
	executableTypeFunction executableType = "function"
	// executableTypeAction is a user-defined Kwil action.
	executableTypeAction executableType = "action"
	// executableTypePrecompile is a precompiled extension.
	executableTypePrecompile executableType = "precompile"
)

// execFunc is a block of code that can be called with a set of ordered inputs.
// For example, built-in SQL functions like ABS() and FORMAT(), or user-defined
// actions, all require arguments to be passed in a specific order.
type execFunc func(exec *executionContext, args []Value, returnFn resultFunc) error

// setVariable sets a variable in the current scope.
// It will allocate the variable if it does not exist.
// if we are setting a variable that was defined in an outer scope,
// it will overwrite the variable in the outer scope.
func (e *executionContext) setVariable(name string, value Value) error {
	if strings.HasPrefix(name, "@") {
		return fmt.Errorf("%w: cannot set system variable %s", engine.ErrInvalidVariable, name)
	}

	oldVal, foundScope, found := getVarFromScope(name, e.scope)
	if !found {
		return e.allocateVariable(name, value)
	}

	// if the new variable is null, we should set the old variable to null
	if value.Null() {
		// set it to null
		newVal, err := makeNull(oldVal.Type())
		if err != nil {
			return err
		}
		foundScope.variables[name] = newVal
		return nil
	}

	if !oldVal.Type().EqualsStrict(value.Type()) {
		return fmt.Errorf("%w: cannot assign variable %s of type %s to existing variable of type %s", engine.ErrType, name, value.Type(), oldVal.Type())
	}

	foundScope.variables[name] = value
	return nil
}

// allocateVariable allocates a variable in the current scope.
func (e *executionContext) allocateVariable(name string, value Value) error {
	_, ok := e.scope.variables[name]
	if ok {
		return fmt.Errorf(`variable "%s" already exists`, name)
	}

	e.scope.variables[name] = value
	return nil
}

// allocateNullVariable allocates a null variable in the current scope.
// It requires a valid type to allocate the variable.
// TODO: since we now support nullValue, we should remove this function
func (e *executionContext) allocateNullVariable(name string, dataType *types.DataType) error {
	nv, err := makeNull(dataType)
	if err != nil {
		return err
	}

	return e.allocateVariable(name, nv)
}

// getVariable gets a variable from the current scope.
// It searches the parent scopes if the variable is not found.
// It returns the Value and a boolean indicating if the variable was found.
func (e *executionContext) getVariable(name string) (Value, error) {
	if len(name) == 0 {
		return nil, fmt.Errorf("%w: variable name is empty", engine.ErrInvalidVariable)
	}

	switch name[0] {
	case '$':
		v, _, f := getVarFromScope(name, e.scope)
		if !f {
			return nil, fmt.Errorf("%w: %s", engine.ErrUnknownVariable, name)
		}
		return v, nil
	case '@':
		switch name[1:] {
		case "caller":
			if e.engineCtx.InvalidTxCtx {
				return nil, engine.ErrInvalidTxCtx
			}
			return makeText(e.engineCtx.TxContext.Caller), nil
		case "txid":
			if e.engineCtx.InvalidTxCtx {
				return nil, engine.ErrInvalidTxCtx
			}
			return makeText(e.engineCtx.TxContext.TxID), nil
		case "signer":
			if e.engineCtx.InvalidTxCtx {
				return nil, engine.ErrInvalidTxCtx
			}
			return makeBlob(e.engineCtx.TxContext.Signer), nil
		case "height":
			if e.engineCtx.InvalidTxCtx {
				return nil, engine.ErrInvalidTxCtx
			}
			return makeInt8(e.engineCtx.TxContext.BlockContext.Height), nil
		case "foreign_caller":
			if e.scope.parent != nil {
				return makeText(e.scope.parent.namespace), nil
			} else {
				return makeText(""), nil
			}
		case "block_timestamp":
			if e.engineCtx.InvalidTxCtx {
				return nil, engine.ErrInvalidTxCtx
			}
			return makeInt8(e.engineCtx.TxContext.BlockContext.Timestamp), nil
		case "authenticator":
			if e.engineCtx.InvalidTxCtx {
				return nil, engine.ErrInvalidTxCtx
			}
			return makeText(e.engineCtx.TxContext.Authenticator), nil
		case "leader":
			if e.engineCtx.InvalidTxCtx {
				return nil, engine.ErrInvalidTxCtx
			}
			// Get leader from block context proposer.
			// Returns lowercase hex of the proposer's public key bytes.
			// Returns an empty string if the proposer is not available.
			if e.engineCtx.TxContext.BlockContext.Proposer == nil {
				return makeText(""), nil
			}
			leaderBytes := e.engineCtx.TxContext.BlockContext.Proposer.Bytes()
			return makeText(hex.EncodeToString(leaderBytes)), nil
		case "leader_sender":
			// type: BYTEA (blob)
			if e.engineCtx.InvalidTxCtx {
				return nil, engine.ErrInvalidTxCtx
			}
			bc := e.engineCtx.TxContext.BlockContext
			if bc == nil || bc.Proposer == nil {
				// No proposer in context → return NULL BYTEA
				return makeBlob(nil), nil
			}
			authType := e.engineCtx.TxContext.Authenticator
			b, err := leaderCompactIDForAuth(bc.Proposer, authType)
			if err != nil {
				return nil, err
			}
			// If b == nil, it means "not representable in this scheme" → NULL
			return makeBlob(b), nil
		default:
			return nil, fmt.Errorf("%w: %s", engine.ErrInvalidVariable, name)
		}
	default:
		return nil, fmt.Errorf("%w: %s", engine.ErrInvalidVariable, name)
	}
}

// reloadNamespaceCache reloads the cached tables from the database for the current namespace.
func (e *executionContext) reloadNamespaceCache() error {
	tables, err := listTablesInNamespace(e.engineCtx.TxContext.Ctx, e.db, e.scope.namespace)
	if err != nil {
		return err
	}

	ns := e.interpreter.namespaces[e.scope.namespace]

	ns.tables = make(map[string]*engine.Table)
	for _, table := range tables {
		ns.tables[table.Name] = table
	}

	statementCache.clear()

	return nil
}

// canExecute checks if the context can execute the action.
// It returns an error if it cannot.
// It should always be called BEFORE you are in the new action's scope.
func (e *executionContext) canExecute(newNamespace, actionName string, modifiers precompiles.Modifiers) error {
	// if the ctx cannot mutate state and the action is not a view (and thus might try to mutate state),
	// then return an error
	if !modifiers.Has(precompiles.VIEW) && !e.canMutateState {
		return fmt.Errorf(`%w: action "%s" requires a writer connection`, engine.ErrCannotMutateState, actionName)
	}

	// the VIEW check protects against state being modified outside of consensus. This is critical to protect
	// against consensus errors. Every other check enforces user-defined rules, and thus can be overridden by
	// extensions.
	// We only pass other checks if this is the top-level call, since we still want typical checks like private
	// and system to apply. We simply want the override to be able to directly call private and system actions.
	if e.engineCtx.OverrideAuthz && e.scope.isTopLevel {
		return nil
	}

	// if the action is private and either:
	// - the calling namespace is not the same as the new namespace
	// - the action is top level
	// then return an error
	if modifiers.Has(precompiles.PRIVATE) && (e.scope.namespace != newNamespace || e.scope.isTopLevel) {
		return fmt.Errorf("%w: action %s is private", engine.ErrActionPrivate, actionName)
	}

	// if it is system-only, then it must be within a subscope
	if modifiers.Has(precompiles.SYSTEM) && e.scope.isTopLevel {
		return fmt.Errorf("%w: action %s is system-only", engine.ErrActionSystemOnly, actionName)
	}

	// a call that a precompile method makes through its engine must also be one
	// the method may make: a private action only in the method's own namespace,
	// and a system action only from a method that users cannot call directly.
	if m := e.callingMethod; m != nil {
		if modifiers.Has(precompiles.PRIVATE) && m.namespace != newNamespace {
			return fmt.Errorf("%w: action %s is private", engine.ErrActionPrivate, actionName)
		}
		if modifiers.Has(precompiles.SYSTEM) && m.modifiers.Has(precompiles.PUBLIC) {
			return fmt.Errorf("%w: action %s is system-only", engine.ErrActionSystemOnly, actionName)
		}
	}

	// if the action is owner only, then check if the user is the owner
	if modifiers.Has(precompiles.OWNER) && !e.interpreter.accessController.IsOwner(e.engineCtx.TxContext.Caller) {
		return fmt.Errorf("%w: action %s can only be executed by the owner", engine.ErrActionOwnerOnly, actionName)
	}

	return e.checkPrivilege(_CALL_PRIVILEGE)
}

func (e *executionContext) app() *common.App {
	return e.appFor(nil)
}

// methodApp returns the app handed to a precompile method of the current
// namespace. When nested calls are checked, the calls the method makes through
// the app's engine must be ones a method with these modifiers may make.
func (e *executionContext) methodApp(modifiers precompiles.Modifiers) *common.App {
	var m *callingMethod
	if e.checkNestedCalls {
		m = &callingMethod{namespace: e.scope.namespace, modifiers: modifiers}
	}
	return e.appFor(m)
}

func (e *executionContext) appFor(m *callingMethod) *common.App {
	// we need to wait until we make changes to the engine interface for extensions before we can implement this
	return &common.App{
		Service: e.interpreter.service,
		DB:      e.db,
		Engine: &recursiveInterpreter{
			i:                e.interpreter,
			logs:             e.logs,
			checkNestedCalls: e.checkNestedCalls,
			callingMethod:    m,
		},
		Accounts:   e.interpreter.accounts,
		Validators: e.interpreter.validators,
	}
}

// callingMethod is a precompile method that calls an action or another method
// through its engine.
type callingMethod struct {
	// namespace is the namespace of the method's extension.
	namespace string
	// modifiers are the method's access modifiers.
	modifiers precompiles.Modifiers
}

// getVarFromScope recursively searches the scopes for a variable.
// It returns the Value, as well as the scope it was found in.
func getVarFromScope(variable string, scope *scopeContext) (Value, *scopeContext, bool) {
	if v, ok := scope.variables[variable]; ok {
		return v, scope, true
	}
	if scope.parent == nil {
		return nil, nil, false
	}
	return getVarFromScope(variable, scope.parent)
}

// scopeContext is the context for the current block of code.
type scopeContext struct {
	// parent is the parent scope.
	// if the parent is nil, this is the root
	parent *scopeContext
	// variables are the variables stored in memory.
	variables map[string]Value
	// namespace is the current namespace.
	namespace string
	// isTopLevel is true if this is the top level scope.
	// A scope can not be top level and also not have a parent.
	isTopLevel bool
}

// newScope creates a new scope.
func newScope(namespace string) *scopeContext {
	return &scopeContext{
		variables: make(map[string]Value),
		namespace: namespace,
	}
}

// child creates a new sub-scope, which has access to the parent scope.
// It is used for if blocks and for loops, which can access the outer
// blocks variables and modify them, but new variables created are not
// accessible outside of the block.
func (s *scopeContext) child() {
	s.parent = &scopeContext{
		parent:    s.parent,
		variables: s.variables,
		namespace: s.namespace,
	}
	s.variables = make(map[string]Value)
	s.namespace = s.parent.namespace
}

// popScope pops the current scope, returning the parent scope.
func (s *scopeContext) popScope() {
	if s.parent == nil {
		panic("cannot pop root scope")
	}

	*s = *s.parent
}

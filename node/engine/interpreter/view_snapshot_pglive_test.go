//go:build pglive

package interpreter

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/common"
	"github.com/trufnetwork/kwil-db/extensions/precompiles"
	"github.com/trufnetwork/kwil-db/node/engine/parse"
	"github.com/trufnetwork/kwil-db/node/pg"
	"github.com/trufnetwork/kwil-db/node/types/sql"
)

// snapshotTestCaller owns the test schemas.
const snapshotTestCaller = "owner"

// snapshotTestSchemas are the schemas the tests of this file create.
var snapshotTestSchemas = []string{"vs", "main", "info", "kwild_engine"}

// openSnapshotTestDB opens the test database and drops the test schemas when
// the test ends.
func openSnapshotTestDB(t *testing.T) *pg.DB {
	t.Helper()
	ctx := context.Background()
	db, err := pg.NewDB(ctx, &pg.DBConfig{
		PoolConfig: pg.PoolConfig{
			ConnConfig: pg.ConnConfig{
				Host:   "127.0.0.1",
				Port:   "5432",
				User:   "kwild",
				Pass:   "kwild", // would be ignored if pg_hba.conf set with trust
				DBName: "kwil_test_db",
			},
			MaxConns: 11,
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		defer db.Close()
		for _, schema := range snapshotTestSchemas {
			if _, err := db.Pool().Execute(ctx, fmt.Sprintf(`DROP SCHEMA IF EXISTS %s CASCADE;`, schema)); err != nil {
				t.Logf("cleanup issue: %v", err)
			}
		}
	})
	return db
}

// snapshotReadOnlyTx runs statements on a transaction the way a read-only
// call does, so that they read what the test wrote in that transaction.
type snapshotReadOnlyTx struct {
	sql.Tx
}

func (snapshotReadOnlyTx) AccessMode() sql.AccessMode { return sql.ReadOnly }

func (r snapshotReadOnlyTx) QueryScanFn(ctx context.Context, stmt string, scans []any, fn func() error, args ...any) error {
	return r.Tx.(sql.QueryScanner).QueryScanFn(ctx, stmt, scans, fn, args...)
}

func snapshotEngineCtx() *common.EngineContext {
	return &common.EngineContext{
		TxContext: &common.TxContext{
			Ctx: context.Background(),
			BlockContext: &common.BlockContext{
				Height: 1,
				ChainContext: &common.ChainContext{
					NetworkParameters: &common.NetworkParameters{},
					MigrationParams:   &common.MigrationContext{},
				},
			},
			Caller: snapshotTestCaller,
			Signer: []byte(snapshotTestCaller),
		},
	}
}

// newSnapshotTestInterp makes an interpreter on tx, owned by
// snapshotTestCaller, and runs stmts on it.
func newSnapshotTestInterp(t *testing.T, tx sql.DB, stmts ...string) *ThreadSafeInterpreter {
	t.Helper()
	ctx := context.Background()
	interp, err := NewInterpreter(ctx, tx, &common.Service{}, nil, nil, nil)
	require.NoError(t, err)
	require.NoError(t, interp.ExecuteWithoutEngineCtx(ctx, tx, "TRANSFER OWNERSHIP TO $user", map[string]any{"user": snapshotTestCaller}, nil))
	for _, stmt := range stmts {
		require.NoError(t, interp.Execute(snapshotEngineCtx(), tx, stmt, nil, nil), stmt)
	}
	return interp
}

// snapshotGate parks the calls of a test method until it is released.
type snapshotGate struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newSnapshotGate() *snapshotGate {
	return &snapshotGate{entered: make(chan struct{}, 16), release: make(chan struct{})}
}

func (g *snapshotGate) open() { g.once.Do(func() { close(g.release) }) }

func (g *snapshotGate) park(ctx context.Context) error {
	select {
	case g.entered <- struct{}{}:
	default:
	}
	select {
	case <-g.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(30 * time.Second):
		return errors.New("the test method was not released")
	}
}

var (
	registerSnapshotPrecompile sync.Once
	// snapshotViewGate parks the VIEW method wait of view_snapshot_test.
	snapshotViewGate atomic.Pointer[snapshotGate]
	// snapshotWriteGate parks the method hold of view_snapshot_test, which
	// is not a VIEW and so runs only on a write call.
	snapshotWriteGate atomic.Pointer[snapshotGate]
)

func parkOn(gate *atomic.Pointer[snapshotGate]) precompiles.HandlerFunc {
	return func(ctx *common.EngineContext, app *common.App, inputs []any, resultFn func([]any) error) error {
		g := gate.Load()
		if g == nil {
			return errors.New("no gate is set")
		}
		return g.park(ctx.TxContext.Ctx)
	}
}

func useSnapshotPrecompile(t *testing.T) {
	registerSnapshotPrecompile.Do(func() {
		require.NoError(t, precompiles.RegisterPrecompile("view_snapshot_test", precompiles.Precompile{
			Methods: []precompiles.Method{
				{
					Name:            "wait",
					AccessModifiers: []precompiles.Modifier{precompiles.PUBLIC, precompiles.VIEW},
					Handler:         parkOn(&snapshotViewGate),
				},
				{
					Name:            "hold",
					AccessModifiers: []precompiles.Modifier{precompiles.PUBLIC},
					Handler:         parkOn(&snapshotWriteGate),
				},
			},
		}))
	})
}

// waitResult waits for a call's result within the duration.
func waitResult(t *testing.T, res <-chan error, within time.Duration, what string) {
	t.Helper()
	select {
	case err := <-res:
		require.NoError(t, err, what)
	case <-time.After(within):
		t.Fatalf("%s: did not return within %s", what, within)
	}
}

// Test_NewViewRunsWhileBlockWrites checks that a new read-only call does not
// wait behind a write call that has started while another read-only call is
// running. A write call that waits for the interpreter lock makes every new
// reader of the lock wait too, so a running view must not hold that lock.
func Test_NewViewRunsWhileBlockWrites(t *testing.T) {
	useSnapshotPrecompile(t)
	db := openSnapshotTestDB(t)
	ctx := context.Background()

	tx, err := db.BeginTx(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback(ctx) })
	interp := newSnapshotTestInterp(t, tx,
		`USE view_snapshot_test AS vs;`,
		`CREATE TABLE items (id INT PRIMARY KEY);`,
		`INSERT INTO items (id) VALUES (1), (2);`,
		`CREATE ACTION count_items() public view returns (n int) {
			for $row in SELECT COUNT(*) AS n FROM items {
				return $row.n;
			}
		};`,
	)
	require.NoError(t, tx.Commit(ctx))

	firstReadTx, err := db.BeginReadTx(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = firstReadTx.Rollback(ctx) })
	secondReadTx, err := db.BeginReadTx(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secondReadTx.Rollback(ctx) })
	writeTx, err := db.BeginTx(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = writeTx.Rollback(ctx) })

	viewGate, writeGate := newSnapshotGate(), newSnapshotGate()
	snapshotViewGate.Store(viewGate)
	snapshotWriteGate.Store(writeGate)

	var wg sync.WaitGroup
	run := func(fn func() error) <-chan error {
		res := make(chan error, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			res <- fn()
		}()
		return res
	}
	t.Cleanup(func() {
		viewGate.open()
		writeGate.open()
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(40 * time.Second):
			t.Error("a call did not return after the test ended")
		}
	})

	// a slow view is running
	slowView := run(func() error {
		_, err := interp.Call(snapshotEngineCtx(), firstReadTx, "vs", "wait", nil, nil)
		return err
	})
	select {
	case <-viewGate.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the slow view did not start")
	}

	// a write call starts; it holds the interpreter lock, or waits for it
	writer := run(func() error {
		res, err := interp.Call(snapshotEngineCtx(), writeTx, "vs", "hold", nil, nil)
		if err != nil {
			return err
		}
		return res.Error
	})
	require.Eventually(t, func() bool {
		if interp.mu.TryRLock() {
			interp.mu.RUnlock()
			return false
		}
		return true
	}, 5*time.Second, time.Millisecond, "the write call did not take or wait for the interpreter lock")

	// The write call may finish its method now. A write call that waits for
	// the lock behind the slow view never reaches it, and new readers then
	// wait behind that write call.
	writeGate.open()

	var count []any
	newView := run(func() error {
		res, err := interp.Call(snapshotEngineCtx(), secondReadTx, "main", "count_items", nil, func(r *common.Row) error {
			count = r.Values
			return nil
		})
		if err != nil {
			return err
		}
		return res.Error
	})
	waitResult(t, newView, 2*time.Second, "a new view while a write call and a slow view run")
	require.Equal(t, []any{int64(2)}, count)
	waitResult(t, writer, 2*time.Second, "the write call")

	viewGate.open()
	waitResult(t, slowView, 5*time.Second, "the slow view after it was released")
}

// rawSQL returns the text under which the engine caches a SQL statement.
func rawSQL(t *testing.T, stmt string) string {
	t.Helper()
	ast, err := parse.Parse(stmt)
	require.NoError(t, err)
	require.Len(t, ast, 1)
	raw, err := ast[0].(*parse.SQLStatement).Raw()
	require.NoError(t, err)
	return raw
}

// Test_SnapshotStatementCache checks that a read-only snapshot uses the
// shared statement cache only while the cache matches the snapshot's schema
// and no write call holds or waits for the interpreter lock, and plans the
// statement itself otherwise.
func Test_SnapshotStatementCache(t *testing.T) {
	db := openSnapshotTestDB(t)
	ctx := context.Background()

	tx, err := db.BeginTx(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)

	interp := newSnapshotTestInterp(t, tx,
		`CREATE TABLE cache_items (id INT PRIMARY KEY, name TEXT);`,
		`INSERT INTO cache_items (id, name) VALUES (1, 'a');`,
	)
	ro := snapshotReadOnlyTx{tx}

	const query = `SELECT * FROM cache_items AS snapshot_cache_test;`
	key := preparedKey{namespace: "main", sql: rawSQL(t, query)}
	cached := func() (*preparedStatement, bool) {
		stmt, ok := statementCache.get(key)
		_, legacyOK := statementCache.getLegacy("main", key.sql)
		require.Equal(t, ok, legacyOK, "the read-only and legacy forms are cached together")
		return stmt, ok
	}
	columns := func(i *baseInterpreter) []string {
		var cols []string
		require.NoError(t, i.execute(snapshotEngineCtx(), ro, query, nil, func(r *common.Row) error {
			cols = r.ColumnNames
			return nil
		}, nil))
		return cols
	}

	s1 := interp.readSnapshot()

	// a schema change on the write path clears the cache
	require.NoError(t, interp.Execute(snapshotEngineCtx(), tx, `ALTER TABLE cache_items ADD COLUMN extra INT;`, nil, nil))
	require.NotEqual(t, s1.cacheGen, statementCache.generation())

	// s1 plans the statement against its own schema and caches nothing
	require.Equal(t, []string{"id", "name"}, columns(s1))
	_, ok := cached()
	require.False(t, ok, "a snapshot older than the cache stored a statement")

	// a snapshot made after the change caches the statement
	s2 := interp.readSnapshot()
	require.Equal(t, []string{"id", "name", "extra"}, columns(s2))
	stored, ok := cached()
	require.True(t, ok, "a current snapshot did not cache the statement")

	// a new view sees the new column
	var cols []string
	require.NoError(t, interp.Execute(snapshotEngineCtx(), ro, query, nil, func(r *common.Row) error {
		cols = r.ColumnNames
		return nil
	}))
	require.Equal(t, []string{"id", "name", "extra"}, cols)

	// s1 still plans the statement itself: it does not read the cached
	// form, and does not replace it
	require.Equal(t, []string{"id", "name"}, columns(s1))
	again, ok := cached()
	require.True(t, ok)
	require.Same(t, stored, again)

	// while a write call holds the interpreter lock, a current snapshot
	// neither reads nor writes the cache
	const query2 = `SELECT id FROM cache_items AS snapshot_cache_test_locked;`
	key2 := preparedKey{namespace: "main", sql: rawSQL(t, query2)}
	s3 := interp.readSnapshot()
	interp.mu.Lock()
	done := make(chan error, 1)
	go func() { done <- s3.execute(snapshotEngineCtx(), ro, query2, nil, nil, nil) }()
	var ok2, legacyOK2 bool
	select {
	case err = <-done:
		_, ok2 = statementCache.get(key2)
		_, legacyOK2 = statementCache.getLegacy("main", key2.sql)
		interp.mu.Unlock()
	case <-time.After(5 * time.Second):
		interp.mu.Unlock()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		t.Fatal("a snapshot call waited for the interpreter lock held by a write call")
	}
	require.NoError(t, err)
	require.False(t, ok2, "a snapshot stored a statement while a write call held the lock")
	require.False(t, legacyOK2, "a snapshot stored a legacy statement while a write call held the lock")

	require.NoError(t, s3.execute(snapshotEngineCtx(), ro, query2, nil, nil, nil))
	_, ok2 = statementCache.get(key2)
	require.True(t, ok2, "a snapshot did not cache a statement once the lock was free")
}

// Test_SnapshotRefusesWritableConnection checks that a call on a read-only
// snapshot cannot run on a writable connection, including a nested call that
// a precompile method makes.
func Test_SnapshotRefusesWritableConnection(t *testing.T) {
	i := &baseInterpreter{readOnly: true}
	_, err := i.newExecCtx(snapshotEngineCtx(), writerDB{}, "main", nil)
	require.ErrorContains(t, err, "read-only call cannot use a writable connection")

	_, err = i.newExecCtx(snapshotEngineCtx(), readerDB{}, "main", nil)
	require.NoError(t, err)
}

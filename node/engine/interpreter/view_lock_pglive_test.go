//go:build pglive

package interpreter_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/common"
	"github.com/trufnetwork/kwil-db/core/types"
	"github.com/trufnetwork/kwil-db/extensions/precompiles"
	"github.com/trufnetwork/kwil-db/node/engine"
	"github.com/trufnetwork/kwil-db/node/engine/interpreter"
)

// testGate parks the calls of a test method until it is released.
type testGate struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newTestGate() *testGate {
	return &testGate{entered: make(chan struct{}, 16), release: make(chan struct{})}
}

// open releases every call parked on the gate, and every later one.
func (g *testGate) open() {
	g.once.Do(func() { close(g.release) })
}

// park signals that a call entered the gate and waits until the gate is
// opened, the call's context ends, or a deadline passes.
func (g *testGate) park(ctx context.Context) error {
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

// waitEntered waits until a call entered the gate.
func (g *testGate) waitEntered(t *testing.T, within time.Duration, what string) {
	t.Helper()
	select {
	case <-g.entered:
	case <-time.After(within):
		t.Fatalf("%s within %s", what, within)
	}
}

// asyncCalls runs calls in goroutines. When the test ends, it first calls
// release, so that no call stays parked, and then waits for every call.
type asyncCalls struct {
	wg sync.WaitGroup
}

func newAsyncCalls(t *testing.T, release func()) *asyncCalls {
	a := &asyncCalls{}
	t.Cleanup(func() {
		release()
		done := make(chan struct{})
		go func() {
			a.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(40 * time.Second):
			t.Error("a call did not return after the test ended")
		}
	})
	return a
}

// run runs fn in a goroutine and returns a channel that gets its result.
func (a *asyncCalls) run(fn func() error) <-chan error {
	res := make(chan error, 1)
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		res <- fn()
	}()
	return res
}

// requireDone requires a call to return without error within the duration.
func requireDone(t *testing.T, res <-chan error, within time.Duration, what string) {
	t.Helper()
	select {
	case err := <-res:
		require.NoError(t, err, what)
	case <-time.After(within):
		t.Fatalf("%s: did not return within %s", what, within)
	}
}

// callErr returns the error of a call, including an error in its result.
func callErr(res *common.CallResult, err error) error {
	if err != nil {
		return err
	}
	if res != nil && res.Error != nil {
		return res.Error
	}
	return nil
}

// viewLockCache records the calls the engine makes to an extension cache.
type viewLockCache struct {
	copies  atomic.Int64
	applies atomic.Int64
}

func (c *viewLockCache) Copy() precompiles.Cache {
	c.copies.Add(1)
	return &viewLockCacheCopy{}
}

func (c *viewLockCache) Apply(precompiles.Cache) {
	c.applies.Add(1)
}

func (c *viewLockCache) reset() {
	c.copies.Store(0)
	c.applies.Store(0)
}

func (c *viewLockCache) counts() (copies, applies int64) {
	return c.copies.Load(), c.applies.Load()
}

// viewLockCacheCopy is the copy a viewLockCache makes.
type viewLockCacheCopy struct{}

func (*viewLockCacheCopy) Copy() precompiles.Cache { return &viewLockCacheCopy{} }
func (*viewLockCacheCopy) Apply(precompiles.Cache) {}

// viewLockSchemas are the schemas the tests of this file create.
var viewLockSchemas = append([]string{"vl", "vl2", "ro_namespace"}, mainSchemas...)

var (
	registerViewLockPrecompile sync.Once
	// viewLockGate is the gate of the view_lock_test wait method.
	viewLockGate atomic.Pointer[testGate]
	// viewLockStarts counts the calls of OnStart of view_lock_test.
	viewLockStarts atomic.Int64
	// viewLockCacheLive is the cache of view_lock_test.
	viewLockCacheLive = &viewLockCache{}
)

// useViewLockPrecompile registers the view_lock_test precompile. Its VIEW
// methods are wait, which parks on viewLockGate, fail, which returns an
// error, one, which returns 1, and nested, which calls main.view_ok through
// its engine.
func useViewLockPrecompile(t *testing.T) {
	registerViewLockPrecompile.Do(func() {
		err := precompiles.RegisterPrecompile("view_lock_test", precompiles.Precompile{
			Cache: viewLockCacheLive,
			OnStart: func(ctx context.Context, app *common.App) error {
				viewLockStarts.Add(1)
				return nil
			},
			Methods: []precompiles.Method{
				{
					Name:            "wait",
					AccessModifiers: []precompiles.Modifier{precompiles.PUBLIC, precompiles.VIEW},
					Handler: func(ctx *common.EngineContext, app *common.App, inputs []any, resultFn func([]any) error) error {
						g := viewLockGate.Load()
						if g == nil {
							return errors.New("no gate is set")
						}
						return g.park(ctx.TxContext.Ctx)
					},
				},
				{
					Name:            "fail",
					AccessModifiers: []precompiles.Modifier{precompiles.PUBLIC, precompiles.VIEW},
					Handler: func(ctx *common.EngineContext, app *common.App, inputs []any, resultFn func([]any) error) error {
						return errors.New("the method failed")
					},
				},
				{
					Name:            "one",
					AccessModifiers: []precompiles.Modifier{precompiles.PUBLIC, precompiles.VIEW},
					Returns: &precompiles.MethodReturn{
						Fields: []precompiles.PrecompileValue{{Name: "n", Type: types.IntType}},
					},
					Handler: func(ctx *common.EngineContext, app *common.App, inputs []any, resultFn func([]any) error) error {
						return resultFn([]any{int64(1)})
					},
				},
				{
					// nested calls main.view_ok through the method's engine
					// and returns its result
					Name:            "nested",
					AccessModifiers: []precompiles.Modifier{precompiles.PUBLIC, precompiles.VIEW},
					Returns: &precompiles.MethodReturn{
						Fields: []precompiles.PrecompileValue{{Name: "n", Type: types.IntType}},
					},
					Handler: func(ctx *common.EngineContext, app *common.App, inputs []any, resultFn func([]any) error) error {
						var n any
						res, err := app.Engine.Call(ctx, app.DB, "main", "view_ok", nil, func(r *common.Row) error {
							n = r.Values[0]
							return nil
						})
						if err != nil {
							return err
						}
						if res.Error != nil {
							return res.Error
						}
						return resultFn([]any{n})
					},
				},
			},
		})
		require.NoError(t, err)
	})
}

// setViewLockGate sets a new gate for the wait method.
func setViewLockGate(t *testing.T) *testGate {
	g := newTestGate()
	viewLockGate.Store(g)
	t.Cleanup(g.open)
	return g
}

// Test_WriteDoesNotWaitForRunningView checks that a write call, as a block
// makes for a transaction or an end-block hook, does not wait for a
// read-only call that is running.
func Test_WriteDoesNotWaitForRunningView(t *testing.T) {
	useViewLockPrecompile(t)
	db := newTestDB(t, dropSchemas(t, viewLockSchemas...), nil)
	ctx := context.Background()

	tx, err := db.BeginTx(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback(ctx) })
	interp := newTestInterp(t, tx, []string{
		`USE view_lock_test AS vl;`,
		`CREATE ACTION add_user($id int, $name text, $age int) public {
			INSERT INTO users (id, name, age) VALUES ($id, $name, $age);
		};`,
	}, true)
	require.NoError(t, tx.Commit(ctx))

	readTx, err := db.BeginReadTx(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = readTx.Rollback(ctx) })
	writeTx, err := db.BeginTx(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = writeTx.Rollback(ctx) })

	gate := setViewLockGate(t)
	calls := newAsyncCalls(t, gate.open)

	view := calls.run(func() error {
		return callErr(interp.Call(newEngineCtx(defaultCaller), readTx, "vl", "wait", nil, nil))
	})
	gate.waitEntered(t, 5*time.Second, "the view did not start")

	write := calls.run(func() error {
		return callErr(interp.Call(newEngineCtx(defaultCaller), writeTx, "main", "add_user", []any{1, "alice", 30}, nil))
	})
	requireDone(t, write, 2*time.Second, "a write action while a view runs")

	hook := calls.run(func() error {
		return interp.ExecuteWithoutEngineCtx(ctx, writeTx, "SELECT 1;", nil, nil)
	})
	requireDone(t, hook, 2*time.Second, "an end-block style statement while a view runs")

	gate.open()
	requireDone(t, view, 5*time.Second, "the view after it was released")
}

// recordingRegister records the calls the engine makes to the namespace
// register.
type recordingRegister struct {
	calls atomic.Int64
}

func (r *recordingRegister) RegisterNamespace(string) { r.calls.Add(1) }
func (r *recordingRegister) UnregisterAllNamespaces() { r.calls.Add(1) }
func (r *recordingRegister) Lock()                    { r.calls.Add(1) }
func (r *recordingRegister) Unlock()                  { r.calls.Add(1) }

// Test_ReadOnlyCallLeavesLiveStateAlone checks that read-only calls, whether
// they succeed or fail, neither copy nor apply the extension caches of the
// live interpreter, and that they sync the namespace register, which decides
// which schemas enter the commit hash, exactly when a call on the live
// interpreter does: after success only.
func Test_ReadOnlyCallLeavesLiveStateAlone(t *testing.T) {
	useViewLockPrecompile(t)
	db := newTestDB(t, dropSchemas(t, viewLockSchemas...), nil)
	ctx := context.Background()

	tx, err := db.BeginTx(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)

	nsr := &recordingRegister{}
	interp, err := interpreter.NewInterpreter(ctx, tx, &common.Service{}, nil, nil, nsr)
	require.NoError(t, err)
	require.NoError(t, interp.ExecuteWithoutEngineCtx(ctx, tx, "TRANSFER OWNERSHIP TO $user", map[string]any{"user": defaultCaller}, nil))
	for _, stmt := range []string{
		`USE view_lock_test AS vl;`,
		`CREATE ACTION view_ok() public view returns (n int) { return 1; };`,
		`CREATE ACTION view_error() public view { ERROR('the view failed'); };`,
		`CREATE ACTION view_method_error() public view { vl.fail(); };`,
	} {
		require.NoError(t, interp.Execute(newEngineCtx(defaultCaller), tx, stmt, nil, nil), stmt)
	}

	ro := readOnlyTx{tx}
	viewLockCacheLive.reset()
	nsr.calls.Store(0)

	// failing read-only calls neither touch the live caches nor sync the
	// namespace register, as on the live interpreter
	res, err := interp.Call(newEngineCtx(defaultCaller), ro, "main", "view_error", nil, nil)
	require.NoError(t, err)
	require.ErrorContains(t, res.Error, "the view failed")

	require.ErrorContains(t, callErr(interp.Call(newEngineCtx(defaultCaller), ro, "main", "view_method_error", nil, nil)), "the method failed")
	require.ErrorContains(t, callErr(interp.Call(newEngineCtx(defaultCaller), ro, "vl", "fail", nil, nil)), "the method failed")
	require.Error(t, interp.Execute(newEngineCtx(defaultCaller), ro, "SELECT * FROM missing_table;", nil, nil))
	require.Zero(t, nsr.calls.Load(), "failing read-only calls synced the namespace register")

	// successful read-only calls sync the namespace register from the live
	// interpreter, as a successful call on the live interpreter does
	var got []any
	err = callErr(interp.Call(newEngineCtx(defaultCaller), ro, "main", "view_ok", nil, func(r *common.Row) error {
		got = r.Values
		return nil
	}))
	require.NoError(t, err)
	require.Equal(t, []any{int64(1)}, got)
	require.Positive(t, nsr.calls.Load(), "a successful read-only call did not sync the namespace register")

	require.NoError(t, callErr(interp.Call(newEngineCtx(defaultCaller), ro, "vl", "one", nil, nil)))
	// a nested call that a precompile method makes through its engine runs
	// on the same snapshot
	got = nil
	require.NoError(t, callErr(interp.Call(newEngineCtx(defaultCaller), ro, "vl", "nested", nil, func(r *common.Row) error {
		got = r.Values
		return nil
	})))
	require.Equal(t, []any{int64(1)}, got)
	require.NoError(t, interp.Execute(newEngineCtx(defaultCaller), ro, "SELECT 1;", nil, nil))

	copies, applies := viewLockCacheLive.counts()
	require.Zero(t, copies, "read-only calls copied the live extension cache")
	require.Zero(t, applies, "read-only calls applied to the live extension cache")

	// a write call still copies the cache, so the counts above can see a call
	// that does
	require.NoError(t, callErr(interp.Call(newEngineCtx(defaultCaller), tx, "main", "view_ok", nil, nil)))
	copies, _ = viewLockCacheLive.counts()
	require.Positive(t, copies)
}

// Test_ReadOnlyRefusesSchemaStatements checks that a read-only call refuses,
// before running it, every top-level statement that would change the schema
// or the interpreter's state, and still runs SELECT statements and views.
func Test_ReadOnlyRefusesSchemaStatements(t *testing.T) {
	useViewLockPrecompile(t)
	db := newTestDB(t, dropSchemas(t, viewLockSchemas...), nil)
	ctx := context.Background()

	tx, err := db.BeginTx(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback(ctx) })
	interp := newTestInterp(t, tx, []string{
		`USE view_lock_test AS vl;`,
		`CREATE ACTION view_ok() public view returns (n int) { return 1; };`,
		`INSERT INTO users (id, name, age) VALUES (1, 'alice', 30);`,
	}, true)
	require.NoError(t, tx.Commit(ctx))

	readOnlyExec := func(stmt string, fn func(*common.Row) error) error {
		readTx, err := db.BeginReadTx(ctx)
		require.NoError(t, err)
		defer readTx.Rollback(ctx)
		return interp.Execute(newEngineCtx(defaultCaller), readTx, stmt, nil, fn)
	}

	viewLockStarts.Store(0)
	var rows atomic.Int64
	countRows := func(*common.Row) error {
		rows.Add(1)
		return nil
	}
	for _, stmt := range []string{
		`CREATE TABLE ro_table (id INT PRIMARY KEY);`,
		`CREATE TABLE IF NOT EXISTS users (id INT PRIMARY KEY);`,
		`CREATE ACTION ro_action() public view { };`,
		`GRANT select TO default;`,
		`CREATE ROLE ro_role;`,
		`CREATE NAMESPACE ro_namespace;`,
		`USE view_lock_test AS vl2;`,
		`USE IF NOT EXISTS view_lock_test AS vl;`,
		`UNUSE vl;`,
		`SELECT 1; CREATE TABLE ro_table2 (id INT PRIMARY KEY);`,
	} {
		err := readOnlyExec(stmt, countRows)
		require.ErrorIsf(t, err, engine.ErrCannotMutateState, "%s: %v", stmt, err)
	}
	require.Zero(t, viewLockStarts.Load(), "a read-only USE started the extension")
	// the SELECT of the mixed batch did not run before the batch was refused
	require.Zero(t, rows.Load(), "a refused batch ran a statement")

	var names []any
	require.NoError(t, readOnlyExec(`SELECT name FROM users;`, func(r *common.Row) error {
		names = append(names, r.Values[0])
		return nil
	}))
	require.Equal(t, []any{"alice"}, names)
	require.NoError(t, readOnlyExec(`SET CURRENT NAMESPACE TO main; SELECT 1;`, nil))

	readTx, err := db.BeginReadTx(ctx)
	require.NoError(t, err)
	defer readTx.Rollback(ctx)
	var got []any
	require.NoError(t, callErr(interp.Call(newEngineCtx(defaultCaller), readTx, "main", "view_ok", nil, func(r *common.Row) error {
		got = r.Values
		return nil
	})))
	require.Equal(t, []any{int64(1)}, got)

	// the write path still runs these statements
	tx, err = db.BeginTx(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	require.NoError(t, interp.Execute(newEngineCtx(defaultCaller), tx, `CREATE TABLE ro_table (id INT PRIMARY KEY);`, nil, nil))
}

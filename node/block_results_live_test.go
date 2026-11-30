//go:build pglive

package node

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/common"
	"github.com/trufnetwork/kwil-db/config"
	"github.com/trufnetwork/kwil-db/core/crypto"
	"github.com/trufnetwork/kwil-db/core/crypto/auth"
	"github.com/trufnetwork/kwil-db/core/log"
	ktypes "github.com/trufnetwork/kwil-db/core/types"
	"github.com/trufnetwork/kwil-db/extensions/hooks"
	"github.com/trufnetwork/kwil-db/extensions/precompiles"
	"github.com/trufnetwork/kwil-db/node/accounts"
	blockprocessor "github.com/trufnetwork/kwil-db/node/block_processor"
	"github.com/trufnetwork/kwil-db/node/engine/interpreter"
	"github.com/trufnetwork/kwil-db/node/mempool"
	"github.com/trufnetwork/kwil-db/node/meta"
	"github.com/trufnetwork/kwil-db/node/migrations"
	"github.com/trufnetwork/kwil-db/node/pg"
	pgtest "github.com/trufnetwork/kwil-db/node/pg/test"
	"github.com/trufnetwork/kwil-db/node/store/memstore"
	"github.com/trufnetwork/kwil-db/node/txapp"
	"github.com/trufnetwork/kwil-db/node/voting"
)

// fixedBlocksAppHashes are the app hashes, by height from 1, that the fixed
// block sequence of TestBlockResultsSameWithRunningViews produces on kwil-db
// d231a0f3, the commit before read-only calls ran without the interpreter
// lock.
var fixedBlocksAppHashes = []string{
	"9e99eb34e86c54db67af7b56944dc576f120b19642dd92435362c2346938ccd9",
	"964427cc60a9bfa8757794edaafa44dbf319051db1c77372ac201249976d8df2",
	"391271ed23b28da49725e37ca5534a8a21d8f032ee10670fd5a6e35da1fc696c",
	"9a82b1a481deb2c4e51f42428aa1a35b1bd64089a0c911aefbd0f1f9458b8332",
}

// fixedBlocksChangedHeight is the height whose transaction writes the value
// that the "one value changed" run changes.
const fixedBlocksChangedHeight = 3

// fixedBlocksParkedHeight is the height of the block that the "running views"
// run executes and commits while a read-only call is parked.
const fixedBlocksParkedHeight = 1

// fixedBlocksSchemas are the schemas a fixed block run creates.
var fixedBlocksSchemas = []string{
	"main", "info", "kwild_engine", "fbx",
	"kwild_chain", "kwild_voting", "kwild_events", "kwild_migrations", "kwild_accts",
}

var (
	registerFixedBlocksExts sync.Once
	// fixedBlocksHook is the end-block hook of the current fixed block run,
	// or nil when no run is active.
	fixedBlocksHook atomic.Pointer[func(ctx context.Context, app *common.App, block *common.BlockContext) error]
	// fixedBlocksGate parks the VIEW method fixed_blocks_test.wait.
	fixedBlocksGate atomic.Pointer[parkGate]
)

// parkGate parks calls until it is opened, for at most 20 seconds.
type parkGate struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newParkGate() *parkGate {
	return &parkGate{entered: make(chan struct{}, 16), release: make(chan struct{})}
}

// open releases every call parked on the gate, and every later one.
func (g *parkGate) open() { g.once.Do(func() { close(g.release) }) }

// park signals that a call entered the gate and waits until the gate is
// opened, ctx ends, or 20 seconds pass.
func (g *parkGate) park(ctx context.Context) error {
	select {
	case g.entered <- struct{}{}:
	default:
	}
	select {
	case <-g.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(20 * time.Second):
		return nil
	}
}

// waitEntered fails the test if no call enters the gate within d.
func (g *parkGate) waitEntered(t *testing.T, d time.Duration, what string) {
	t.Helper()
	select {
	case <-g.entered:
	case <-time.After(d):
		t.Fatalf("%s within %s", what, d)
	}
}

// waitWithin waits for wg and reports a test error if it does not finish
// within d.
func waitWithin(t *testing.T, wg *sync.WaitGroup, d time.Duration, what string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Errorf("%s did not finish within %s", what, d)
	}
}

// testNamespaceRegister is a namespace register like the node's: the schema
// filter of the database, which decides which schemas enter the commit hash,
// takes the namespaces the engine registers.
type testNamespaceRegister struct {
	mu         sync.RWMutex
	ready      bool
	namespaces map[string]struct{}
}

func newTestNamespaceRegister() *testNamespaceRegister {
	return &testNamespaceRegister{namespaces: make(map[string]struct{})}
}

func (r *testNamespaceRegister) RegisterNamespace(ns string) { r.namespaces[ns] = struct{}{} }
func (r *testNamespaceRegister) UnregisterAllNamespaces() {
	r.namespaces = make(map[string]struct{})
}
func (r *testNamespaceRegister) Lock()   { r.mu.Lock() }
func (r *testNamespaceRegister) Unlock() { r.mu.Unlock() }

// Filter reports whether the schema is a registered namespace. It reports
// false until the register is ready.
func (r *testNamespaceRegister) Filter(ns string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if !r.ready {
		return false
	}
	_, ok := r.namespaces[ns]
	return ok
}

// setReady makes Filter use the registered namespaces.
func (r *testNamespaceRegister) setReady() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ready = true
}

// useFixedBlocksExts registers the end-block hook and the precompile of the
// fixed block runs.
func useFixedBlocksExts(t *testing.T) {
	registerFixedBlocksExts.Do(func() {
		require.NoError(t, hooks.RegisterEndBlockHook("fixed_blocks_test_hook", func(ctx context.Context, app *common.App, block *common.BlockContext) error {
			hook := fixedBlocksHook.Load()
			if hook == nil {
				return nil
			}
			return (*hook)(ctx, app, block)
		}))
		require.NoError(t, precompiles.RegisterPrecompile("fixed_blocks_test", precompiles.Precompile{
			Methods: []precompiles.Method{
				{
					Name:            "fail",
					AccessModifiers: []precompiles.Modifier{precompiles.PUBLIC, precompiles.VIEW},
					Handler: func(ctx *common.EngineContext, app *common.App, inputs []any, resultFn func([]any) error) error {
						return errors.New("the view method failed")
					},
				},
				{
					// nested calls a view action through the method's engine
					Name:            "nested",
					AccessModifiers: []precompiles.Modifier{precompiles.PUBLIC, precompiles.VIEW},
					Handler: func(ctx *common.EngineContext, app *common.App, inputs []any, resultFn func([]any) error) error {
						res, err := app.Engine.Call(ctx, app.DB, "main", "view_count", nil, nil)
						if err != nil {
							return err
						}
						return res.Error
					},
				},
				{
					// wait parks on fixedBlocksGate
					Name:            "wait",
					AccessModifiers: []precompiles.Modifier{precompiles.PUBLIC, precompiles.VIEW},
					Handler: func(ctx *common.EngineContext, app *common.App, inputs []any, resultFn func([]any) error) error {
						g := fixedBlocksGate.Load()
						if g == nil {
							return errors.New("no gate is set")
						}
						return g.park(ctx.TxContext.Ctx)
					},
				},
			},
		}))
	})
}

// fixedBlocksResult is what a fixed block run produced, by height from 1.
type fixedBlocksResult struct {
	appHashes    []string
	txResults    [][]ktypes.TxResult
	paramUpdates []ktypes.ParamUpdates
	// views counts the read-only calls that finished during the run, by kind.
	views map[string]int64
}

// TestBlockResultsSameWithRunningViews runs the same fixed sequence of blocks
// on fresh databases, without read-only calls and with read-only calls
// running throughout, and checks that every height has the same app hash and
// transaction results, and the app hashes of kwil-db d231a0f3. As on a node,
// the commit hash covers the namespaces the engine registers.
//
// In the run with read-only calls, one call is parked while a block's write
// calls run and the block commits. The read-only calls run SQL that no block
// runs, so they share no statement cache entry with the blocks; the test
// precompile has no extension cache; and no block changes the schema or the
// namespaces. So this test does not cover statement cache sharing, extension
// caches, or a namespace register that a nested call left out of date; the
// interpreter tests Test_SnapshotStatementCache and
// Test_ReadOnlyCallLeavesLiveStateAlone cover the first two.
func TestBlockResultsSameWithRunningViews(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	useFixedBlocksExts(t)

	var plain, withViews, changed fixedBlocksResult
	t.Run("no views", func(t *testing.T) {
		plain = runFixedBlocks(t, false, "renamed")
		for i, h := range plain.appHashes {
			t.Logf("height %d app hash %s", i+1, h)
		}
	})
	t.Run("running views", func(t *testing.T) {
		withViews = runFixedBlocks(t, true, "renamed")
	})
	t.Run("one value changed", func(t *testing.T) {
		changed = runFixedBlocks(t, false, "renamed differently")
	})
	if t.Failed() {
		return
	}

	require.Equal(t, plain.appHashes, withViews.appHashes)
	require.Equal(t, plain.txResults, withViews.txResults)
	require.Equal(t, plain.paramUpdates, withViews.paramUpdates)
	for _, kind := range []string{"view", "nested view", "view error", "method error"} {
		require.Positive(t, withViews.views[kind], "no %s finished while blocks ran", kind)
	}

	// The schema filter covers the data the blocks write: changing one
	// written value changes the app hash from the height it is written,
	// while the transaction results stay the same.
	i := fixedBlocksChangedHeight - 1
	require.Equal(t, plain.appHashes[:i], changed.appHashes[:i])
	require.NotEqual(t, plain.appHashes[i], changed.appHashes[i])
	require.Equal(t, plain.txResults[i], changed.txResults[i])

	require.Equal(t, fixedBlocksAppHashes, plain.appHashes, "the app hashes of d231a0f3")
}

// openFreshTestDB opens the test database with none of the given schemas left
// from earlier runs, initializes the meta store, and drops the schemas again
// when the test ends. filter decides which schemas enter the commit hash.
func openFreshTestDB(t *testing.T, schemas []string, filter func(string) bool) *pg.DB {
	cfg := &pg.DBConfig{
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
		SchemaFilter: filter,
	}
	drop := func(db *pg.DB) {
		for _, schema := range schemas {
			if _, err := db.Pool().Execute(context.Background(), fmt.Sprintf(`DROP SCHEMA IF EXISTS %s CASCADE;`, schema)); err != nil {
				t.Logf("cleanup issue: %v", err)
			}
		}
	}
	db := pgtest.NewTestDBWithCfg(t, cfg, drop)
	drop(db)

	ctx := context.Background()
	tx, err := db.BeginTx(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	require.NoError(t, meta.InitializeMetaStore(ctx, tx))
	require.NoError(t, tx.Commit(ctx))
	return db
}

// fixedKey returns a key made from a fixed seed.
func fixedEd25519Key(t *testing.T, seed byte) crypto.PrivateKey {
	key, _, err := crypto.GenerateEd25519Key(bytes.NewReader(bytes.Repeat([]byte{seed}, 32)))
	require.NoError(t, err)
	return key
}

// runFixedBlocks executes and commits a fixed sequence of blocks on a fresh
// database and returns the results. With views set, read-only calls run in a
// loop for the whole run, and each end-block hook waits until more of them
// have finished before it calls the engine. renamed is the value the
// transaction at fixedBlocksChangedHeight writes.
func runFixedBlocks(t *testing.T, views bool, renamed string) fixedBlocksResult {
	ctx := context.Background()
	nsr := newTestNamespaceRegister()
	db := openFreshTestDB(t, fixedBlocksSchemas, nsr.Filter)

	leaderKey, err := crypto.UnmarshalSecp256k1PrivateKey(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	signer := auth.GetNodeSigner(leaderKey)

	genCfg := config.DefaultGenesisConfig()
	genCfg.ChainID = "fixed-blocks-test"
	genCfg.Leader = ktypes.PublicKey{PublicKey: leaderKey.Public()}
	genCfg.Validators = []*ktypes.Validator{{
		AccountID: ktypes.AccountID{Identifier: leaderKey.Public().Bytes(), KeyType: leaderKey.Type()},
		Power:     1,
	}}
	genCfg.DBOwner = "owner"

	bs := memstore.NewMemBS()
	mp := mempool.New(mempoolSz, maxTxSz)

	_, vs, err := voting.NewResolutionStore(ctx, db)
	require.NoError(t, err)
	accts, err := accounts.InitializeAccountStore(ctx, db, log.DiscardLogger)
	require.NoError(t, err)
	migrator, err := migrations.SetupMigrator(ctx, db, newSnapshotStore(bs), accts, filepath.Join(t.TempDir(), "migrations"),
		config.MigrationParams{}, vs, log.DiscardLogger)
	require.NoError(t, err)

	service := &common.Service{
		Logger:        log.DiscardLogger,
		GenesisConfig: genCfg,
		LocalConfig:   config.DefaultConfig(),
		Identity:      signer.CompactID(),
	}

	// The schema is deployed before the chain starts. Its DDL also clears
	// the engine's statement cache, so no run reuses the plans of another.
	engTx, err := db.BeginTx(ctx)
	require.NoError(t, err)
	interp, err := interpreter.NewInterpreter(ctx, engTx, service, accts, vs, nsr)
	require.NoError(t, err)
	nsr.setReady() // as the node does once its engine is built
	for _, stmt := range []string{
		`CREATE TABLE items (id INT PRIMARY KEY, name TEXT);`,
		`CREATE TABLE hook_log (height INT PRIMARY KEY, items INT);`,
		`CREATE ACTION add_item($id int, $name text) public {
			INSERT INTO items (id, name) VALUES ($id, $name);
		};`,
		`CREATE ACTION rename_item($id int, $name text) public {
			UPDATE items SET name = $name WHERE id = $id;
		};`,
		`CREATE ACTION remove_item($id int) public {
			DELETE FROM items WHERE id = $id;
		};`,
		`CREATE ACTION view_count() public view returns (n int) {
			for $row in SELECT COUNT(*) AS n FROM items AS counted_by_view {
				return $row.n;
			}
		};`,
		`CREATE ACTION view_fail() public view {
			ERROR('the view failed');
		};`,
		`USE fixed_blocks_test AS fbx;`,
	} {
		require.NoError(t, interp.ExecuteWithoutEngineCtx(ctx, engTx, stmt, nil, nil), stmt)
	}
	require.NoError(t, engTx.Commit(ctx))
	require.True(t, nsr.Filter("main"), "the commit hash does not cover the main namespace")

	txApp, err := txapp.NewTxApp(ctx, db, interp, signer, nil, service, accts, vs)
	require.NoError(t, err)
	bp, err := blockprocessor.NewBlockProcessor(ctx, db, txApp, accts, vs, newSnapshotStore(bs), &mockEventStore{}, migrator, bs, mp, genCfg, signer, log.DiscardLogger)
	require.NoError(t, err)

	_, _, err = bp.InitChain(ctx)
	require.NoError(t, err)

	// read-only calls, in a loop, that run SQL the blocks do not run
	var counts sync.Map // kind -> *atomic.Int64
	count := func(kind string) *atomic.Int64 {
		c, _ := counts.LoadOrStore(kind, new(atomic.Int64))
		return c.(*atomic.Int64)
	}
	total := func() int64 {
		var n int64
		counts.Range(func(_, v any) bool {
			n += v.(*atomic.Int64).Load()
			return true
		})
		return n
	}
	var viewErr atomic.Pointer[error]
	stopViews := make(chan struct{})
	var viewsDone sync.WaitGroup
	gate := newParkGate()
	fixedBlocksGate.Store(gate)
	viewCtx := func() *common.EngineContext {
		return &common.EngineContext{TxContext: &common.TxContext{
			Ctx: ctx,
			BlockContext: &common.BlockContext{
				Height:       -1,
				ChainContext: &common.ChainContext{NetworkParameters: &ktypes.NetworkParameters{}, MigrationParams: &common.MigrationContext{}},
			},
		}}
	}
	if views {
		calls := []struct {
			kind, namespace, action, wantErr string
		}{
			{"view", "main", "view_count", ""},
			{"nested view", "fbx", "nested", ""},
			{"view error", "main", "view_fail", "the view failed"},
			{"method error", "fbx", "fail", "the view method failed"},
		}
		viewsDone.Add(1)
		go func() {
			defer viewsDone.Done()
			for {
				for _, c := range calls {
					select {
					case <-stopViews:
						return
					default:
					}
					err := func() error {
						readTx, err := db.BeginReadTx(ctx)
						if err != nil {
							return err
						}
						defer readTx.Rollback(ctx)
						res, err := interp.Call(viewCtx(), readTx, c.namespace, c.action, nil, nil)
						if err == nil && res.Error != nil {
							err = res.Error
						}
						if c.wantErr == "" {
							return err
						}
						if err == nil || !strings.Contains(err.Error(), c.wantErr) {
							return fmt.Errorf("%s: got error %v, want %q", c.kind, err, c.wantErr)
						}
						return nil
					}()
					if err != nil {
						viewErr.Store(&err)
						return
					}
					count(c.kind).Add(1)
				}
			}
		}()
	}
	t.Cleanup(func() {
		fixedBlocksHook.Store(nil)
		gate.open()
		select {
		case <-stopViews:
		default:
			close(stopViews)
		}
		waitWithin(t, &viewsDone, 30*time.Second, "the read-only calls")
	})

	// the end-block hook writes through the engine on the block's transaction
	hook := func(ctx context.Context, app *common.App, block *common.BlockContext) error {
		if views {
			// let read-only calls run while the block is executing
			want := total() + 8
			deadline := time.Now().Add(10 * time.Second)
			for total() < want {
				if time.Now().After(deadline) {
					return errors.New("read-only calls did not finish while the block ran")
				}
				time.Sleep(time.Millisecond)
			}
		}
		var n int64
		err := app.Engine.ExecuteWithoutEngineCtx(ctx, app.DB, `SELECT COUNT(*) FROM items;`, nil, func(r *common.Row) error {
			n = r.Values[0].(int64)
			return nil
		})
		if err != nil {
			return err
		}
		return app.Engine.ExecuteWithoutEngineCtx(ctx, app.DB, `INSERT INTO hook_log (height, items) VALUES ($height, $items);`,
			map[string]any{"height": block.Height, "items": n}, nil)
	}
	fixedBlocksHook.Store(&hook)

	user := auth.GetUserSigner(fixedEd25519Key(t, 9))
	var nonce uint64
	newTx := func(action string, args ...any) *ktypes.Transaction {
		encoded, err := encodeArgs(args...)
		require.NoError(t, err)
		nonce++
		tx, err := ktypes.CreateTransaction(&ktypes.ActionExecution{
			Namespace: "main",
			Action:    action,
			Arguments: [][]*ktypes.EncodedValue{encoded},
		}, genCfg.ChainID, nonce)
		require.NoError(t, err)
		require.NoError(t, tx.Sign(user))
		return tx
	}

	blocks := [][]*ktypes.Transaction{
		{newTx("add_item", int64(1), "first"), newTx("add_item", int64(2), "second")},
		{}, // an empty block
		{newTx("add_item", int64(1), "duplicate"), newTx("rename_item", int64(2), renamed)}, // the first fails
		{newTx("remove_item", int64(1))},
	}
	require.Equal(t, fixedBlocksChangedHeight-1, 2, "the renaming transaction is at the changed height")

	var res fixedBlocksResult
	var prevBlockHash ktypes.Hash
	var prevAppHash ktypes.Hash
	for i, txs := range blocks {
		height := int64(i + 1)
		blk := ktypes.NewBlock(height, prevBlockHash, prevAppHash, ktypes.Hash{}, ktypes.Hash{},
			time.Unix(1_700_000_000+height, 0), txs)
		blkID := blk.Hash()

		// park a read-only call while this block's write calls run
		var parked chan error
		if views && height == fixedBlocksParkedHeight {
			parked = make(chan error, 1)
			viewsDone.Add(1)
			go func() {
				defer viewsDone.Done()
				readTx, err := db.BeginReadTx(ctx)
				if err != nil {
					parked <- err
					return
				}
				defer readTx.Rollback(ctx)
				res, err := interp.Call(viewCtx(), readTx, "fbx", "wait", nil, nil)
				if err == nil && res.Error != nil {
					err = res.Error
				}
				parked <- err
			}()
			gate.waitEntered(t, 5*time.Second, "the parked read-only call did not start")
		}

		execRes, err := bp.ExecuteBlock(ctx, &ktypes.BlockExecRequest{
			Height:   height,
			Block:    blk,
			BlockID:  blkID,
			Proposer: leaderKey.Public(),
		}, false)
		require.NoError(t, err, "height %d", height)
		require.NoError(t, bp.Commit(ctx, &ktypes.CommitRequest{Height: height, AppHash: execRes.AppHash}), "height %d", height)

		if parked != nil {
			select {
			case err := <-parked:
				t.Fatalf("the parked read-only call returned before height %d committed: %v", height, err)
			default:
			}
			gate.open()
			select {
			case err := <-parked:
				require.NoError(t, err, "the parked read-only call")
			case <-time.After(5 * time.Second):
				t.Fatal("the parked read-only call did not return after it was released")
			}
		}

		res.appHashes = append(res.appHashes, hex.EncodeToString(execRes.AppHash[:]))
		res.txResults = append(res.txResults, execRes.TxResults)
		res.paramUpdates = append(res.paramUpdates, execRes.ParamUpdates)
		prevBlockHash, prevAppHash = blkID, execRes.AppHash
	}

	fixedBlocksHook.Store(nil)
	close(stopViews)
	waitWithin(t, &viewsDone, 30*time.Second, "the read-only calls")
	if errp := viewErr.Load(); errp != nil {
		require.NoError(t, *errp, "a read-only call failed")
	}

	res.views = map[string]int64{}
	counts.Range(func(k, v any) bool {
		res.views[k.(string)] = v.(*atomic.Int64).Load()
		return true
	})

	// the blocks ran as intended
	require.Equal(t, uint32(ktypes.CodeOk), res.txResults[0][0].Code, res.txResults[0][0].Log)
	require.Equal(t, uint32(ktypes.CodeOk), res.txResults[0][1].Code, res.txResults[0][1].Log)
	require.NotEqual(t, uint32(ktypes.CodeOk), res.txResults[2][0].Code, "the duplicate insert must fail")
	require.Equal(t, uint32(ktypes.CodeOk), res.txResults[2][1].Code, res.txResults[2][1].Log)
	require.Equal(t, uint32(ktypes.CodeOk), res.txResults[3][0].Code, res.txResults[3][0].Log)

	readTx, err := db.BeginReadTx(ctx)
	require.NoError(t, err)
	defer readTx.Rollback(ctx)
	var rows [][]any
	require.NoError(t, interp.Execute(&common.EngineContext{TxContext: &common.TxContext{
		Ctx:          ctx,
		BlockContext: &common.BlockContext{ChainContext: &common.ChainContext{NetworkParameters: &ktypes.NetworkParameters{}, MigrationParams: &common.MigrationContext{}}},
	}}, readTx, `SELECT h.height, h.items, i.name FROM hook_log h LEFT JOIN items i ON i.id = 2 ORDER BY h.height;`, nil, func(r *common.Row) error {
		rows = append(rows, r.Values)
		return nil
	}))
	require.Equal(t, [][]any{
		{int64(1), int64(2), renamed},
		{int64(2), int64(2), renamed},
		{int64(3), int64(2), renamed},
		{int64(4), int64(1), renamed},
	}, rows)

	return res
}

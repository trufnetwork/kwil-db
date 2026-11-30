//go:build pglive

package node

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	p2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	mock "github.com/libp2p/go-libp2p/p2p/net/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/common"
	"github.com/trufnetwork/kwil-db/config"
	"github.com/trufnetwork/kwil-db/core/crypto"
	"github.com/trufnetwork/kwil-db/core/crypto/auth"
	"github.com/trufnetwork/kwil-db/core/log"
	rpcclient "github.com/trufnetwork/kwil-db/core/rpc/client"
	chainclient "github.com/trufnetwork/kwil-db/core/rpc/client/chain/jsonrpc"
	userclient "github.com/trufnetwork/kwil-db/core/rpc/client/user/jsonrpc"
	ktypes "github.com/trufnetwork/kwil-db/core/types"
	"github.com/trufnetwork/kwil-db/extensions/hooks"
	"github.com/trufnetwork/kwil-db/extensions/precompiles"
	"github.com/trufnetwork/kwil-db/node/accounts"
	blockprocessor "github.com/trufnetwork/kwil-db/node/block_processor"
	"github.com/trufnetwork/kwil-db/node/consensus"
	"github.com/trufnetwork/kwil-db/node/engine/interpreter"
	"github.com/trufnetwork/kwil-db/node/mempool"
	"github.com/trufnetwork/kwil-db/node/migrations"
	"github.com/trufnetwork/kwil-db/node/pg"
	rpcserver "github.com/trufnetwork/kwil-db/node/services/jsonrpc"
	"github.com/trufnetwork/kwil-db/node/services/jsonrpc/chainsvc"
	"github.com/trufnetwork/kwil-db/node/services/jsonrpc/usersvc"
	"github.com/trufnetwork/kwil-db/node/store/memstore"
	"github.com/trufnetwork/kwil-db/node/txapp"
	"github.com/trufnetwork/kwil-db/node/voting"
)

// viewStallSchemas are the schemas TestViewCallDoesNotStallBlocks creates.
var viewStallSchemas = []string{
	"kwild_chain", "kwild_voting", "kwild_events", "kwild_migrations", "kwild_accts",
	"main", "info", "kwild_engine", "vst",
}

var (
	registerViewStallExts sync.Once
	// viewStallHookOn turns on the end-block hook of
	// TestViewCallDoesNotStallBlocks, so other tests are not affected.
	viewStallHookOn atomic.Bool
	// viewStallGate parks the VIEW method view_stall_test.wait.
	viewStallGate atomic.Pointer[parkGate]
	// viewStallBlockGate, when set, parks the end-block hook of the next
	// block once, while the block processor executes that block.
	viewStallBlockGate atomic.Pointer[parkGate]
)

// useViewStallExts registers an end-block hook that calls the engine on the
// block's transaction, as extensions such as ordered-sync do every block, and
// a precompile with a VIEW method that parks.
func useViewStallExts(t *testing.T) {
	registerViewStallExts.Do(func() {
		require.NoError(t, hooks.RegisterEndBlockHook("view_stall_test_hook", func(ctx context.Context, app *common.App, block *common.BlockContext) error {
			if !viewStallHookOn.Load() {
				return nil
			}
			if g := viewStallBlockGate.Swap(nil); g != nil {
				if err := g.park(ctx); err != nil {
					return err
				}
			}
			return app.Engine.ExecuteWithoutEngineCtx(ctx, app.DB, "SELECT 1;", nil, nil)
		}))
		require.NoError(t, precompiles.RegisterPrecompile("view_stall_test", precompiles.Precompile{
			Methods: []precompiles.Method{{
				Name:            "wait",
				AccessModifiers: []precompiles.Modifier{precompiles.PUBLIC, precompiles.VIEW},
				Handler: func(ctx *common.EngineContext, app *common.App, inputs []any, resultFn func([]any) error) error {
					g := viewStallGate.Load()
					if g == nil {
						return errors.New("no gate is set")
					}
					return g.park(ctx.TxContext.Ctx)
				},
			}},
		}))
	})
}

// within runs fn and fails the test if it does not return within d.
func within(t *testing.T, d time.Duration, what string, fn func() error) {
	t.Helper()
	res := make(chan error, 1)
	go func() { res <- fn() }()
	select {
	case err := <-res:
		require.NoError(t, err, what)
	case <-time.After(d):
		t.Fatalf("%s: did not answer within %s", what, d)
	}
}

// TestViewCallDoesNotStallBlocks runs a single node with a real engine and
// block processor, and an end-block hook that calls the engine every block.
// While a view call is parked, blocks must keep committing, with and without
// transactions, and other calls, health and the consensus parameters must
// answer in their usual time. They must also answer in their usual time while
// a block is parked in its end-block hook, during which the block processor
// holds its lock.
func TestViewCallDoesNotStallBlocks(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	useViewStallExts(t)
	viewStallHookOn.Store(true)
	t.Cleanup(func() { viewStallHookOn.Store(false) })

	mn := mock.New()
	pk1, h1 := newTestHost(t, mn, crypto.KeyTypeSecp256k1)
	bs1 := memstore.NewMemBS()
	mp1 := mempool.New(mempoolSz, maxTxSz)

	// no chain state left by an earlier run
	db1 := openFreshTestDB(t, viewStallSchemas, func(s string) bool {
		return strings.Contains(s, pg.DefaultSchemaFilterPrefix)
	})

	root1 := t.TempDir()

	gate := newParkGate()
	viewStallGate.Store(gate)
	blockGate := newParkGate()

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() {
		viewStallBlockGate.Store(nil)
		blockGate.open()
		gate.open()
		cancel()
		waitWithin(t, &wg, 30*time.Second, "the node and the calls")
	})

	privKeys, _ := newGenesis(t, []p2pcrypto.PrivKey{pk1})
	valSetList := []*ktypes.Validator{{
		AccountID: ktypes.AccountID{
			Identifier: privKeys[0].Public().Bytes(),
			KeyType:    privKeys[0].Type(),
		},
		Power: 1,
	}}

	ss := newSnapshotStore(bs1)

	_, vsReal, err := voting.NewResolutionStore(ctx, db1)
	require.NoError(t, err)

	signer := auth.GetNodeSigner(privKeys[0])

	genCfg := config.DefaultGenesisConfig()
	genCfg.Leader = ktypes.PublicKey{PublicKey: privKeys[0].Public()}
	genCfg.Validators = valSetList
	genCfg.DBOwner = "owner"

	logger := log.New(log.WithWriter(os.Stdout), log.WithLevel(log.LevelInfo), log.WithFormat(log.FormatUnstructured))

	accts, err := accounts.InitializeAccountStore(ctx, db1, log.DiscardLogger)
	require.NoError(t, err)

	migrator, err := migrations.SetupMigrator(ctx, db1, newSnapshotStore(bs1), accts, filepath.Join(root1, "migrations"),
		config.MigrationParams{}, vsReal, logger.New("MIGRATOR"))
	require.NoError(t, err)

	service := &common.Service{
		Logger:        logger.New("TXAPP"),
		GenesisConfig: genCfg,
		LocalConfig:   config.DefaultConfig(),
		Identity:      signer.CompactID(),
	}

	// a real engine, with the schema the test calls
	engTx, err := db1.BeginTx(ctx)
	require.NoError(t, err)
	interp, err := interpreter.NewInterpreter(ctx, engTx, service, accts, vsReal, nil)
	require.NoError(t, err)
	for _, stmt := range []string{
		`CREATE TABLE items (id INT PRIMARY KEY, name TEXT);`,
		`CREATE ACTION add_item($id int, $name text) public {
			INSERT INTO items (id, name) VALUES ($id, $name);
		};`,
		`CREATE ACTION count_items() public view returns (n int) {
			for $row in SELECT COUNT(*) AS n FROM items {
				return $row.n;
			}
		};`,
		`USE view_stall_test AS vst;`,
	} {
		require.NoError(t, interp.ExecuteWithoutEngineCtx(ctx, engTx, stmt, nil, nil), stmt)
	}
	require.NoError(t, engTx.Commit(ctx))

	txApp, err := txapp.NewTxApp(ctx, db1, interp, signer, nil, service, accts, vsReal)
	require.NoError(t, err)

	bp, err := blockprocessor.NewBlockProcessor(ctx, db1, txApp, accts, vsReal, ss, &mockEventStore{}, migrator, bs1, mp1, genCfg, signer, logger.New("BP1"))
	require.NoError(t, err)

	ce1, err := consensus.New(&consensus.Config{
		PrivateKey:            privKeys[0],
		Leader:                privKeys[0].Public(),
		Mempool:               mp1,
		BlockStore:            bs1,
		BlockProcessor:        bp,
		Logger:                logger.New("CE1"),
		ProposeTimeout:        1 * time.Second,
		EmptyBlockTimeout:     1 * time.Second,
		BlockProposalInterval: 1 * time.Second,
		BlockAnnInterval:      3 * time.Second,
		BroadcastTxTimeout:    15 * time.Second,
		DB:                    db1,
	})
	require.NoError(t, err)
	defaultConfigSet := config.DefaultConfig()

	ps, err := NewP2PService(ctx, &P2PServiceConfig{
		PrivKey: privKeys[0],
		RootDir: root1,
		ChainID: genCfg.ChainID,
		KwilCfg: defaultConfigSet,
		Logger:  logger.New("P2P"),
	}, h1)
	require.NoError(t, err)

	node1, err := NewNode(&Config{
		ChainID:     genCfg.ChainID,
		RootDir:     root1,
		PrivKey:     privKeys[0],
		Logger:      logger.New("NODE1"),
		P2P:         &defaultConfigSet.P2P,
		Mempool:     mp1,
		BlockStore:  bs1,
		Consensus:   ce1,
		Snapshotter: ss,
		DBConfig:    &defaultConfigSet.DB,
		Statesync:   &defaultConfigSet.StateSync,
		BlockProc:   bp, // the real block processor, as the app wires it
		P2PService:  ps,
	})
	require.NoError(t, err)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer os.RemoveAll(node1.Dir())
		node1.Start(ctx)
	}()

	// the RPC services, as the app serves them
	userSvc := usersvc.NewService(db1, interp, node1, bp, vsReal, migrator, logger.New("USER"),
		usersvc.WithReadTxTimeout(60*time.Second),
		usersvc.WithBlockAgeHealth(6*time.Second),
	)
	rpcSrv, err := rpcserver.NewServer("127.0.0.1:0", logger.New("RPC"),
		rpcserver.WithTimeout(60*time.Second), rpcserver.WithServerInfo(&usersvc.SpecInfo))
	require.NoError(t, err)
	rpcSrv.RegisterSvc(userSvc)
	rpcSrv.RegisterSvc(chainsvc.NewService(logger.New("CHAIN"), node1, vsReal, genCfg))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = rpcSrv.ServeOn(ctx, ln)
	}()

	rpcURL, err := url.Parse("http://" + ln.Addr().String())
	require.NoError(t, err)
	users := userclient.NewClient(rpcURL)
	chain := chainclient.NewClient(rpcURL)

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.GreaterOrEqual(c, node1.BlockHeight(), int64(2))
	}, 20*time.Second, 100*time.Millisecond)

	// park a view call
	parked := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		msg, err := ktypes.CreateCallMessage(&ktypes.ActionCall{Namespace: "vst", Action: "wait"}, nil, nil)
		if err != nil {
			parked <- err
			return
		}
		callCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		res, err := users.Call(callCtx, msg)
		if err == nil && res.Error != nil {
			err = errors.New(*res.Error)
		}
		parked <- err
	}()
	select {
	case <-gate.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the view call did not start")
	}

	// an empty block commits while the view is parked
	start := node1.BlockHeight()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Greater(c, node1.BlockHeight(), start)
	}, 6*time.Second, 50*time.Millisecond, "no block committed while a view call ran")
	_, emptyBlk, _, err := bs1.GetByHeight(start + 1)
	require.NoError(t, err)
	require.Empty(t, emptyBlk.Txns)

	// a block carrying a transaction commits while the view is parked
	userKey, _, err := crypto.GenerateEd25519Key(nil)
	require.NoError(t, err)
	userSigner := auth.GetUserSigner(userKey)
	args, err := encodeArgs(int64(1), "first")
	require.NoError(t, err)
	tx, err := ktypes.CreateTransaction(&ktypes.ActionExecution{
		Namespace: "main",
		Action:    "add_item",
		Arguments: [][]*ktypes.EncodedValue{args},
	}, genCfg.ChainID, 1)
	require.NoError(t, err)
	require.NoError(t, tx.Sign(userSigner))
	txHash, err := users.Broadcast(ctx, tx, rpcclient.BroadcastWaitAccept)
	require.NoError(t, err)

	var txHeight int64
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		res, err := users.TxQuery(ctx, txHash)
		if assert.NoError(c, err) && assert.NotNil(c, res.Result) {
			assert.Positive(c, res.Height)
			assert.Equal(c, uint32(ktypes.CodeOk), res.Result.Code, res.Result.Log)
			txHeight = res.Height
		}
	}, 6*time.Second, 50*time.Millisecond, "the transaction did not commit while a view call ran")
	_, txBlk, _, err := bs1.GetByHeight(txHeight)
	require.NoError(t, err)
	require.Len(t, txBlk.Txns, 1)

	// another view call, health and the consensus parameters answer in
	// their usual time
	checkReads := func(when string) {
		t.Helper()
		within(t, time.Second, "user.call "+when, func() error {
			msg, err := ktypes.CreateCallMessage(&ktypes.ActionCall{Namespace: "main", Action: "count_items"}, nil, nil)
			if err != nil {
				return err
			}
			res, err := users.Call(ctx, msg)
			if err != nil {
				return err
			}
			if res.Error != nil {
				return errors.New(*res.Error)
			}
			if len(res.QueryResult.Values) != 1 || fmt.Sprint(res.QueryResult.Values[0][0]) != "1" {
				return fmt.Errorf("unexpected result %v", res.QueryResult.Values)
			}
			return nil
		})

		within(t, time.Second, "GET /api/v1/health/user "+when, func() error {
			client := &http.Client{Timeout: time.Second}
			resp, err := client.Get(rpcURL.JoinPath("/api/v1/health/user").String())
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("status %d", resp.StatusCode)
			}
			return nil
		})

		within(t, time.Second, "chain.consensus_params "+when, func() error {
			params, err := chain.ConsensusParams(ctx)
			if err != nil {
				return err
			}
			// the migration status is not sent in JSON
			want := genCfg.NetworkParameters.Clone()
			want.MigrationStatus = params.MigrationStatus
			if params.MigrationStatus != "" || !params.Equals(want) {
				return fmt.Errorf("got %v, want the genesis parameters %v", params, genCfg.NetworkParameters)
			}
			return nil
		})
	}
	checkReads("while a view call runs")

	// park the next block in its end-block hook, where the block processor
	// holds its lock, and read again
	viewStallBlockGate.Store(blockGate)
	blockGate.waitEntered(t, 6*time.Second, "no block reached the end-block hook")
	parkedHeight := node1.BlockHeight()
	checkReads("while a block executes")
	require.Equal(t, parkedHeight, node1.BlockHeight(), "the parked block committed before it was released")
	blockGate.open()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Greater(c, node1.BlockHeight(), parkedHeight)
	}, 6*time.Second, 50*time.Millisecond, "the parked block did not commit after it was released")

	// the view call was parked the whole time
	select {
	case err := <-parked:
		t.Fatalf("the view call returned early: %v", err)
	default:
	}

	gate.open()
	select {
	case err := <-parked:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the view call did not return after it was released")
	}
}

// encodeArgs encodes action arguments for a transaction.
func encodeArgs(vals ...any) ([]*ktypes.EncodedValue, error) {
	args := make([]*ktypes.EncodedValue, len(vals))
	for i, v := range vals {
		ev, err := ktypes.EncodeValue(v)
		if err != nil {
			return nil, err
		}
		args[i] = ev
	}
	return args, nil
}

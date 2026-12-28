//go:build pglive

package consensus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trufnetwork/kwil-db/core/crypto"
	"github.com/trufnetwork/kwil-db/core/crypto/auth"
	"github.com/trufnetwork/kwil-db/core/log"
	ktypes "github.com/trufnetwork/kwil-db/core/types"
	blockprocessor "github.com/trufnetwork/kwil-db/node/block_processor"
	"github.com/trufnetwork/kwil-db/node/mempool"
	"github.com/trufnetwork/kwil-db/node/store"
	"github.com/trufnetwork/kwil-db/node/types"
	"github.com/trufnetwork/kwil-db/node/types/sql"

	"github.com/stretchr/testify/require"
)

// Test that RecheckTxs is called when ErrBlkNotFound occurs during block sync
func TestReplayBlockFromNetwork_CallsRecheckTxsOnErrBlkNotFound(t *testing.T) {
	ctx := context.Background()

	// Create a minimal consensus engine with just the required components
	mp := mempool.New(1000000, 100000) // 1MB mempool, 100KB max tx size

	// Track RecheckTxs calls
	recheckCalled := false

	// Create a mock block processor that tracks RecheckTxs calls
	mockBP := &testBlockProcessor{
		recheckTxsFunc: func(ctx context.Context, height int64, timestamp time.Time) error {
			recheckCalled = true
			return nil
		},
	}

	ce := &ConsensusEngine{
		mempool:        mp,
		blockProcessor: mockBP,
		log:            log.DiscardLogger, // Use discard logger for tests
	}

	// Initialize state info for lastBlockInternal
	now := time.Now()
	ce.stateInfo.lastCommit.blk = &ktypes.Block{
		Header: &ktypes.BlockHeader{
			Height:    1,
			Timestamp: now,
		},
	}
	ce.stateInfo.lastCommit.height = 1

	// Initialize state.lc which is needed by lastBlockInternal
	ce.state.lc = &lastCommit{
		blk: &ktypes.Block{
			Header: &ktypes.BlockHeader{
				Height:    1,
				Timestamp: now,
			},
		},
		height: 1,
	}

	// Mock block requester to return ErrBlkNotFound
	ce.blkRequester = func(ctx context.Context, height int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		return types.Hash{}, nil, nil, 0, nil, types.ErrBlkNotFound
	}

	// Call replayBlockFromNetwork - this should trigger our fix
	err := ce.replayBlockFromNetwork(ctx)
	require.NoError(t, err)

	// Verify RecheckTxs was called
	require.True(t, recheckCalled, "RecheckTxs should be called when ErrBlkNotFound occurs")
}

// Test that RecheckTxs is also called for ErrNotFound
func TestReplayBlockFromNetwork_CallsRecheckTxsOnErrNotFound(t *testing.T) {
	ctx := context.Background()

	mp := mempool.New(1000000, 100000)

	recheckCalled := false
	mockBP := &testBlockProcessor{
		recheckTxsFunc: func(ctx context.Context, height int64, timestamp time.Time) error {
			recheckCalled = true
			return nil
		},
	}

	ce := &ConsensusEngine{
		mempool:        mp,
		blockProcessor: mockBP,
		log:            log.DiscardLogger, // Use discard logger for tests
	}

	now := time.Now()
	ce.stateInfo.lastCommit.blk = &ktypes.Block{
		Header: &ktypes.BlockHeader{
			Height:    1,
			Timestamp: now,
		},
	}
	ce.stateInfo.lastCommit.height = 1

	// Initialize state.lc which is needed by lastBlockInternal
	ce.state.lc = &lastCommit{
		blk: &ktypes.Block{
			Header: &ktypes.BlockHeader{
				Height:    1,
				Timestamp: now,
			},
		},
		height: 1,
	}

	// Mock block requester to return ErrNotFound
	ce.blkRequester = func(ctx context.Context, height int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		return types.Hash{}, nil, nil, 0, nil, types.ErrNotFound
	}

	err := ce.replayBlockFromNetwork(ctx)
	require.NoError(t, err)

	require.True(t, recheckCalled, "RecheckTxs should be called when ErrNotFound occurs")
}

// Test that with stale transactions in mempool, they get removed by RecheckTxs
func TestReplayBlockFromNetwork_RemovesStaleTransactions(t *testing.T) {
	ctx := context.Background()

	mp := mempool.New(1000000, 100000)

	// Add a test transaction to mempool
	testTx := createTestTransaction()
	err := mp.Store(testTx)
	require.NoError(t, err)

	// Verify transaction is in mempool
	require.True(t, mp.Have(testTx.Hash()))

	// Mock block processor that simulates RecheckTxs removing invalid transactions
	mockBP := &testBlockProcessor{
		recheckTxsFunc: func(ctx context.Context, height int64, timestamp time.Time) error {
			// Simulate removing the stale transaction
			mp.Remove(testTx.Hash())
			return nil
		},
	}

	ce := &ConsensusEngine{
		mempool:        mp,
		blockProcessor: mockBP,
		log:            log.DiscardLogger, // Use discard logger for tests
	}

	now := time.Now()
	ce.stateInfo.lastCommit.blk = &ktypes.Block{
		Header: &ktypes.BlockHeader{
			Height:    1,
			Timestamp: now,
		},
	}
	ce.stateInfo.lastCommit.height = 1

	// Initialize state.lc which is needed by lastBlockInternal
	ce.state.lc = &lastCommit{
		blk: &ktypes.Block{
			Header: &ktypes.BlockHeader{
				Height:    1,
				Timestamp: now,
			},
		},
		height: 1,
	}

	ce.blkRequester = func(ctx context.Context, height int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		return types.Hash{}, nil, nil, 0, nil, types.ErrBlkNotFound
	}

	// Call replayBlockFromNetwork
	err = ce.replayBlockFromNetwork(ctx)
	require.NoError(t, err)

	// Verify transaction was removed from mempool
	require.False(t, mp.Have(testTx.Hash()), "Stale transaction should be removed from mempool")
}

// Helper function to create a test transaction
func createTestTransaction() *types.Tx {
	tx := &ktypes.Transaction{
		Body: &ktypes.TransactionBody{
			PayloadType: "test",
			Payload:     []byte("test payload"),
			Fee:         big.NewInt(1000),
			Nonce:       1,
		},
		Signature: &auth.Signature{
			Data: []byte("fake signature"),
			Type: "secp256k1",
		},
		Sender: []byte("test sender"),
	}

	return types.NewTx(tx)
}

// Minimal mock block processor for testing. Every block runs to the zero app
// hash with no parameter updates, unless execute says otherwise.
type testBlockProcessor struct {
	recheckTxsFunc func(ctx context.Context, height int64, timestamp time.Time) error
	// execute is called with the number of each execution, counting from 1,
	// and gives the app hash the block runs to, or the error that fails it.
	execute      func(n int32) (ktypes.Hash, error)
	verify       func(blk *ktypes.Block) error // accepts any block if nil
	rollbackErr  error
	executions   atomic.Int32
	rollbacks    atomic.Int32
	params       *ktypes.NetworkParameters // the zero parameters if nil
	validators   []*ktypes.Validator
	onValidators func() // called for each GetValidators
}

func (bp *testBlockProcessor) RecheckTxs(ctx context.Context, height int64, timestamp time.Time) error {
	if bp.recheckTxsFunc != nil {
		return bp.recheckTxsFunc(ctx, height, timestamp)
	}
	return nil
}

// Implement other required methods with minimal stubs
func (bp *testBlockProcessor) InitChain(ctx context.Context) (int64, []byte, error) {
	return 0, nil, nil
}
func (bp *testBlockProcessor) SetCallbackFns(applyBlockFn blockprocessor.BroadcastTxFn, addPeer, removePeer func(string) error) {
}
func (bp *testBlockProcessor) PrepareProposal(ctx context.Context, txs []*types.Tx) ([]*ktypes.Transaction, []*ktypes.Transaction, error) {
	return nil, nil, nil
}
func (bp *testBlockProcessor) VerifyTxSignatures(blk *ktypes.Block) error {
	if bp.verify != nil {
		return bp.verify(blk)
	}
	return nil
}
func (bp *testBlockProcessor) ExecuteBlock(ctx context.Context, req *ktypes.BlockExecRequest, syncing bool) (*ktypes.BlockExecResult, error) {
	n := bp.executions.Add(1)
	if bp.execute == nil {
		return &ktypes.BlockExecResult{}, nil
	}
	appHash, err := bp.execute(n)
	if err != nil {
		return nil, err
	}
	return &ktypes.BlockExecResult{AppHash: appHash}, nil
}
func (bp *testBlockProcessor) Commit(ctx context.Context, req *ktypes.CommitRequest) error {
	return nil
}
func (bp *testBlockProcessor) Rollback(ctx context.Context, height int64, appHash ktypes.Hash) error {
	bp.rollbacks.Add(1)
	return bp.rollbackErr
}
func (bp *testBlockProcessor) Close() error { return nil }
func (bp *testBlockProcessor) CheckTx(ctx context.Context, tx *types.Tx, height int64, blockTime time.Time, recheck bool) error {
	return nil
}
func (bp *testBlockProcessor) GetValidators() []*ktypes.Validator {
	if bp.onValidators != nil {
		bp.onValidators()
	}
	return bp.validators
}
func (bp *testBlockProcessor) ConsensusParams() *ktypes.NetworkParameters {
	if bp.params != nil {
		return bp.params
	}
	return &ktypes.NetworkParameters{}
}
func (bp *testBlockProcessor) CommittedConsensusParams() *ktypes.NetworkParameters {
	if bp.params != nil {
		return bp.params
	}
	return &ktypes.NetworkParameters{}
}
func (bp *testBlockProcessor) BlockExecutionStatus() *ktypes.BlockExecutionStatus {
	return &ktypes.BlockExecutionStatus{}
}
func (bp *testBlockProcessor) HasEvents() bool { return false }
func (bp *testBlockProcessor) StateHashes() *blockprocessor.StateHashes {
	return &blockprocessor.StateHashes{}
}

// logLine finds the JSON log record with the given msg in a captured log.
func logLine(t *testing.T, captured, msg string) map[string]any {
	t.Helper()
	for _, raw := range strings.Split(strings.TrimSpace(captured), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(raw), &rec); err != nil {
			t.Fatalf("log line is not JSON: %s", raw)
		}
		if rec["msg"] == msg {
			return rec
		}
	}
	t.Fatalf("no %q line in the captured log:\n%s", msg, captured)
	return nil
}

// nanos reads a duration field, which the JSON handler writes as nanoseconds.
func nanos(t *testing.T, rec map[string]any, key string) time.Duration {
	t.Helper()
	v, ok := rec[key].(float64)
	if !ok {
		t.Fatalf("%q is %T, not a duration: %v", key, rec[key], rec[key])
	}
	return time.Duration(v)
}

// Test that a catch-up run reports where its time went, rather than one
// combined rate that cannot tell a slow link from a slow apply.
func TestReplayBlockFromNetwork_ReportsWhereTheTimeWent(t *testing.T) {
	ctx := context.Background()

	var captured bytes.Buffer
	ce := &ConsensusEngine{
		mempool:        mempool.New(1000000, 100000),
		blockProcessor: &testBlockProcessor{},
		log:            log.New(log.WithWriter(&captured), log.WithFormat(log.FormatJSON)),
	}

	now := time.Now()
	blk := &ktypes.Block{Header: &ktypes.BlockHeader{Height: 1, Timestamp: now}}
	ce.stateInfo.lastCommit.blk = blk
	ce.stateInfo.lastCommit.height = 1
	ce.state.lc = &lastCommit{blk: blk, height: 1}

	// One slow request, which comes back empty and ends the sync. Nothing is
	// applied, so the whole run is network time and the split has to say so.
	const requestTook = 40 * time.Millisecond
	ce.blkRequester = func(ctx context.Context, height int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		time.Sleep(requestTook)
		return types.Hash{}, nil, nil, 0, nil, types.ErrBlkNotFound
	}

	require.NoError(t, ce.replayBlockFromNetwork(ctx))

	done := logLine(t, captured.String(), "Block sync completed")
	network, apply, elapsed := nanos(t, done, "network"), nanos(t, done, "apply"), nanos(t, done, "elapsed")

	require.GreaterOrEqual(t, network, requestTook,
		"the request that ended the sync still cost its round trip and has to be counted")
	require.Zero(t, apply, "no block was applied, so no time belongs to apply")
	require.LessOrEqual(t, network, elapsed, "the split cannot exceed the run it is splitting")
}

// replayEngine is a consensus engine at height 1 with just enough to run
// replayBlockFromNetwork, fetching through fetch.
func replayEngine(prefetchBytes int64, fetch BlkRequester, recheck func()) *ConsensusEngine {
	now := time.Now()
	blk := &ktypes.Block{Header: &ktypes.BlockHeader{Height: 1, Timestamp: now}}
	ce := &ConsensusEngine{
		mempool: mempool.New(1000000, 100000),
		blockProcessor: &testBlockProcessor{
			recheckTxsFunc: func(context.Context, int64, time.Time) error {
				if recheck != nil {
					recheck()
				}
				return nil
			},
		},
		log:           log.DiscardLogger,
		blkRequester:  fetch,
		prefetchBytes: prefetchBytes,
	}
	ce.stateInfo.height = 1 // so replay starts at 2
	ce.stateInfo.lastCommit.blk = blk
	ce.stateInfo.lastCommit.height = 1
	ce.state.lc = &lastCommit{blk: blk, height: 1}
	return ce
}

// replayWithin runs replay, failing the test rather than hanging it if replay
// does not return in time.
func replayWithin(t *testing.T, ce *ConsensusEngine, limit time.Duration) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- ce.replayBlockFromNetwork(context.Background()) }()
	select {
	case err := <-done:
		return err
	case <-time.After(limit):
		t.Fatalf("replay did not return within %v", limit)
		return nil
	}
}

// A node already at the tip runs replay on every catch-up tick. With prefetch
// on, the tick has to end the way it did before, on the one request it made.
func TestReplayBlockFromNetwork_PrefetchAsksOnceWhenInSync(t *testing.T) {
	var asked atomic.Int32
	var rechecked bool
	ce := replayEngine(1<<20, func(context.Context, int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		asked.Add(1)
		return types.Hash{}, nil, nil, 1, nil, types.ErrBlkNotFound
	}, func() { rechecked = true })

	require.NoError(t, replayWithin(t, ce, 10*time.Second))
	require.True(t, rechecked, "the end of sync still rechecks the mempool")
	require.EqualValues(t, 1, asked.Load())
}

// The prefetcher fetches the next blocks while a block applies, and belongs
// to the replay that started it. applyBlock takes ce.state.mtx before anything
// else, so holding it keeps block 2 waiting to apply: the workers have to get
// on without it, which is the spec's rule that they never touch it. Then block
// 2 turns out not to be a block. Every request out is over before the peer
// that sent it is held back, so no late answer from that peer undoes the hold,
// and when replay returns, having found nobody with block 2 on asking again,
// no request outlives it.
func TestReplayBlockFromNetwork_PrefetchRunsDuringApplyAndStopsWithIt(t *testing.T) {
	var asked, active, rejected atomic.Int32
	activeAtReject := int32(-1)
	ce := replayEngine(1<<20, func(ctx context.Context, h int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		n := asked.Add(1)
		if h == 2 {
			if n > 1 {
				return types.Hash{}, nil, nil, 0, nil, types.ErrBlkNotFound
			}
			// Peers are at 100, so the prefetcher starts on 3 onwards.
			return types.Hash{2}, []byte("not a block"), &ktypes.CommitInfo{}, 100, func() {
				rejected.Add(1)
				activeAtReject = active.Load()
			}, nil
		}
		active.Add(1)
		defer active.Add(-1)
		<-ctx.Done() // a peer that never answers
		return types.Hash{}, nil, nil, 0, nil, ctx.Err()
	}, nil)

	ce.state.mtx.Lock()
	var sawAll atomic.Bool
	go func() {
		defer ce.state.mtx.Unlock()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if active.Load() == prefetchWorkers {
				sawAll.Store(true)
				return
			}
		}
	}()

	require.NoError(t, replayWithin(t, ce, 10*time.Second))
	require.True(t, sawAll.Load(), "the next blocks were on their way while block 2 waited to apply")
	require.EqualValues(t, 1, rejected.Load())
	require.Zero(t, activeAtReject, "the prefetcher had stopped when the peer was held back")
	require.Zero(t, active.Load(), "no request outlives the replay")

	sent := asked.Load()
	time.Sleep(20 * time.Millisecond)
	require.Equal(t, sent, asked.Load(), "and none is sent after it")
}

// After a bad block, prefetch starts over from it: the block is asked for
// again, and once it arrives the workers fetch past it as before. Here block 2
// comes back bad twice, and the second time it has to wait to apply until a
// worker is asking for a block past it.
func TestReplayBlockFromNetwork_PrefetchesAgainAfterABadBlock(t *testing.T) {
	var asked, active, rejected atomic.Int32
	var sawWorker atomic.Bool
	var ce *ConsensusEngine
	ce = replayEngine(1<<20, func(ctx context.Context, h int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		if h > 2 {
			active.Add(1)
			defer active.Add(-1)
			<-ctx.Done()
			return types.Hash{}, nil, nil, 0, nil, ctx.Err()
		}
		if asked.Add(1) > 2 {
			return types.Hash{}, nil, nil, 0, nil, types.ErrBlkNotFound
		}
		return types.Hash{2}, []byte("not a block"), &ktypes.CommitInfo{}, 100, func() {
			if rejected.Add(1) > 1 {
				return
			}
			// Before block 2 is asked for again, hold its apply until a worker
			// is out past it.
			ce.state.mtx.Lock()
			go func() {
				defer ce.state.mtx.Unlock()
				for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
					if active.Load() > 0 {
						sawWorker.Store(true)
						return
					}
				}
			}()
		}, nil
	}, nil)

	require.NoError(t, replayWithin(t, ce, 10*time.Second))
	require.EqualValues(t, 2, rejected.Load())
	require.True(t, sawWorker.Load(), "the workers fetched past block 2 again")
}

// badBlockThenNone answers the first bad requests for block 2 with bytes that
// are no block, each with a reject that counts in rejected, and then says
// nobody has it, which ends the replay. It knows of no block past 2.
func badBlockThenNone(bad int32, asked, rejected *atomic.Int32) BlkRequester {
	return func(ctx context.Context, h int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		if h != 2 || asked.Add(1) > bad {
			return types.Hash{}, nil, nil, 0, nil, types.ErrBlkNotFound
		}
		return types.Hash{2}, []byte("not a block"), &ktypes.CommitInfo{}, 0, func() { rejected.Add(1) }, nil
	}
}

// A block that is not the one the validators committed is the peer's doing.
// It holds that peer back, and the block is asked for again, with prefetch
// off and on. None of it runs.
func TestReplayBlockFromNetwork_AsksAgainForABadBlock(t *testing.T) {
	for _, prefetch := range []int64{0, 1 << 20} {
		t.Run(fmt.Sprintf("prefetch %d", prefetch), func(t *testing.T) {
			var asked, rejected atomic.Int32
			ce := replayEngine(prefetch, badBlockThenNone(1, &asked, &rejected), nil)

			require.NoError(t, replayWithin(t, ce, 10*time.Second))
			require.EqualValues(t, 1, rejected.Load())
			require.EqualValues(t, 2, asked.Load(), "block 2 was asked for again")
			require.Zero(t, ce.stateInfo.hasBlock.Load(), "no block reached processing")
		})
	}
}

// Asking again backs off, as a failed request does, so a peer that keeps
// sending bad blocks is not asked in a tight loop.
func TestReplayBlockFromNetwork_BacksOffBetweenBadBlocks(t *testing.T) {
	var asked, rejected atomic.Int32
	ce := replayEngine(0, badBlockThenNone(3, &asked, &rejected), nil)

	t0 := time.Now()
	require.NoError(t, replayWithin(t, ce, 20*time.Second))
	require.EqualValues(t, 3, rejected.Load())
	require.GreaterOrEqual(t, time.Since(t0), 3*250*time.Millisecond, "each of the three waits at least the backoff's minimum")
}

// A block the validators did commit, which does not follow the chain this
// node has, fails on this node's side: asking another peer would get the same
// block. It stays fatal, and no peer is held back for it.
func TestReplayBlockFromNetwork_ABlockThatDoesNotFollowStaysFatal(t *testing.T) {
	key := newKey(t)
	blk := testBlock(2) // PrevHash is not the hash of this node's block 1
	ci := signedBy(t, blk.Hash(), ktypes.Hash{9}, key)
	var rejected atomic.Int32
	ce := replayEngine(0, func(ctx context.Context, h int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		return blk.Hash(), ktypes.EncodeBlock(blk), ci, 2, func() { rejected.Add(1) }, nil
	}, nil)
	ce.validatorSet = committedEngine(key).validatorSet
	ce.stateInfo.hasBlock.Store(1)

	err := replayWithin(t, ce, 10*time.Second)
	require.ErrorContains(t, err, "failed to apply block at height: 2")
	require.ErrorContains(t, err, "prevBlockHash mismatch")
	require.NotErrorIs(t, err, errUncommittedBlock)
	require.Zero(t, rejected.Load())
}

// followingBlock is block 2 as it follows replayEngine's block 1, signed by
// key, whose commit info says the block runs to appHash. testBlockProcessor
// runs every block to the zero app hash with no parameter updates. It also
// gives ce what running a block needs.
func followingBlock(t *testing.T, ce *ConsensusEngine, key crypto.PrivateKey, appHash ktypes.Hash) (*ktypes.Block, *ktypes.CommitInfo) {
	t.Helper()
	ce.stateInfo.hasBlock.Store(ce.state.lc.height)
	ce.catchupTimeout = time.Hour
	ce.catchupTicker = time.NewTicker(ce.catchupTimeout)
	t.Cleanup(ce.catchupTicker.Stop)
	ce.validatorSet = committedEngine(key).validatorSet
	blk := ktypes.NewBlock(2, ce.state.lc.blkHash, ce.state.lc.appHash, ce.validatorSetHash(),
		ce.blockProcessor.ConsensusParams().Hash(), time.Unix(1729723555, 0), nil)
	return blk, signedBy(t, blk.Hash(), appHash, key)
}

// changeUpdates puts updates in ci that its block does not make. The votes in
// a commit info are for the app hash, which covers the block's updates, but not
// for the commit info's own lists of them, so ci still has the votes it needs.
func changeUpdates(t *testing.T, ci *ktypes.CommitInfo) {
	pub := newKey(t).Public()
	ci.ParamUpdates = ktypes.ParamUpdates{ktypes.ParamNameMaxBlockSize: int64(5)}
	ci.ValidatorUpdates = []*ktypes.Validator{{
		AccountID: ktypes.AccountID{Identifier: pub.Bytes(), KeyType: pub.Type()},
		Power:     1,
	}}
}

// requireOwnUpdates checks that ce committed block 2 and kept the updates that
// the block made, which are none.
func requireOwnUpdates(t *testing.T, ce *ConsensusEngine) {
	t.Helper()
	require.Empty(t, ce.haltChan, "the node goes on")
	require.EqualValues(t, 2, ce.lastCommitHeight())
	_, _, stored, err := ce.blockStore.GetByHeight(2)
	require.NoError(t, err)
	require.Len(t, stored.Votes, 1)
	require.Empty(t, stored.ParamUpdates)
	require.Empty(t, stored.ValidatorUpdates)
}

// A block fetched with changed updates is the right block, so it is applied,
// with the updates this node computed.
func TestReplayBlockFromNetwork_KeepsItsOwnUpdates(t *testing.T) {
	var blk *ktypes.Block
	var ci *ktypes.CommitInfo
	ce := committingEngine(t, &testBlockProcessor{}, func(ctx context.Context, h int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		if h != 2 {
			return types.Hash{}, nil, nil, 0, nil, types.ErrBlkNotFound
		}
		return blk.Hash(), ktypes.EncodeBlock(blk), ci, 2, func() {}, nil
	})
	blk, ci = followingBlock(t, ce, newKey(t), ktypes.Hash{})
	changeUpdates(t, ci)

	require.NoError(t, replayWithin(t, ce, 10*time.Second))
	requireOwnUpdates(t, ce)
}

// The same goes for a block that is announced.
func TestCommitBlockKeepsItsOwnUpdates(t *testing.T) {
	ce := committingEngine(t, &testBlockProcessor{}, nil)
	blk, ci := followingBlock(t, ce, newKey(t), ktypes.Hash{})
	changeUpdates(t, ci)

	require.NoError(t, ce.commitBlock(context.Background(), blk, ci, blk.Hash(), func() {}))
	requireOwnUpdates(t, ce)
	require.NotEmpty(t, ci.ParamUpdates, "the commit info may be in use elsewhere and stays as it is")
}

// A block is not wanted, and so neither fetched nor announced on, without the
// votes of the validators. That goes for every role.
func TestAcceptCommitNeedsTheVotes(t *testing.T) {
	ce := committingEngine(t, &testBlockProcessor{}, nil)
	blk, ci := followingBlock(t, ce, newKey(t), ktypes.Hash{})
	noVotes := &ktypes.CommitInfo{AppHash: ci.AppHash}
	for _, role := range []types.Role{types.RoleSentry, types.RoleValidator, types.RoleLeader} {
		ce.role.Store(role)
		require.False(t, ce.AcceptCommit(2, blk.Hash(), blk.Header, noVotes, nil), role)
		require.False(t, ce.AcceptCommit(2, blk.Hash(), blk.Header, signedBy(t, blk.Hash(), ci.AppHash, newKey(t)), nil), role)
		require.True(t, ce.AcceptCommit(2, blk.Hash(), blk.Header, ci, nil), role)
	}
}

// Each validator has one vote, so one listed again does not make a majority.
func TestVerifyVotesTakesOneVotePerValidator(t *testing.T) {
	v1, v2, v3 := newKey(t), newKey(t), newKey(t)
	ce, id := committedEngine(v1, v2, v3), ktypes.Hash{8}
	require.NoError(t, ce.verifyVotes(signedBy(t, id, ktypes.Hash{9}, v1, v2), id))
	require.ErrorContains(t, ce.verifyVotes(signedBy(t, id, ktypes.Hash{9}, v1), id), "not enough acks")
	require.ErrorContains(t, ce.verifyVotes(signedBy(t, id, ktypes.Hash{9}, v1, v1), id), "more than one vote")
}

// The announcement of the next block is checked against the validators the last
// one left, so they are in place by the time its height is.
func TestCommitSetsTheValidatorsBeforeTheHeight(t *testing.T) {
	var ce *ConsensusEngine
	var seen []int64
	ce = committingEngine(t, &testBlockProcessor{onValidators: func() {
		seen = append(seen, ce.stateInfo.height)
	}}, nil)
	blk, ci := followingBlock(t, ce, newKey(t), ktypes.Hash{})
	require.NoError(t, ce.commitBlock(context.Background(), blk, ci, blk.Hash(), func() {}))
	require.Equal(t, []int64{1}, seen)
	require.EqualValues(t, 2, ce.stateInfo.height)
}

// What a peer sends as a key is not repeated in full.
func TestVerifyVotesKeepsItsErrorsShort(t *testing.T) {
	ce := committedEngine(newKey(t))
	ci := signedBy(t, ktypes.Hash{8}, ktypes.Hash{9}, newKey(t))
	ci.Votes[0].Signature.PubKey = make([]byte, 5000)
	err := ce.verifyVotes(ci, ktypes.Hash{8})
	require.ErrorContains(t, err, "non-validator")
	require.Less(t, len(err.Error()), 200)
}

// Announcements are looked at while blocks are committed, which can change the
// validators.
func TestAcceptCommitWhileTheValidatorsChange(t *testing.T) {
	key := newKey(t)
	pub := key.Public()
	bp := &testBlockProcessor{validators: []*ktypes.Validator{{
		AccountID: ktypes.AccountID{Identifier: pub.Bytes(), KeyType: pub.Type()},
		Power:     1,
	}}}
	ce := committingEngine(t, bp, nil)
	blk, ci := followingBlock(t, ce, key, ktypes.Hash{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			ce.updateValidatorSetAndRole()
		}
	}()
	for range 200 {
		require.True(t, ce.AcceptCommit(2, blk.Hash(), blk.Header, ci, nil))
	}
	<-done
}

// The votes come first here too: nothing in a block is looked at without them.
func TestCommitBlockLooksAtTheVotesBeforeTheBlock(t *testing.T) {
	ce := committingEngine(t, &testBlockProcessor{}, nil)
	good, _ := followingBlock(t, ce, newKey(t), ktypes.Hash{})
	hdr := good.Header
	bad := ktypes.NewBlock(2, hdr.PrevHash, hdr.PrevAppHash, ktypes.Hash{1}, hdr.NetworkParamsHash, hdr.Timestamp, nil)

	err := ce.commitBlock(context.Background(), bad, &ktypes.CommitInfo{}, bad.Hash(), func() {})
	require.ErrorContains(t, err, "verifying votes")
	require.EqualValues(t, 1, ce.stateInfo.hasBlock.Load())
}

// A validator that has run a block already checks the votes of the commit info
// before it compares app hashes, and still takes the right one after.
func TestCommitBlockChecksTheVotesFirst(t *testing.T) {
	ctx, key := context.Background(), newKey(t)
	ranBlock := func(t *testing.T) (*ConsensusEngine, *ktypes.Block, *ktypes.CommitInfo) {
		ce := committingEngine(t, &testBlockProcessor{}, nil)
		blk, ci := followingBlock(t, ce, key, ktypes.Hash{})
		ce.role.Store(types.RoleValidator)
		ce.state.blkProp = &blockProposal{height: 2, blkHash: blk.Hash(), blk: blk}
		ce.state.blockRes = &blockResult{}
		return ce, blk, ci
	}

	t.Run("without votes", func(t *testing.T) {
		ce, blk, ci := ranBlock(t)
		noVotes := &ktypes.CommitInfo{AppHash: ktypes.Hash{7}}
		require.ErrorContains(t, ce.commitBlock(ctx, blk, noVotes, blk.Hash(), func() {}), "verifying votes")
		require.Empty(t, ce.haltChan)

		changeUpdates(t, ci)
		require.NoError(t, ce.commitBlock(ctx, blk, ci, blk.Hash(), func() {}))
		requireOwnUpdates(t, ce)
	})

	t.Run("votes for another app hash", func(t *testing.T) {
		ce, blk, _ := ranBlock(t)
		require.NoError(t, ce.commitBlock(ctx, blk, signedBy(t, blk.Hash(), ktypes.Hash{7}, key), blk.Hash(), func() {}))
		require.Contains(t, <-ce.haltChan, "Incorrect AppHash")
		require.EqualValues(t, 1, ce.lastCommitHeight())
	})
}

// A block the validators committed that runs to another app hash is this
// node's divergence, not the peer's doing, and stays fatal, whatever the
// commit info's parameter updates say.
func TestReplayBlockFromNetwork_AnotherAppHashStaysFatal(t *testing.T) {
	var rejected atomic.Int32
	var blk *ktypes.Block
	var ci *ktypes.CommitInfo
	ce := replayEngine(0, func(ctx context.Context, h int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		return blk.Hash(), ktypes.EncodeBlock(blk), ci, 2, func() { rejected.Add(1) }, nil
	}, nil)
	blk, ci = followingBlock(t, ce, newKey(t), ktypes.Hash{7})
	ci.ParamUpdates = ktypes.ParamUpdates{ktypes.ParamNameMaxBlockSize: int64(5)}

	err := replayWithin(t, ce, 10*time.Second)
	require.ErrorContains(t, err, "AppHash mismatch")
	require.NotErrorIs(t, err, errUncommittedBlock)
	require.Zero(t, rejected.Load())
}

// committingEngine is replayEngine, fetching through fetch, as a sentry with
// what committing a block needs: a key, a leader and a block store. Blocks run
// on bp.
func committingEngine(t *testing.T, bp *testBlockProcessor, fetch BlkRequester) *ConsensusEngine {
	t.Helper()
	ce := replayEngine(0, fetch, nil)
	ce.leader = newKey(t).Public()
	bp.params = &ktypes.NetworkParameters{Leader: ktypes.PublicKey{PublicKey: ce.leader}}
	ce.blockProcessor = bp
	ce.privKey = newKey(t)
	ce.role.Store(types.RoleSentry)
	ce.haltChan = make(chan string, 1)
	bs, err := store.NewBlockStore(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, bs.Close()) })
	ce.blockStore = bs
	return ce
}

// errPrecommitTimedOut is how a block fails to execute when the commit ID of
// its transaction does not come in time.
var errPrecommitTimedOut = errors.New("failed to precommit block transaction: precommit timed out waiting for commit ID from replication monitor")

// failFirst fails the first execution with errPrecommitTimedOut.
func failFirst(n int32) (ktypes.Hash, error) {
	if n == 1 {
		return ktypes.Hash{}, errPrecommitTimedOut
	}
	return ktypes.Hash{}, nil
}

// A block that fails to execute when it is announced is rolled back and gives
// its height back, so that catch-up applies it. When the height stayed taken,
// catch-up refused the block as already processed and stopped the node.
func TestReplayBlockFromNetwork_AppliesABlockThatFailedWhenAnnounced(t *testing.T) {
	var blk *ktypes.Block
	var ci *ktypes.CommitInfo
	bp := &testBlockProcessor{execute: failFirst}
	ce := committingEngine(t, bp, func(ctx context.Context, h int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		if h != 2 {
			return types.Hash{}, nil, nil, 0, nil, types.ErrBlkNotFound
		}
		return blk.Hash(), ktypes.EncodeBlock(blk), ci, 2, func() {}, nil
	})
	blk, ci = followingBlock(t, ce, newKey(t), ktypes.Hash{})

	err := ce.commitBlock(context.Background(), blk, ci, blk.Hash(), func() {})
	rolledBack, held := bp.rollbacks.Load(), ce.stateInfo.hasBlock.Load()
	require.ErrorIs(t, err, errPrecommitTimedOut)

	require.NoError(t, replayWithin(t, ce, 10*time.Second))
	require.EqualValues(t, 2, ce.lastCommitHeight())
	require.EqualValues(t, 2, bp.executions.Load())
	require.EqualValues(t, 1, rolledBack, "the failed block was rolled back")
	require.EqualValues(t, 1, held, "and gave its height back")
}

// A block that fails to execute in catch-up is rolled back and applied again
// after the backoff. The failure was this node's, so the block is not fetched
// again and no peer is held back.
func TestReplayBlockFromNetwork_AppliesAgainABlockThatFailedToExecute(t *testing.T) {
	var asked, rejected atomic.Int32
	var blk *ktypes.Block
	var ci *ktypes.CommitInfo
	bp := &testBlockProcessor{execute: failFirst}
	ce := committingEngine(t, bp, func(ctx context.Context, h int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		if h != 2 {
			return types.Hash{}, nil, nil, 0, nil, types.ErrBlkNotFound
		}
		asked.Add(1)
		return blk.Hash(), ktypes.EncodeBlock(blk), ci, 2, func() { rejected.Add(1) }, nil
	})
	blk, ci = followingBlock(t, ce, newKey(t), ktypes.Hash{})

	t0 := time.Now()
	require.NoError(t, replayWithin(t, ce, 10*time.Second))
	require.EqualValues(t, 2, ce.lastCommitHeight())
	require.EqualValues(t, 2, bp.executions.Load())
	require.EqualValues(t, 1, bp.rollbacks.Load())
	require.EqualValues(t, 1, asked.Load(), "the block was applied again, not fetched again")
	require.Zero(t, rejected.Load())
	require.GreaterOrEqual(t, time.Since(t0), 250*time.Millisecond, "after the backoff's minimum")
}

// A block that keeps failing to execute is applied again only a few times,
// after the backoff each time. Then catch-up ends with the error, as before
// this retry existed, so that the node stops and a restart, which rebuilds
// what the rollback leaves in memory, replays the block.
func TestReplayBlockFromNetwork_GivesUpOnABlockThatKeepsFailing(t *testing.T) {
	var blk *ktypes.Block
	var ci *ktypes.CommitInfo
	bp := &testBlockProcessor{execute: func(int32) (ktypes.Hash, error) {
		return ktypes.Hash{}, errPrecommitTimedOut
	}}
	ce := committingEngine(t, bp, func(ctx context.Context, h int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		return blk.Hash(), ktypes.EncodeBlock(blk), ci, 2, func() {}, nil
	})
	blk, ci = followingBlock(t, ce, newKey(t), ktypes.Hash{})

	err := replayWithin(t, ce, 10*time.Second)
	require.ErrorIs(t, err, errPrecommitTimedOut)
	require.ErrorContains(t, err, "failed to apply block at height: 2")
	require.EqualValues(t, 4, bp.executions.Load(), "the block was applied again three times")
	require.EqualValues(t, 4, bp.rollbacks.Load())
	require.EqualValues(t, 1, ce.lastCommitHeight())
	require.EqualValues(t, 1, ce.stateInfo.hasBlock.Load(), "and its height was given back")
}

// What a failed block cannot leave behind safely still stops catch-up, and
// the block is not applied again: a fatal database error, which the database
// layer leaves to a restart that replays the block from the last committed
// height, and a block that could not be rolled back.
func TestReplayBlockFromNetwork_AFailureThatCannotBeUndoneStaysFatal(t *testing.T) {
	for _, tc := range []struct {
		name      string
		bp        *testBlockProcessor
		wantErr   error
		rollbacks int32
	}{
		{"a fatal database error", &testBlockProcessor{execute: func(int32) (ktypes.Hash, error) {
			return ktypes.Hash{}, errors.Join(sql.ErrDBFailure, errors.New("conn closed"))
		}}, sql.ErrDBFailure, 0},
		{"a block that could not be rolled back", &testBlockProcessor{execute: failFirst,
			rollbackErr: errors.New("rollback failed")}, errPrecommitTimedOut, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var blk *ktypes.Block
			var ci *ktypes.CommitInfo
			ce := committingEngine(t, tc.bp, func(ctx context.Context, h int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
				return blk.Hash(), ktypes.EncodeBlock(blk), ci, 2, func() {}, nil
			})
			blk, ci = followingBlock(t, ce, newKey(t), ktypes.Hash{})

			err := replayWithin(t, ce, 10*time.Second)
			require.ErrorIs(t, err, tc.wantErr)
			require.ErrorContains(t, err, "failed to apply block at height: 2")
			require.EqualValues(t, 1, tc.bp.executions.Load())
			require.Equal(t, tc.rollbacks, tc.bp.rollbacks.Load())
			require.EqualValues(t, 1, ce.lastCommitHeight())
		})
	}
}

// A block applied again after it failed to execute can run to another app hash
// when its first run left state in memory that the rollback does not undo,
// such as a table the engine still lists. The node stops then, as on any app
// hash it cannot reach, but saying so, since a restart replays the block.
func TestReplayBlockFromNetwork_StopsWhenABlockAppliedAgainRunsElsewhere(t *testing.T) {
	var blk *ktypes.Block
	var ci *ktypes.CommitInfo
	bp := &testBlockProcessor{execute: func(n int32) (ktypes.Hash, error) {
		if n == 1 {
			return ktypes.Hash{}, errPrecommitTimedOut
		}
		return ktypes.Hash{1}, nil
	}}
	ce := committingEngine(t, bp, func(ctx context.Context, h int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		return blk.Hash(), ktypes.EncodeBlock(blk), ci, 2, func() {}, nil
	})
	blk, ci = followingBlock(t, ce, newKey(t), ktypes.Hash{})

	err := replayWithin(t, ce, 10*time.Second)
	require.ErrorContains(t, err, "block 2, applied again after it failed to execute, ran to app hash")
	require.ErrorContains(t, err, "a restart replays the block")
	select {
	case reason := <-ce.haltChan:
		require.Equal(t, "failed to apply block at height: 2: error: "+reason, err.Error(), "the node halts with the same reason")
	default:
		t.Fatal("the node did not halt")
	}
	require.EqualValues(t, 2, bp.executions.Load())
	require.EqualValues(t, 1, ce.lastCommitHeight())
}

// A block announced after one that fails the block or commit info checks is
// processed: the failed one gave its height back. When the height stayed
// taken, the committed block was refused as already processed, and catch-up
// then stopped the node.
func TestCommitBlockAfterAnAnnouncedBlockThatFailsTheChecks(t *testing.T) {
	for _, tc := range []struct {
		name string
		bad  func(t *testing.T, blk *ktypes.Block, key crypto.PrivateKey) (*ktypes.Block, *ktypes.CommitInfo)
	}{
		{"a block that does not follow", func(t *testing.T, blk *ktypes.Block, key crypto.PrivateKey) (*ktypes.Block, *ktypes.CommitInfo) {
			hdr := blk.Header
			bad := ktypes.NewBlock(2, ktypes.Hash{7}, hdr.PrevAppHash, hdr.ValidatorSetHash, hdr.NetworkParamsHash, hdr.Timestamp, nil)
			return bad, signedBy(t, bad.Hash(), ktypes.Hash{}, key)
		}},
		{"commit info without the validators' votes", func(t *testing.T, blk *ktypes.Block, _ crypto.PrivateKey) (*ktypes.Block, *ktypes.CommitInfo) {
			return blk, signedBy(t, blk.Hash(), ktypes.Hash{}, newKey(t))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bp := &testBlockProcessor{}
			ce := committingEngine(t, bp, nil)
			key := newKey(t)
			blk, ci := followingBlock(t, ce, key, ktypes.Hash{})
			bad, badCI := tc.bad(t, blk, key)

			ctx := context.Background()
			require.Error(t, ce.commitBlock(ctx, bad, badCI, bad.Hash(), func() {}))
			require.NoError(t, ce.commitBlock(ctx, blk, ci, blk.Hash(), func() {}))
			require.EqualValues(t, 2, ce.lastCommitHeight())
			require.EqualValues(t, 1, bp.executions.Load())
		})
	}
}

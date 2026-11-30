package blockprocessor

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/common"
	"github.com/trufnetwork/kwil-db/core/log"
	"github.com/trufnetwork/kwil-db/core/types"
)

// noSnapshots is a snapshot module with snapshots turned off.
type noSnapshots struct {
	SnapshotModule
}

func (noSnapshots) Enabled() bool { return false }

// TestCommittedParamsDoNotWaitForBlock checks that the committed parameters
// can be read while the block processor's lock is held, as it is for the
// whole of a block's execution.
func TestCommittedParamsDoNotWaitForBlock(t *testing.T) {
	bp := &BlockProcessor{
		chainCtx: &common.ChainContext{
			NetworkParameters: &types.NetworkParameters{MaxBlockSize: 7},
		},
		log: log.DiscardLogger,
	}
	bp.publishParams()

	bp.mtx.Lock()
	got := make(chan *types.NetworkParameters, 1)
	go func() { got <- bp.CommittedConsensusParams() }()

	select {
	case params := <-got:
		bp.mtx.Unlock()
		require.NotNil(t, params)
		require.Equal(t, int64(7), params.MaxBlockSize)
	case <-time.After(time.Second):
		bp.mtx.Unlock()
		t.Fatal("CommittedConsensusParams waited for the block processor's lock")
	}
}

// TestCommittedParamsChangeOnlyAtCommit checks that changes a block makes to
// the network parameters, in place or as updates, are not visible through
// CommittedConsensusParams until the block commits, and that the merged value
// is visible after.
func TestCommittedParamsChangeOnlyAtCommit(t *testing.T) {
	bp, snaps := newSnapshotTestProcessor()
	bp.db = &commitDB{snapDB{ev: snaps.ev}}
	bp.txapp = &mockTxApp{}
	bp.migrator = commitMigrator{}
	bp.snapshotter = noSnapshots{}
	bp.chainCtx = &common.ChainContext{
		NetworkParameters: &types.NetworkParameters{
			MaxBlockSize:    1000,
			MaxVotesPerTx:   10,
			MigrationStatus: types.NoActiveMigration,
		},
		NetworkUpdates: types.ParamUpdates{},
	}

	// an earlier commit (or the constructor) published these parameters
	bp.publishParams()
	before := bp.CommittedConsensusParams()
	require.NotNil(t, before)

	// the returned value is a copy
	before.MaxBlockSize = 1
	require.Equal(t, int64(1000), bp.CommittedConsensusParams().MaxBlockSize)
	before.MaxBlockSize = 1000

	// a block changes the migration status in place, as the migrator does,
	// and sets parameter updates
	bp.chainCtx.NetworkParameters.MigrationStatus = types.ActivationPeriod
	bp.chainCtx.NetworkUpdates[types.ParamNameMaxBlockSize] = int64(2000)

	require.Equal(t, before, bp.CommittedConsensusParams())
	require.Equal(t, types.ActivationPeriod, bp.ConsensusParams().MigrationStatus, "consensus reads the live parameters")

	require.NoError(t, bp.Commit(context.Background(), &types.CommitRequest{Height: 5}))

	after := bp.CommittedConsensusParams()
	require.NotNil(t, after)
	require.Equal(t, types.ActivationPeriod, after.MigrationStatus)
	require.Equal(t, int64(2000), after.MaxBlockSize)
	require.Equal(t, int64(10), after.MaxVotesPerTx)
	require.Equal(t, bp.ConsensusParams(), after)
}

// TestCommittedParamsNil checks that no parameters are returned before any
// are known, instead of a panic.
func TestCommittedParamsNil(t *testing.T) {
	bp := &BlockProcessor{chainCtx: &common.ChainContext{}}
	require.Nil(t, bp.CommittedConsensusParams())
	bp.publishParams()
	require.Nil(t, bp.CommittedConsensusParams())
}

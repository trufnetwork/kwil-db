package consensus

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	ktypes "github.com/trufnetwork/kwil-db/core/types"
	"github.com/trufnetwork/kwil-db/node/types"
)

// busyBlockProcessor is a block processor that is executing a block: its
// live ConsensusParams waits until release is closed, while its committed
// parameters are available.
type busyBlockProcessor struct {
	BlockProcessor
	release   chan struct{}
	committed *ktypes.NetworkParameters
}

func (bp *busyBlockProcessor) ConsensusParams() *ktypes.NetworkParameters {
	<-bp.release
	return &ktypes.NetworkParameters{}
}

func (bp *busyBlockProcessor) CommittedConsensusParams() *ktypes.NetworkParameters {
	return bp.committed
}

// TestStatusDoesNotWaitForBlock checks that the node status, which RPC reads
// for health and chain info, does not wait for a block that is executing.
func TestStatusDoesNotWaitForBlock(t *testing.T) {
	bp := &busyBlockProcessor{
		release:   make(chan struct{}),
		committed: &ktypes.NetworkParameters{MaxBlockSize: 1234},
	}
	t.Cleanup(func() { close(bp.release) })

	ce := &ConsensusEngine{blockProcessor: bp}
	ce.role.Store(types.RoleSentry)

	got := make(chan *ktypes.NodeStatus, 1)
	go func() { got <- ce.Status() }()

	select {
	case status := <-got:
		require.NotNil(t, status.Params)
		require.Equal(t, int64(1234), status.Params.MaxBlockSize)
		require.Equal(t, types.RoleSentry.String(), status.Role)
	case <-time.After(time.Second):
		t.Fatal("Status waited for the block processor")
	}
}

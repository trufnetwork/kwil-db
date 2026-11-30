package node

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	ktypes "github.com/trufnetwork/kwil-db/core/types"
)

// busyCE is a consensus engine whose live parameters wait until release is
// closed, as they do while the block processor executes a block.
type busyCE struct {
	*dummyCE
	release chan struct{}
}

func (ce *busyCE) ConsensusParams() *ktypes.NetworkParameters {
	<-ce.release
	return &ktypes.NetworkParameters{}
}

// committedBP is a block processor whose committed parameters are available
// while its live ones are not.
type committedBP struct {
	dummyBP
	committed *ktypes.NetworkParameters
}

func (bp *committedBP) CommittedConsensusParams() *ktypes.NetworkParameters {
	return bp.committed
}

// TestConsensusParamsDoNotWaitForBlock checks that the parameters RPC reads
// through the node do not wait for a block that is executing.
func TestConsensusParamsDoNotWaitForBlock(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	n := &Node{
		ce: &busyCE{dummyCE: &dummyCE{}, release: release},
		bp: &committedBP{committed: &ktypes.NetworkParameters{MaxBlockSize: 4321}},
	}

	got := make(chan *ktypes.NetworkParameters, 1)
	go func() { got <- n.ConsensusParams() }()

	select {
	case params := <-got:
		require.NotNil(t, params)
		require.Equal(t, int64(4321), params.MaxBlockSize)
	case <-time.After(time.Second):
		t.Fatal("ConsensusParams waited for the block processor")
	}
}

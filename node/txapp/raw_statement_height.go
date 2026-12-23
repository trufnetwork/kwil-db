package txapp

import (
	"sync/atomic"

	"github.com/trufnetwork/kwil-db/common"
)

// ownerRawStatementsHeight holds the function set by SetOwnerRawStatementsHeight.
var ownerRawStatementsHeight atomic.Pointer[func(chainID string) int64]

// SetOwnerRawStatementsHeight sets the function that gives, for a chain ID, the
// first block in which only the database owner can run raw statements. Below that
// height blocks run as before, so that they replay unchanged. Every node of a
// network must use the same heights, so set the function once, before the node
// executes any block, for example in an init function. A height of math.MaxInt64
// leaves the rule off for a chain, as does a nil function, which is the default.
func SetOwnerRawStatementsHeight(fn func(chainID string) int64) {
	if fn == nil {
		ownerRawStatementsHeight.Store(nil)
		return
	}
	ownerRawStatementsHeight.Store(&fn)
}

// ownerRawStatementsAt reports whether only the database owner can run raw
// statements in the given block.
func ownerRawStatementsAt(block *common.BlockContext) bool {
	fn := ownerRawStatementsHeight.Load()
	if fn == nil || block == nil || block.ChainContext == nil || block.ChainContext.ChainID == "" {
		return false
	}
	return block.Height >= (*fn)(block.ChainContext.ChainID)
}

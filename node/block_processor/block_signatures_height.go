package blockprocessor

import "sync/atomic"

// blockSignaturesHeight holds the function set by SetBlockSignaturesHeight.
var blockSignaturesHeight atomic.Pointer[func(chainID string) int64]

// SetBlockSignaturesHeight sets the function that gives, for a chain ID, the
// first block in which VerifyTxSignatures verifies the transactions. Below that
// height blocks are processed as before, so that they replay unchanged. Every
// node of a network must use the same heights, so set the function once, before
// the node processes any block, for example in an init function. A height of
// math.MaxInt64 leaves the rule off for a chain, as does a nil function, which
// is the default.
func SetBlockSignaturesHeight(fn func(chainID string) int64) {
	if fn == nil {
		blockSignaturesHeight.Store(nil)
		return
	}
	blockSignaturesHeight.Store(&fn)
}

// blockSignaturesAt reports whether the transactions of the block at the given
// height are verified.
func blockSignaturesAt(chainID string, height int64) bool {
	fn := blockSignaturesHeight.Load()
	if fn == nil || chainID == "" {
		return false
	}
	return height >= (*fn)(chainID)
}

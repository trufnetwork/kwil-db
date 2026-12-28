package types

import (
	"errors"
	"time"

	"github.com/trufnetwork/kwil-db/core/types"
)

// The following errors must be aliases for errors.Is to work properly.
var (
	ErrNotFound        = types.ErrNotFound
	ErrTxNotFound      = types.ErrTxNotFound
	ErrTxAlreadyExists = types.ErrTxAlreadyExists
)

var (
	HashBytes          = types.HashBytes
	ErrBlkNotFound     = errors.New("block not available")
	ErrStillProcessing = errors.New("block still being executed")
	ErrNoResponse      = errors.New("stream closed without response")
	ErrPeersNotFound   = errors.New("no peers available")
)

const HashLen = types.HashLen

type Hash = types.Hash
type BlockStore interface {
	BlockGetter
	RawGetter
	BlockStorer
	TxGetter
	BlockResultsStorer

	Best() (height int64, blkHash, appHash Hash, stamp time.Time)
	Sync() error

	PreFetch(Hash) (bool, func()) // should be app level instead (TODO: remove)

	Close() error
}

type BlockGetter interface {
	Have(Hash) bool
	Get(Hash) (*types.Block, *types.CommitInfo, error)
	GetByHeight(int64) (Hash, *types.Block, *types.CommitInfo, error)
	GetBlockHeader(Hash) (*types.BlockHeader, error)
	GetBlockHeaderByHeight(int64) (*types.BlockHeader, error)
}

// RawGetter returns a block as it is stored, without decoding it. A caller
// that only hands the block to someone else — a peer asking for it, an RPC
// client — saves the decode and the re-encode that Get and GetByHeight cost.
// Each method also returns the identity the caller would otherwise have to
// compute: the height for a lookup by hash, the hash for a lookup by height.
type RawGetter interface {
	GetRaw(Hash) (int64, []byte, *types.CommitInfo, error)
	GetRawByHeight(int64) (Hash, []byte, *types.CommitInfo, error)
}

type BlockStorer interface {
	Store(*types.Block, *types.CommitInfo) error
}

type BlockResultsStorer interface {
	StoreResults(hash Hash, results []types.TxResult) error
	Results(hash Hash) ([]types.TxResult, error)
	Result(hash Hash, idx uint32) (*types.TxResult, error)
}

type TxGetter interface {
	GetTx(txHash types.Hash) (raw *types.Transaction, height int64, blkHash types.Hash, blkIdx uint32, err error)
	HaveTx(Hash) bool
}

type MemPool interface {
	Size() (count, bts int)
	MaxTxSize() int64 // in bytes, no larger transaction is stored
	Get(Hash) *Tx
	Remove(Hash)
	Store(*Tx) error
	PeekN(maxNumTxns, maxTotalTxBytes int) []*Tx
	PreFetch(txid Hash) (ok bool, done func()) // should be app level instead
}

type QualifiedBlock struct { // basically just caches the hash
	Block    *types.Block
	Hash     Hash
	Proposed bool
	AppHash  *Hash
}

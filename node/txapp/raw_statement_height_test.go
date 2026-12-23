package txapp

import (
	"context"
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/common"
	"github.com/trufnetwork/kwil-db/core/types"
	"github.com/trufnetwork/kwil-db/node/types/sql"
)

// rawDB is a database whose only content is the owner's identifier.
type rawDB struct {
	sql.DB
	ownerDB
}

func (r rawDB) Execute(ctx context.Context, stmt string, args ...any) (*sql.ResultSet, error) {
	return r.ownerDB.Execute(ctx, stmt, args...)
}

// countEngine counts the statements it is asked to execute.
type countEngine struct {
	common.Engine
	statements int
}

func (e *countEngine) Execute(*common.EngineContext, sql.DB, string, map[string]any, func(*common.Row) error) error {
	e.statements++
	return nil
}

func TestOwnerRawStatementsHeight(t *testing.T) {
	block := func(chainID string, height int64) *common.BlockContext {
		return &common.BlockContext{Height: height, ChainContext: &common.ChainContext{ChainID: chainID}}
	}
	require.False(t, ownerRawStatementsAt(block("with-height", 100)), "no heights are set")

	SetOwnerRawStatementsHeight(func(chainID string) int64 {
		if chainID == "with-height" {
			return 100
		}
		return math.MaxInt64
	})
	t.Cleanup(func() { SetOwnerRawStatementsHeight(nil) })
	require.False(t, ownerRawStatementsAt(block("with-height", 99)))
	require.True(t, ownerRawStatementsAt(block("with-height", 100)))
	require.True(t, ownerRawStatementsAt(block("with-height", 101)))
	require.False(t, ownerRawStatementsAt(block("other-chain", 101)))
	require.False(t, ownerRawStatementsAt(block("", 101)))
	require.False(t, ownerRawStatementsAt(nil))

	const owner, other = "0xAbC0000000000000000000000000000000000001", "0x0000000000000000000000000000000000000002"
	run := func(caller string) (types.TxCode, int, error) {
		eng := &countEngine{}
		code, _, err := (&rawStatementRoute{statement: "SELECT 1;"}).InTx(&common.TxContext{
			Ctx:          context.Background(),
			Caller:       caller,
			BlockContext: block("with-height", 100),
		}, &common.App{DB: rawDB{ownerDB: ownerDB{owner}}, Engine: eng}, nil)
		return code, eng.statements, err
	}

	code, statements, err := run(owner)
	require.NoError(t, err)
	require.Equal(t, types.CodeOk, code)
	require.Equal(t, 1, statements)

	code, statements, err = run(other)
	require.ErrorIs(t, err, errRawNotForOwner)
	require.Equal(t, types.CodeInvalidSender, code)
	require.Zero(t, statements)
}

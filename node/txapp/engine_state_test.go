package txapp

import (
	"context"
	"errors"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/common"
	"github.com/trufnetwork/kwil-db/core/log"
	"github.com/trufnetwork/kwil-db/core/types"
)

// stateEngine is an engine that keeps one value in memory.
type stateEngine struct {
	common.Engine
	value string
}

func (e *stateEngine) Checkpoint() (restore func()) {
	saved := e.value
	return func() { e.value = saved }
}

// stateRoute sets the value of a stateEngine and returns err.
type stateRoute struct {
	value string
	err   error
}

func (stateRoute) Name() string { return "state" }

func (stateRoute) Price(context.Context, *common.App, *types.Transaction) (*big.Int, error) {
	return big.NewInt(0), nil
}

func (stateRoute) PreTx(*common.TxContext, *common.Service, *types.Transaction) (types.TxCode, error) {
	return types.CodeOk, nil
}

func (r stateRoute) InTx(_ *common.TxContext, app *common.App, _ *types.Transaction) (types.TxCode, string, error) {
	app.Engine.(*stateEngine).value = r.value
	if r.err != nil {
		return types.CodeUnknownError, "", r.err
	}
	return types.CodeOk, "", nil
}

func newStateApp(t *testing.T) (*TxApp, *stateEngine, func(stateRoute) *TxResponse) {
	eng := &stateEngine{value: "start"}
	app := &TxApp{
		Engine:     eng,
		Accounts:   &mockAccount{},
		Validators: &mockValidator{},
		mempool:    &mempool{accounts: make(map[string]*types.Account)},
		service:    &common.Service{Logger: log.DiscardLogger},
	}
	tx, err := types.CreateTransaction(&types.ActionExecution{Action: "test"}, "chain", 1)
	require.NoError(t, err)
	require.NoError(t, tx.Sign(signer1))

	return app, eng, func(r stateRoute) *TxResponse {
		return NewRoute(r).Execute(&common.TxContext{
			Ctx:          context.Background(),
			BlockContext: &common.BlockContext{ChainContext: &common.ChainContext{NetworkParameters: &types.NetworkParameters{DisabledGasCosts: true}}},
		}, app, &mockDb{}, tx)
	}
}

// TestEngineStateFollowsTransaction checks that the engine keeps the state of a
// transaction that succeeds, and returns to the state before one that fails.
func TestEngineStateFollowsTransaction(t *testing.T) {
	_, eng, run := newStateApp(t)

	require.Equal(t, types.CodeOk, run(stateRoute{value: "first"}).ResponseCode)
	require.Equal(t, "first", eng.value)

	require.Equal(t, types.CodeUnknownError, run(stateRoute{"second", errors.New("test error")}).ResponseCode)
	require.Equal(t, "first", eng.value)
}

// TestEngineStateFollowsBlock checks that the engine keeps the state of a block
// that is committed, and returns to the state before one that is rolled back.
func TestEngineStateFollowsBlock(t *testing.T) {
	ctx := context.Background()
	app, eng, run := newStateApp(t)

	require.NoError(t, app.Begin(ctx, 1))
	run(stateRoute{value: "first"})
	require.NoError(t, app.Commit())
	require.Equal(t, "first", eng.value)

	require.NoError(t, app.Begin(ctx, 2))
	run(stateRoute{value: "second"})
	app.Rollback()
	require.Equal(t, "first", eng.value)

	app.Rollback() // nothing has begun
	require.Equal(t, "first", eng.value)
}

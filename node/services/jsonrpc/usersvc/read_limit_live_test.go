//go:build pglive

package usersvc

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/common"
	"github.com/trufnetwork/kwil-db/core/log"
	jsonrpc "github.com/trufnetwork/kwil-db/core/rpc/json"
	userjson "github.com/trufnetwork/kwil-db/core/rpc/json/user"
	"github.com/trufnetwork/kwil-db/core/types"
	adminTypes "github.com/trufnetwork/kwil-db/core/types/admin"
	"github.com/trufnetwork/kwil-db/node/engine/interpreter"
	"github.com/trufnetwork/kwil-db/node/pg"
)

// readLimitChain answers what a read asks the chain for.
type readLimitChain struct{ BlockchainTransactor }

func (readLimitChain) Status(context.Context) (*adminTypes.Status, error) {
	return &adminTypes.Status{Sync: &adminTypes.SyncInfo{}}, nil
}

func (readLimitChain) ConsensusParams() *types.NetworkParameters {
	return &types.NetworkParameters{}
}

// TestReadLimit reads the same rows with Query, AuthenticatedQuery and Call.
func TestReadLimit(t *testing.T) {
	ctx := context.Background()

	db, err := pg.NewDB(ctx, &pg.DBConfig{
		PoolConfig: pg.PoolConfig{
			ConnConfig: pg.ConnConfig{
				Host:   "127.0.0.1",
				Port:   "5432",
				User:   "kwild",
				Pass:   "kwild", // would be ignored if pg_hba.conf set with trust
				DBName: "kwil_test_db",
			},
			MaxConns: 11,
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		defer db.Close()
		for _, schema := range []string{"main", "info", "kwild_engine"} {
			if _, err := db.Pool().Execute(ctx, `DROP SCHEMA IF EXISTS `+schema+` CASCADE;`); err != nil {
				t.Logf("cleanup issue: %v", err)
			}
		}
	})

	reads := []struct {
		name, returns, stmt string
		refused             bool
	}{
		{"few_rows", "a INT8", `SELECT null::int8 AS a FROM items WHERE id <= 100`, false},
		// refused while it is read, its JSON is under the limit
		{"large_row", "a TEXT", `SELECT lpad('a', 300000, 'a') AS a FROM items WHERE id = 1`, true},
		// refused for the size of their JSON
		{"quotes", "a TEXT", `SELECT lpad('"', 240000, '"') AS a FROM items WHERE id <= 4`, true},
	}

	tx, err := db.BeginTx(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	interp, err := interpreter.NewInterpreter(ctx, tx, &common.Service{}, nil, nil, nil)
	require.NoError(t, err)
	stmts := []string{
		`CREATE TABLE items (id INT8 PRIMARY KEY);`,
		// each turn of the outer loop reads 0.5 MB
		`CREATE ACTION nested($turns INT8) PUBLIC VIEW RETURNS (n INT8) {
			$n := 0;
			for $row in SELECT id FROM items WHERE id <= $turns {
				for $row2 in SELECT null::int8 AS a FROM items WHERE id <= 5000 {
					$n := $n + 1;
				}
			}
			RETURN $n;
		};`,
		`CREATE ACTION count_up($to INT8) PUBLIC VIEW RETURNS TABLE(n INT8) {
			for $i in 1..$to {
				RETURN NEXT $i;
			}
		};`,
		`CREATE ACTION write_messages($rows INT8, $message TEXT) PUBLIC VIEW {
			$n := 0;
			for $row in SELECT null::int8 AS a FROM items WHERE id <= $rows {
				$n := $n + 1;
			}
			for $i in 1..3 {
				notice($message);
			}
		};`,
	}
	for _, r := range reads {
		stmts = append(stmts, `CREATE ACTION `+r.name+`() PUBLIC VIEW RETURNS TABLE(`+r.returns+`) { RETURN `+r.stmt+`; };`)
	}
	for _, stmt := range stmts {
		require.NoError(t, interp.ExecuteWithoutEngineCtx(ctx, tx, stmt, nil, nil), stmt)
	}
	_, err = tx.Execute(ctx, `INSERT INTO main.items SELECT generate_series(1, 20000)`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))

	svc := NewService(db, interp, readLimitChain{}, nil, nil, nil, log.DiscardLogger,
		WithReadTxTimeout(30*time.Second), WithMaxReadSize(1_000_000))

	call := func(action string, args ...*types.EncodedValue) *jsonrpc.Error {
		msg, err := types.CreateCallMessage(&types.ActionCall{Namespace: "main", Action: action, Arguments: args}, nil, nil)
		require.NoError(t, err)
		_, rpcErr := svc.Call(ctx, msg)
		return rpcErr
	}
	check := func(t *testing.T, refused bool, rpcErr *jsonrpc.Error) {
		if !refused {
			require.Nil(t, rpcErr)
			return
		}
		require.NotNil(t, rpcErr)
		require.Equal(t, jsonrpc.ErrorEngineInternal, rpcErr.Code)
		require.Contains(t, rpcErr.Message, pg.ErrReadTooLarge.Error())
	}

	for _, r := range reads {
		t.Run("query "+r.name, func(t *testing.T) {
			_, rpcErr := svc.Query(ctx, &userjson.QueryRequest{Query: r.stmt})
			check(t, r.refused, rpcErr)
		})
		t.Run("authenticated query "+r.name, func(t *testing.T) {
			_, rpcErr := svc.AuthenticatedQuery(ctx, &userjson.AuthenticatedQueryRequest{Body: &types.RawStatement{Statement: r.stmt}})
			check(t, r.refused, rpcErr)
		})
		t.Run("call "+r.name, func(t *testing.T) {
			check(t, r.refused, call(r.name))
		})
	}

	for _, tt := range []struct {
		action  string
		arg     int64
		refused bool
	}{
		// the queries of one action count together
		{"nested", 1, false},
		{"nested", 3, true},
		// rows that an action makes itself count too
		{"count_up", 5000, false},
		{"count_up", 20000, true},
	} {
		arg, err := types.EncodeValue(tt.arg)
		require.NoError(t, err)
		check(t, tt.refused, call(tt.action, arg))
	}

	// the messages of an action count too
	for _, tt := range []struct {
		rows    int64
		char    string
		refused bool
	}{
		{1, "a", false},
		// refused together with the rows that the action reads
		{5000, "a", true},
		// refused for the size of their JSON
		{1, `"`, true},
	} {
		rows, err := types.EncodeValue(tt.rows)
		require.NoError(t, err)
		message, err := types.EncodeValue(strings.Repeat(tt.char, 300_000))
		require.NoError(t, err)
		check(t, tt.refused, call("write_messages", rows, message))
	}
}

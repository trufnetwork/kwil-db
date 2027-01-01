package usersvc

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/core/log"
	jsonrpc "github.com/trufnetwork/kwil-db/core/rpc/json"
	userjson "github.com/trufnetwork/kwil-db/core/rpc/json/user"
	"github.com/trufnetwork/kwil-db/core/types"
	"github.com/trufnetwork/kwil-db/node/types/sql"
)

func TestBroadcastRejectsMissingTx(t *testing.T) {
	svc := &Service{log: log.DiscardLogger}

	_, rpcErr := svc.Broadcast(context.Background(), &userjson.BroadcastRequest{})
	require.NotNil(t, rpcErr)
	require.Equal(t, jsonrpc.ErrorInvalidParams, rpcErr.Code)
}

func TestEstimatePriceRejectsTxWithoutBody(t *testing.T) {
	svc := &Service{log: log.DiscardLogger}

	for _, req := range []*userjson.EstimatePriceRequest{
		{},
		{Tx: &types.Transaction{}},
	} {
		_, rpcErr := svc.EstimatePrice(context.Background(), req)
		require.NotNil(t, rpcErr)
		require.Equal(t, jsonrpc.ErrorInvalidParams, rpcErr.Code)
	}
}

// malformedValues are argument values that unmarshal but cannot be decoded: a
// bool with the not-null marker and no value byte, and a data element with no
// null marker byte at all.
func malformedValues() map[string]*types.EncodedValue {
	return map[string]*types.EncodedValue{
		"bool marker only":   {Type: *types.BoolType, Data: [][]byte{{1}}},
		"text empty element": {Type: *types.TextType, Data: [][]byte{{}}},
	}
}

func TestCallRejectsMalformedArgument(t *testing.T) {
	svc := &Service{log: log.DiscardLogger}

	for name, ev := range malformedValues() {
		t.Run(name, func(t *testing.T) {
			payload, err := types.ActionCall{
				Namespace: "main",
				Action:    "a",
				Arguments: []*types.EncodedValue{ev},
			}.MarshalBinary()
			require.NoError(t, err)

			var rpcErr *jsonrpc.Error
			require.NotPanics(t, func() {
				_, rpcErr = svc.Call(context.Background(), &userjson.CallRequest{
					Body: &types.CallMessageBody{Payload: payload},
				})
			})
			require.NotNil(t, rpcErr)
			require.Equal(t, jsonrpc.ErrorInvalidParams, rpcErr.Code)
		})
	}
}

func TestAuthenticatedQueryRejectsMalformedParameter(t *testing.T) {
	svc := &Service{log: log.DiscardLogger}

	for name, ev := range malformedValues() {
		t.Run(name, func(t *testing.T) {
			var rpcErr *jsonrpc.Error
			require.NotPanics(t, func() {
				_, rpcErr = svc.AuthenticatedQuery(context.Background(), &userjson.AuthenticatedQueryRequest{
					Body: &types.RawStatement{
						Statement:  "SELECT $p",
						Parameters: []*types.NamedValue{{Name: "$p", Value: ev}},
					},
				})
			})
			require.NotNil(t, rpcErr)
			require.Equal(t, jsonrpc.ErrorInvalidParams, rpcErr.Code)
		})
	}
}

// noDB is a database whose read transactions can only be rolled back.
type noDB struct{ DB }

func (noDB) BeginDelayedReadTx() sql.OuterReadTx { return noTx{} }

type noTx struct{ sql.OuterReadTx }

func (noTx) Rollback(context.Context) error { return nil }

// Every part of a request may be left out or null in its JSON.
func TestRejectsRequestsWithMissingParts(t *testing.T) {
	svc := &Service{log: log.DiscardLogger, db: noDB{}}
	ctx := context.Background()

	authnQuery := func(body *types.RawStatement) func() *jsonrpc.Error {
		return func() *jsonrpc.Error {
			_, rpcErr := svc.AuthenticatedQuery(ctx, &userjson.AuthenticatedQueryRequest{Body: body})
			return rpcErr
		}
	}

	for name, send := range map[string]func() *jsonrpc.Error{
		"call without a body": func() *jsonrpc.Error {
			_, rpcErr := svc.Call(ctx, &userjson.CallRequest{})
			return rpcErr
		},
		"query with a null parameter": func() *jsonrpc.Error {
			_, rpcErr := svc.Query(ctx, &userjson.QueryRequest{Params: map[string]*types.EncodedValue{"$p": nil}})
			return rpcErr
		},
		"authenticated query without a body":              authnQuery(nil),
		"authenticated query with a null parameter":       authnQuery(&types.RawStatement{Parameters: []*types.NamedValue{nil}}),
		"authenticated query with a null parameter value": authnQuery(&types.RawStatement{Parameters: []*types.NamedValue{{Name: "$p"}}}),
	} {
		t.Run(name, func(t *testing.T) {
			var rpcErr *jsonrpc.Error
			require.NotPanics(t, func() { rpcErr = send() })
			require.NotNil(t, rpcErr)
			require.Equal(t, jsonrpc.ErrorInvalidParams, rpcErr.Code)
		})
	}
}

// The size counted for a value is never less than its JSON and a comma.
func TestJSONSize(t *testing.T) {
	text := `a <b> & "c" \`
	dec, err := types.ParseDecimalExplicit("-0.123456", 6, 6)
	require.NoError(t, err)

	for _, v := range []any{
		nil,
		true,
		"",
		text,
		"\n\x01",
		"\u2028",
		dec,
		[]byte{1, 2, 3},
		[]*string{&text, nil},
		[]*types.Decimal{dec, nil},
	} {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		require.GreaterOrEqual(t, jsonSize(v), len(b)+1, "%T %s", v, b)
	}

	// The type of a sum has 1000 digits, only those in its text count.
	sum, err := types.ParseDecimalExplicit("125", 1000, 0)
	require.NoError(t, err)
	require.Equal(t, len(`"125",`), jsonSize(sum))
}

package funcsvc

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	jsonrpc "github.com/trufnetwork/kwil-db/core/rpc/json"
	"github.com/trufnetwork/kwil-db/core/rpc/json/function"
)

func TestVerifySignatureRejectsMissingSignature(t *testing.T) {
	var rpcErr *jsonrpc.Error
	require.NotPanics(t, func() {
		_, rpcErr = Service{}.VerifySignature(context.Background(), &function.VerifySignatureRequest{})
	})
	require.NotNil(t, rpcErr)
	require.Equal(t, jsonrpc.ErrorInvalidParams, rpcErr.Code)
}

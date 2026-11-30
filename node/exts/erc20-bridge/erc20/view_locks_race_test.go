//go:build race

package erc20

import (
	"sync"
	"testing"

	"github.com/trufnetwork/kwil-db/core/types"
)

// TestInstancesApplyRace checks, under the race detector, that Apply can
// replace the instance map while views read it without the interpreter lock.
func TestInstancesApplyRace(t *testing.T) {
	info := viewTestInstance("0x00000000000000000000000000000000000000d4", 18)
	e := &extensionInfo{instances: newInstanceMap()}
	e.instances.Set(*info.ID, info)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		defer close(stop)
		for range 2000 {
			e.Apply(e.Copy())
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				e.instances.Get(*info.ID)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = e.ForEachInstance(true, func(*types.UUID, *rewardExtensionInfo) error { return nil })
			}
		}
	}()
	wg.Wait()
}

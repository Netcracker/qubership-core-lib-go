package ctxmanager

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

type concurrentTestProvider struct {
	TestContextProvider
	name string
}

func (p concurrentTestProvider) ContextName() string { return p.name }

// Emulates the site-management startup crash: one goroutine registers providers
// (fiberserver.Process -> ctxmanager.Register) while another one reads them
// (logger formatter -> GetProvider("X-Channel-Request-Id") on every log call).
// Without synchronization this ends with "fatal error: concurrent map read and map write"
// (or a data race report when run with -race).
func TestConcurrentRegisterAndRead(t *testing.T) {
	RegisterSingle(TestContextProvider{})

	stop := make(chan struct{})
	var wg sync.WaitGroup

	// readers: emulate routes sync goroutine logging
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = GetProvider(testContextName)
					_, _ = GetContextObject(context.Background(), testContextName)
					_ = InitContext(context.Background(), nil)
				}
			}
		}()
	}

	// writers: emulate main goroutine registering contexts
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for j := 0; ; j++ {
				select {
				case <-stop:
					return
				default:
					p := concurrentTestProvider{name: fmt.Sprintf("Concurrent-%d-%d", w, j%50)}
					if j%2 == 0 {
						Register([]ContextProvider{p})
					} else {
						RegisterSingle(p)
					}
				}
			}
		}(i)
	}

	time.Sleep(500 * time.Millisecond)
	close(stop)
	wg.Wait()
}

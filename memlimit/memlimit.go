package memlimit

import (
	"math"

	"github.com/KimMachineGun/automemlimit/memlimit"
	"github.com/netcracker/qubership-core-lib-go/v3/logging"
)

func init() {
	// uses default values:
	//   WithRatio(0.9)
	//   WithProvider(memlimit.FromCgroup)
	// and no logger
	limit, err := memlimit.Set()

	logger := logging.GetLogger("memlimit")
	// v1 returns the previous GOMEMLIMIT on skip/error and math.MaxInt64 when
	// the provider reports no limit; treat those as "limit was not applied".
	if err != nil || limit <= 0 || limit == math.MaxInt64 {
		logger.Info("failed to set MEMORY LIMIT")
		return
	}
	logger.Info("MEMORY LIMIT set to %d bytes (0.9 of cgroup's memory limit)", limit)
}

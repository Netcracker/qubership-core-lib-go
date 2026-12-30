package memlimit

import (
	"math"
	"os"

	"github.com/KimMachineGun/automemlimit/memlimit"
	"github.com/netcracker/qubership-core-lib-go/v3/logging"
)

func init() {
	// uses default values:
	//   WithRatio(0.9)
	//   WithProvider(memlimit.FromCgroup)
	// and no logger
	gomemlimit := os.Getenv("GOMEMLIMIT")
	automemlimit := os.Getenv("AUTOMEMLIMIT")
	limit, err := memlimit.Set()

	logger := logging.GetLogger("memlimit")
	if !memoryLimitApplied(limit, err, gomemlimit, automemlimit) {
		logger.Info("failed to set MEMORY LIMIT")
		return
	}
	logger.Info("MEMORY LIMIT set to %d bytes (0.9 of cgroup's memory limit)", limit)
}

// memoryLimitApplied reports whether automemlimit applied a cgroup-derived limit.
// v1 Set() skips when GOMEMLIMIT is non-empty or AUTOMEMLIMIT=off and then returns
// the current limit, which can be a positive finite value. Unlimited providers
// succeed with math.MaxInt64. Those cases must not be logged as a newly set limit.
func memoryLimitApplied(limit int64, err error, gomemlimit, automemlimit string) bool {
	if gomemlimit != "" || automemlimit == "off" {
		return false
	}
	return err == nil && limit > 0 && limit != math.MaxInt64
}

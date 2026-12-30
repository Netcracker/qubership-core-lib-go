package memlimit

import (
	"errors"
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMemoryLimitApplied(t *testing.T) {
	appliedLimit := int64(512 * 1024 * 1024)

	tests := []struct {
		name         string
		limit        int64
		err          error
		gomemlimit   string
		automemlimit string
		want         bool
	}{
		{
			name:  "applied cgroup limit",
			limit: appliedLimit,
			want:  true,
		},
		{
			name:       "skipped because GOMEMLIMIT is already set",
			limit:      appliedLimit,
			gomemlimit: "512MiB",
			want:       false,
		},
		{
			name:         "skipped because AUTOMEMLIMIT is off",
			limit:        appliedLimit,
			automemlimit: "off",
			want:         false,
		},
		{
			name:  "unlimited provider reports MaxInt64",
			limit: math.MaxInt64,
			want:  false,
		},
		{
			name:  "zero limit",
			limit: 0,
			want:  false,
		},
		{
			name:  "set failed",
			limit: appliedLimit,
			err:   errors.New("cannot read cgroup"),
			want:  false,
		},
		{
			name:       "empty GOMEMLIMIT does not count as skip",
			limit:      appliedLimit,
			gomemlimit: "",
			want:       true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := memoryLimitApplied(tt.limit, tt.err, tt.gomemlimit, tt.automemlimit)
			assert.Equal(t, tt.want, got)
		})
	}
}

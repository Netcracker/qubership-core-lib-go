# memlimit

`memlimit` initializes Go's memory limit (refer to `GOMEMLIMIT`) at process startup using
the container cgroup limit via `github.com/KimMachineGun/automemlimit`.

The package runs during `init()` when imported and logs whether a limit was set.

## Installation

```bash
go get github.com/netcracker/qubership-core-lib-go/v3
```

## Usage

Import the package to apply the limit on startup:

```go
package main

import (
	_ "github.com/netcracker/qubership-core-lib-go/v3/memlimit"
)

func main() {
	// Application logic.
}
```

## Behavior

- Uses `automemlimit` defaults (ratio `0.9`, provider `FromCgroup`).
- Logs whether memory limit  was set.
- Requires Linux cgroup limits. If the cgroup is missing, `Set` fails and the previous limit stays.
  If the cgroup reports no limit, v1 sets the Go memory limit to `math.MaxInt64`.
- A non-empty `GOMEMLIMIT` or `AUTOMEMLIMIT=off` skips cgroup detection. The package then logs that the memory limit was not set.

## Migration from automemlimit v0.7.5

This package now depends on `github.com/KimMachineGun/automemlimit` `v1.0.2`.
The breaking and runtime changes are listed in the [Changelog](../CHANGELOG.md).
The upstream notes are the
[automemlimit v1.0.0 release notes](https://github.com/KimMachineGun/automemlimit/releases/tag/v1.0.0).

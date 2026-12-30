# Changelog

## Unreleased

`memlimit` now depends on `github.com/KimMachineGun/automemlimit` v1.0.2.
The library module path stays `github.com/netcracker/qubership-core-lib-go/v3`.
A service that only blank-imports `github.com/netcracker/qubership-core-lib-go/v3/memlimit` keeps
that import. The dependency major is required because v1 removed `SetGoMemLimitWithOpts`, which
this package called.

The upstream list of v1 changes is in the
[automemlimit v1.0.0 release notes](https://github.com/KimMachineGun/automemlimit/releases/tag/v1.0.0)
and in the [automemlimit README](https://github.com/KimMachineGun/automemlimit/blob/v1.0.2/README.md).

### Breaking

- Direct callers of the v0 automemlimit API must switch to `memlimit.Set`. The removed functions
  are `SetGoMemLimit`, `SetGoMemLimitWithOpts`, `SetGoMemLimitWithProvider`, and
  `SetGoMemLimitWithEnv`. `FromCgroupV1`, `FromCgroupV2`, `WithEnv`, and the
  `AUTOMEMLIMIT_EXPERIMENT` / `AUTOMEMLIMIT_DEBUG` environment variables are gone.
- Go MVS upgrades `github.com/KimMachineGun/automemlimit` for every module in the same build.
  A service that requires this library therefore compiles against automemlimit v1 even when its
  own code never imports `memlimit`.

### Runtime

- A non-empty `GOMEMLIMIT` still wins. automemlimit skips cgroup detection and leaves the
  configured limit in place. `AUTOMEMLIMIT=off` still skips as well.
- An empty `GOMEMLIMIT=""` is treated as unset. v0.7.5 skipped when the variable existed, even
  if it was empty, and left the previous limit unchanged. v1.0.2 applies 0.9 of the cgroup
  limit.
- When the cgroup reports no limit, v1 sets the Go memory limit to `math.MaxInt64`. v0.7.5
  treated `ErrNoLimit` as a skip and left the previous limit unchanged.
- On skip or error, automemlimit v1 returns the current memory limit. v0.7.5 returned `0`.
  The `memlimit` package still logs `failed to set MEMORY LIMIT` when the run was skipped
  because `GOMEMLIMIT` is non-empty or `AUTOMEMLIMIT=off`, when the provider reports no limit,
  and when `Set` fails.
- `FromCgroup` is still the default provider. v1 improves cgroup detection and, in v1.0.1,
  handles cgroup mount permission errors.

### Changed

- The package calls `memlimit.Set()` instead of `memlimit.SetGoMemLimitWithOpts()`. Defaults
  stay ratio `0.9` and provider `FromCgroup`.

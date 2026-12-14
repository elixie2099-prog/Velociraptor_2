//go:build windows
// +build windows

/*
Custom Windows VQL extension.
Uses the documented GetTickCount64 API, available on Windows Vista and later.
*/

package uptime

import (
	"context"
	"strconv"
	"time"

	"github.com/Velocidex/ordereddict"
	"golang.org/x/sys/windows"

	"www.velocidex.com/golang/velociraptor/acls"
	vql_subsystem "www.velocidex.com/golang/velociraptor/vql"
	"www.velocidex.com/golang/vfilter"
)

// LastBootFunction returns the start time of the current Windows kernel
// session as a raw Unix timestamp in milliseconds (since 1970-01-01 UTC).
//
// GetTickCount64 is the only uptime source used. It includes sleep and
// hibernation time. With Fast Startup, Windows can preserve the kernel
// session across shutdown, so this value is the kernel-session start time,
// not necessarily the time of the most recent power-on transition.
type LastBootFunction struct{}

func (LastBootFunction) Call(
	ctx context.Context,
	scope vfilter.Scope,
	args *ordereddict.Dict) vfilter.Any {

	defer vql_subsystem.RegisterMonitor(ctx, "windows_last_boot_ms", args)()

	if err := vql_subsystem.CheckAccess(scope, acls.MACHINE_STATE); err != nil {
		scope.Log("windows_last_boot_ms: %v", err)
		return vfilter.Null{}
	}

	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	getTickCount64 := kernel32.NewProc("GetTickCount64")
	if err := getTickCount64.Find(); err != nil {
		scope.Log("windows_last_boot_ms: unable to find GetTickCount64: %v", err)
		return vfilter.Null{}
	}

	// GetTickCount64 has no failure return. On 32-bit Windows, a
	// 64-bit integer result is split between the low and high words.
	low, high, _ := getTickCount64.Call()
	uptimeMillis := uint64(low)
	if strconv.IntSize == 32 {
		uptimeMillis |= uint64(uint32(high)) << 32
	}

	// Return one raw numeric value: Unix epoch milliseconds.
	return time.Now().UTC().UnixMilli() - int64(uptimeMillis)
}

func (LastBootFunction) Info(
	scope vfilter.Scope,
	typeMap *vfilter.TypeMap) *vfilter.FunctionInfo {
	return &vfilter.FunctionInfo{
		Name: "windows_last_boot_ms",
		Doc:  "Returns the current Windows kernel-session start time as a raw Unix timestamp in milliseconds.",
		Metadata: vql_subsystem.VQLMetadata().
			Permissions(acls.MACHINE_STATE).Build(),
	}
}

func init() {
	vql_subsystem.RegisterFunction(&LastBootFunction{})
}

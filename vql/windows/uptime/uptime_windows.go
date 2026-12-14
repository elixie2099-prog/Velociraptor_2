//go:build windows
// +build windows

/*
Velociraptor - Dig Deeper
Copyright (C) 2019-2025 Rapid7 Inc.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as published
by the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.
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

// UptimeFunction exposes the Windows system uptime through VQL.
// It uses GetTickCount64, which reports elapsed milliseconds since boot.
type UptimeFunction struct{}

func (UptimeFunction) Call(
	ctx context.Context,
	scope vfilter.Scope,
	args *ordereddict.Dict) vfilter.Any {

	defer vql_subsystem.RegisterMonitor(ctx, "windows_uptime", args)()

	if err := vql_subsystem.CheckAccess(scope, acls.MACHINE_STATE); err != nil {
		scope.Log("windows_uptime: %v", err)
		return vfilter.Null{}
	}

	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	getTickCount64 := kernel32.NewProc("GetTickCount64")
	if err := getTickCount64.Find(); err != nil {
		scope.Log("windows_uptime: unable to find GetTickCount64: %v", err)
		return vfilter.Null{}
	}

	// GetTickCount64 has no failure return. On 32-bit Windows the
	// 64-bit result is split across the two return values.
	low, high, _ := getTickCount64.Call()
	uptimeMillis := uint64(low)
	if strconv.IntSize == 32 {
		uptimeMillis |= uint64(uint32(high)) << 32
	}

	uptime := time.Duration(uptimeMillis) * time.Millisecond
	bootTime := time.Now().UTC().Add(-uptime)

	return ordereddict.NewDict().
		Set("UptimeMilliseconds", uint64(uptimeMillis)).
		Set("UptimeSeconds", uint64(uptimeMillis)/1000).
		Set("Uptime", uptime.String()).
		Set("BootTime", bootTime)
}

func (UptimeFunction) Info(
	scope vfilter.Scope,
	typeMap *vfilter.TypeMap) *vfilter.FunctionInfo {
	return &vfilter.FunctionInfo{
		Name: "windows_uptime",
		Doc:  "Returns the Windows system uptime and the estimated boot time.",
		Metadata: vql_subsystem.VQLMetadata().
			Permissions(acls.MACHINE_STATE).Build(),
	}
}

func init() {
	vql_subsystem.RegisterFunction(&UptimeFunction{})
}

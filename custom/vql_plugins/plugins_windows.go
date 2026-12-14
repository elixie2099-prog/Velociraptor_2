//go:build windows
// +build windows

/*
Custom Velociraptor VQL extensions.
This file is the single Windows entry point for locally maintained modules.
*/

package customplugins

import (
	_ "www.velocidex.com/golang/velociraptor/custom/windows/uptime"
)

//go:build !windows

package main

func runPlatformService(bool)(bool,error){return false,nil}

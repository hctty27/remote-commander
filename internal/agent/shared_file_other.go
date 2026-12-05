//go:build !linux && !windows

package agent

import "os"

// Fail closed on platforms without a reviewed handle-based implementation.
func readSharedText(directory,name string)(string,error){return "",os.ErrPermission}

//go:build !linux

package agent

import "os"

// Windows reparse points and special-file semantics need a separate reviewed
// implementation. Fail closed on other platforms in this milestone.
func readSharedText(directory,name string)(string,error){return "",os.ErrPermission}

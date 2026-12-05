//go:build !linux && !windows

package agent

import "os"

// Fail closed on platforms without a reviewed handle-based implementation.
func readSharedText(directory,name string)(string,error){return "",os.ErrPermission}

func readTreeText(directory,path string)(string,error){return "",os.ErrPermission}
func openTreeDirectory(directory,path string)(*os.File,func(),error){return nil,nil,os.ErrPermission}
func treeChildAllowed(dir *os.File,name string,isDir bool)bool{return false}

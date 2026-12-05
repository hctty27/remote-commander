//go:build linux

package agent

import (
 "io"
 "os"
 "path/filepath"
 "golang.org/x/sys/unix"
 "github.com/hctty27/remote-commander/internal/protocol"
)

// The local administrator chooses a dedicated trusted directory. The openat
// descriptor pins it, O_NOFOLLOW rejects leaf symlinks and O_NONBLOCK avoids
// blocking on a substituted FIFO. No remote directory components are accepted.
func readSharedText(directory,name string)(string,error){
 if !protocol.ValidSharedFileName(name)||!filepath.IsAbs(directory)||filepath.Clean(directory)=="/"{return "",os.ErrInvalid}
 dir,err:=unix.Open(filepath.Clean(directory),unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0);if err!=nil{return "",err};defer unix.Close(dir)
 fd,err:=unix.Openat(dir,name,unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC,0);if err!=nil{return "",err}
 file:=os.NewFile(uintptr(fd),"shared-text");if file==nil{unix.Close(fd);return "",os.ErrInvalid};defer file.Close()
 var st unix.Stat_t
 if err:=unix.Fstat(fd,&st);err!=nil{return "",err}
 if st.Mode&unix.S_IFMT!=unix.S_IFREG||st.Nlink!=1||st.Size<0||st.Size>protocol.MaxSharedFileBytes{return "",os.ErrInvalid}
 data,err:=io.ReadAll(io.LimitReader(file,protocol.MaxSharedFileBytes+1));if err!=nil{return "",err}
 if !protocol.ValidSharedText(string(data)){return "",os.ErrInvalid}
 return string(data),nil
}

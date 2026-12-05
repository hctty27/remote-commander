//go:build linux

package agent
import (
 "crypto/rand"
 "encoding/hex"
 "io"
 "os"
 "time"

 "golang.org/x/sys/unix"
 "github.com/hctty27/remote-commander/internal/protocol"
)

// Publish a complete new file without overwriting any existing directory
// entry. Only an explicit private local directory, trusted by the operator.
func createSharedTextRPC(directory string,q protocol.RPCRequest)protocol.RPCResponse{
 response:=protocol.RPCResponse{ID:q.ID,Error:"create_not_committed"}
 if q.Create==nil||!q.Create.Live(time.Now()){return response}
 input:=*q.Create
 dir,closeDir,err:=openTreeDirectory(directory,"");if err!=nil{return response};defer closeDir()
 fd:=int(dir.Fd())
 var st unix.Stat_t
 if unix.Fstat(fd,&st)!=nil||st.Uid!=uint32(os.Geteuid())||st.Mode&0077!=0{return response}
 nonce:=make([]byte,16);if _,err=rand.Read(nonce);err!=nil{return response}
 temp:=".rc-create-"+hex.EncodeToString(nonce)
 tempFD,err:=unix.Openat(fd,temp,unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC,0600)
 if err!=nil{return response}
 defer unix.Unlinkat(fd,temp,0)
 file:=os.NewFile(uintptr(tempFD),"create-temp")
 if file==nil{unix.Close(tempFD);return response}
 n,err:=io.WriteString(file,input.Text)
 if err==nil&&n!=len(input.Text){err=io.ErrShortWrite}
 if err==nil{err=file.Sync()}
 closeErr:=file.Close()
 if err!=nil||closeErr!=nil||!input.Live(time.Now()){return response}
 // Linux renameat2 NOREPLACE performs the existence test and publication
 // atomically. Unsupported filesystems fail closed; never fall back to rename.
 if err=unix.Renameat2(fd,temp,fd,input.Name,unix.RENAME_NOREPLACE);err!=nil{
  switch err{case unix.EEXIST,unix.ENOSYS,unix.EINVAL,unix.EOPNOTSUPP,unix.EXDEV,unix.EACCES,unix.EPERM:default:response.Error="create_unknown"}
  return response
 }
 if err=unix.Fsync(fd);err!=nil{response.Error="create_unknown";return response}
 response.Error=""
 response.Creation=&protocol.FileCreationReceipt{Name:input.Name,Bytes:len(input.Text),SHA256:protocol.TextSHA256(input.Text)}
 return response
}

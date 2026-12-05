//go:build linux

package agent
import (
 "io"
 "os"
 "path/filepath"
 "strings"
 "golang.org/x/sys/unix"
 "github.com/hctty27/remote-commander/internal/protocol"
)
func openTreeDirectory(directory,path string)(*os.File,func(),error){
 if !protocol.ValidTreePath(path,true)||!filepath.IsAbs(directory)||filepath.Clean(directory)=="/"{return nil,nil,os.ErrInvalid}
 fd,err:=unix.Open(filepath.Clean(directory),unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0)
 if err!=nil{return nil,nil,err}
 var rootStat unix.Stat_t
 if err=unix.Fstat(fd,&rootStat);err!=nil{unix.Close(fd);return nil,nil,err}
 ancestors:=[]int{}
 closeAncestors:=func(){for i:=len(ancestors)-1;i>=0;i--{unix.Close(ancestors[i])}}
 fail:=func(e error)(*os.File,func(),error){unix.Close(fd);closeAncestors();return nil,nil,e}
 if path!=""{for _,part:=range strings.Split(path,"/"){
  next,e:=unix.Openat(fd,part,unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0);if e!=nil{return fail(e)}
  var st unix.Stat_t
  if e=unix.Fstat(next,&st);e!=nil||st.Dev!=rootStat.Dev{unix.Close(next);return fail(os.ErrInvalid)}
  ancestors=append(ancestors,fd);fd=next
 }}
 file:=os.NewFile(uintptr(fd),"shared-tree-directory");if file==nil{return fail(os.ErrInvalid)}
 return file,func(){file.Close();closeAncestors()},nil
}
func treeChildAllowed(dir *os.File,name string,isDir bool)bool{
 var st,parent unix.Stat_t
 if unix.Fstat(int(dir.Fd()),&parent)!=nil||unix.Fstatat(int(dir.Fd()),name,&st,unix.AT_SYMLINK_NOFOLLOW)!=nil||st.Dev!=parent.Dev{return false}
 if isDir{return st.Mode&unix.S_IFMT==unix.S_IFDIR}
 return st.Mode&unix.S_IFMT==unix.S_IFREG&&st.Nlink==1
}
func readSharedText(directory,name string)(string,error){
 if !protocol.ValidSharedFileName(name){return "",os.ErrInvalid}
 return readTreeText(directory,name)
}
func readTreeText(directory,path string)(string,error){
 if !protocol.ValidTreePath(path,false){return "",os.ErrInvalid}
 parent,name:=splitTreePath(path)
 dir,closeDir,err:=openTreeDirectory(directory,parent);if err!=nil{return "",err};defer closeDir()
 fd,err:=unix.Openat(int(dir.Fd()),name,unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC,0);if err!=nil{return "",err}
 file:=os.NewFile(uintptr(fd),"shared-text");if file==nil{unix.Close(fd);return "",os.ErrInvalid};defer file.Close()
 var st,dirStat unix.Stat_t
 check:=func()bool{return unix.Fstat(fd,&st)==nil&&unix.Fstat(int(dir.Fd()),&dirStat)==nil&&st.Dev==dirStat.Dev&&st.Mode&unix.S_IFMT==unix.S_IFREG&&st.Nlink==1&&st.Size>=0&&st.Size<=protocol.MaxSharedFileBytes}
 if !check(){return "",os.ErrInvalid}
 data,err:=io.ReadAll(io.LimitReader(file,protocol.MaxSharedFileBytes+1));if err!=nil{return "",err}
 if !check()||!protocol.ValidSharedText(string(data)){return "",os.ErrInvalid}
 return string(data),nil
}

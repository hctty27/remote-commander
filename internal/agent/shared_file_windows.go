//go:build windows

package agent

import (
 "io"
 "os"
 "path/filepath"
 "strings"
 "unsafe"

 "golang.org/x/sys/windows"
 "github.com/hctty27/remote-commander/internal/protocol"
)

// Only a single validated component is passed to the relative NT open.
// FILE_OPEN_REPARSE_POINT bypasses reparse processing for that component.
// Reject all reparse points on the returned handle, including junctions.
func openSharedRelative(parent windows.Handle,name string,directory bool)(windows.Handle,error){
 if !protocol.ValidSharedFileName(name){return 0,os.ErrInvalid}
 objectName,err:=windows.NewNTUnicodeString(name);if err!=nil{return 0,err}
 attrs:=windows.OBJECT_ATTRIBUTES{RootDirectory:parent,ObjectName:objectName,Attributes:windows.OBJ_CASE_INSENSITIVE}
 attrs.Length=uint32(unsafe.Sizeof(attrs))
 var status windows.IO_STATUS_BLOCK
 var h windows.Handle
 options:=uint32(windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT)
 share:=uint32(windows.FILE_SHARE_READ)
 access:=uint32(windows.FILE_GENERIC_READ)
 if directory{
  options|=windows.FILE_DIRECTORY_FILE
  share|=windows.FILE_SHARE_WRITE
 }else{options|=windows.FILE_NON_DIRECTORY_FILE}
 err=windows.NtCreateFile(&h,access,&attrs,&status,nil,0,share,windows.FILE_OPEN,options,0,0)
 if err!=nil{return 0,err}
 return h,nil
}

func sharedWindowsInfo(h windows.Handle,directory bool)(windows.ByHandleFileInformation,error){return sharedWindowsInfoBound(h,directory,true)}
func sharedWindowsInfoBound(h windows.Handle,directory,limit bool)(windows.ByHandleFileInformation,error){
 var info windows.ByHandleFileInformation
 kind,err:=windows.GetFileType(h);if err!=nil{return info,err}
 if kind!=windows.FILE_TYPE_DISK{return info,os.ErrInvalid}
 if err=windows.GetFileInformationByHandle(h,&info);err!=nil{return info,err}
 if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE|windows.FILE_ATTRIBUTE_OFFLINE)!=0{return info,os.ErrInvalid}
 isDirectory:=info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY!=0
 if isDirectory!=directory{return info,os.ErrInvalid}
 if !directory&&(info.FileAttributes&(windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_ATTRIBUTE_SYSTEM)!=0||info.NumberOfLinks!=1||(limit&&(info.FileSizeHigh!=0||info.FileSizeLow>protocol.MaxSharedFileBytes))){return info,os.ErrInvalid}
 return info,nil
}

func openTreeDirectory(directory,path string)(*os.File,func(),error){
 if !protocol.ValidTreePath(path,true)||!filepath.IsAbs(directory){return nil,nil,os.ErrInvalid}
 clean:=filepath.Clean(directory)
 volume:=filepath.VolumeName(clean)
 if len(volume)!=2||volume[1]!=':'||!((volume[0]>='A'&&volume[0]<='Z')||(volume[0]>='a'&&volume[0]<='z')){return nil,nil,os.ErrInvalid}
 rootPath:=volume+string(os.PathSeparator)
 if clean==rootPath||!strings.HasPrefix(clean,rootPath){return nil,nil,os.ErrInvalid}
 rootName,err:=windows.UTF16PtrFromString(rootPath);if err!=nil{return nil,nil,err}
 if windows.GetDriveType(rootName)!=windows.DRIVE_FIXED{return nil,nil,os.ErrPermission}
 root,err:=windows.CreateFile(rootName,windows.FILE_GENERIC_READ,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
 if err!=nil{return nil,nil,err}
 handles:=[]windows.Handle{root}
 closeHandles:=func(){for i:=len(handles)-1;i>=0;i--{windows.CloseHandle(handles[i])}}
 fail:=func(e error)(*os.File,func(),error){closeHandles();return nil,nil,e}
 rootInfo,err:=sharedWindowsInfo(root,true);if err!=nil{return fail(err)}
 current:=root
 parts:=strings.Split(strings.TrimPrefix(clean,rootPath),string(os.PathSeparator))
 localParts:=len(parts)
 if path!=""{parts=append(parts,strings.Split(path,"/")...)}
 for i,part:=range parts{
  next,e:=openSharedRelative(current,part,true);if e!=nil{return fail(e)}
  handles=append(handles,next)
  info,e:=sharedWindowsInfo(next,true);if e!=nil||info.VolumeSerialNumber!=rootInfo.VolumeSerialNumber{return fail(os.ErrInvalid)}
  if i>=localParts&&info.FileAttributes&(windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_ATTRIBUTE_SYSTEM)!=0{return fail(os.ErrInvalid)}
  current=next
 }
 file:=os.NewFile(uintptr(current),"shared-tree-directory");if file==nil{return fail(os.ErrInvalid)}
 handles=handles[:len(handles)-1]
 return file,func(){file.Close();closeHandles()},nil
}
func treeChildAllowed(dir *os.File,name string,isDir bool)bool{
 h,err:=openSharedRelative(windows.Handle(dir.Fd()),name,isDir);if err!=nil{return false};defer windows.CloseHandle(h)
 info,err:=sharedWindowsInfoBound(h,isDir,false);if err!=nil||info.FileAttributes&(windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_ATTRIBUTE_SYSTEM)!=0{return false}
 parent,err:=sharedWindowsInfo(windows.Handle(dir.Fd()),true)
 return err==nil&&info.VolumeSerialNumber==parent.VolumeSerialNumber
}
func readSharedText(directory,name string)(string,error){
 if !protocol.ValidSharedFileName(name){return "",os.ErrInvalid}
 return readTreeText(directory,name)
}
func readTreeText(directory,path string)(string,error){
 if !protocol.ValidTreePath(path,false){return "",os.ErrInvalid}
 parent,name:=splitTreePath(path)
 dir,closeDir,err:=openTreeDirectory(directory,parent);if err!=nil{return "",err};defer closeDir()
 h,err:=openSharedRelative(windows.Handle(dir.Fd()),name,false);if err!=nil{return "",err}
 file:=os.NewFile(uintptr(h),"shared-text");if file==nil{windows.CloseHandle(h);return "",os.ErrInvalid};defer file.Close()
 check:=func()bool{info,e:=sharedWindowsInfo(h,false);base,b:=sharedWindowsInfo(windows.Handle(dir.Fd()),true);return e==nil&&b==nil&&info.VolumeSerialNumber==base.VolumeSerialNumber}
 if !check(){return "",os.ErrInvalid}
 data,err:=io.ReadAll(io.LimitReader(file,protocol.MaxSharedFileBytes+1));if err!=nil{return "",err}
 if !check()||!protocol.ValidSharedText(string(data)){return "",os.ErrInvalid}
 return string(data),nil
}

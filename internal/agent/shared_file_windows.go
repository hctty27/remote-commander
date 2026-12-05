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

func sharedWindowsInfo(h windows.Handle,directory bool)(windows.ByHandleFileInformation,error){
 var info windows.ByHandleFileInformation
 kind,err:=windows.GetFileType(h);if err!=nil{return info,err}
 if kind!=windows.FILE_TYPE_DISK{return info,os.ErrInvalid}
 if err=windows.GetFileInformationByHandle(h,&info);err!=nil{return info,err}
 if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE|windows.FILE_ATTRIBUTE_OFFLINE)!=0{return info,os.ErrInvalid}
 isDirectory:=info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY!=0
 if isDirectory!=directory{return info,os.ErrInvalid}
 if !directory&&(info.FileAttributes&(windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_ATTRIBUTE_SYSTEM)!=0||info.NumberOfLinks!=1||info.FileSizeHigh!=0||info.FileSizeLow>protocol.MaxSharedFileBytes){return info,os.ErrInvalid}
 return info,nil
}

func readSharedText(directory,name string)(string,error){
 if !protocol.ValidSharedFileName(name)||!filepath.IsAbs(directory){return "",os.ErrInvalid}
 clean:=filepath.Clean(directory)
 volume:=filepath.VolumeName(clean)
 if len(volume)!=2||volume[1]!=':'||!((volume[0]>='A'&&volume[0]<='Z')||(volume[0]>='a'&&volume[0]<='z')){return "",os.ErrInvalid}
 rootPath:=volume+string(os.PathSeparator)
 if clean==rootPath||!strings.HasPrefix(clean,rootPath){return "",os.ErrInvalid}
 rootName,err:=windows.UTF16PtrFromString(rootPath);if err!=nil{return "",err}
 if windows.GetDriveType(rootName)!=windows.DRIVE_FIXED{return "",os.ErrPermission}
 root,err:=windows.CreateFile(rootName,windows.FILE_GENERIC_READ,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
 if err!=nil{return "",err}
 defer windows.CloseHandle(root)
 if _,err=sharedWindowsInfo(root,true);err!=nil{return "",err}
 current:=root
 // Pin every ancestor, rejecting reparse points at each hop.
 for _,part:=range strings.Split(strings.TrimPrefix(clean,rootPath),string(os.PathSeparator)){
  next,err:=openSharedRelative(current,part,true);if err!=nil{return "",err}
  defer windows.CloseHandle(next)
  if _,err=sharedWindowsInfo(next,true);err!=nil{return "",err}
  current=next
 }
 h,err:=openSharedRelative(current,name,false);if err!=nil{return "",err}
 file:=os.NewFile(uintptr(h),"shared-text")
 if file==nil{windows.CloseHandle(h);return "",os.ErrInvalid}
 defer file.Close()
 if _,err=sharedWindowsInfo(h,false);err!=nil{return "",err}
 data,err:=io.ReadAll(io.LimitReader(file,protocol.MaxSharedFileBytes+1));if err!=nil{return "",err}
 if !protocol.ValidSharedText(string(data)){return "",os.ErrInvalid}
 // Recheck links/size/attributes on the same handle after reading.
 if _,err=sharedWindowsInfo(h,false);err!=nil{return "",err}
 return string(data),nil
}

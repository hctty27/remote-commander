//go:build linux

package agent
import("os";"path/filepath";"testing";"time";"github.com/hctty27/remote-commander/internal/protocol")
func TestCreateSharedTextNoOverwrite(t *testing.T){
 dir:=t.TempDir()
 cfg:=Config{FileCreateDirectory:dir}
 q:=protocol.RPCRequest{ID:"0123456789abcdef0123456789abcdef",Method:protocol.MethodFileCreate,Create:&protocol.FileCreateRequest{Name:"note.txt",Text:"hello 世界",DeadlineMillis:time.Now().Add(10*time.Second).UnixMilli()}}
 if r:=localRPC(Config{FileTreeDirectory:dir},q);r.Error!="unsupported_method"{t.Fatal("read share enabled writing")}
 r:=localRPC(cfg,q)
 if r.Error!=""||r.Creation==nil||!r.MatchesRequest(q){t.Fatalf("create failed: %+v",r)}
 target:=filepath.Join(dir,"note.txt")
 data,err:=os.ReadFile(target);if err!=nil||string(data)!="hello 世界"{t.Fatalf("bad content: %q %v",data,err)}
 st,err:=os.Stat(target);if err!=nil||st.Mode().Perm()!=0600{t.Fatal("bad mode")}
 q.Create.Text="replacement"
 if r:=localRPC(cfg,q);r.Error!="create_not_committed"{t.Fatal("overwrite was not denied")}
 data,err=os.ReadFile(target);if err!=nil||string(data)!="hello 世界"{t.Fatal("target changed")}
 outside:=filepath.Join(t.TempDir(),"outside.txt")
 if err=os.WriteFile(outside,[]byte("private"),0600);err!=nil{t.Fatal(err)}
 if err=os.Symlink(outside,filepath.Join(dir,"link.txt"));err!=nil{t.Fatal(err)}
 q.Create.Name="link.txt"
 if r:=localRPC(cfg,q);r.Error!="create_not_committed"{t.Fatal("symlink overwritten")}
 q.Create.Name="expired.txt";q.Create.DeadlineMillis=time.Now().Add(-time.Second).UnixMilli()
 if r:=localRPC(cfg,q);r.Error!="create_not_committed"{t.Fatal("expired write accepted")}
 if _,err=os.Stat(filepath.Join(dir,"expired.txt"));!os.IsNotExist(err){t.Fatal("expired file created")}
 entries,err:=os.ReadDir(dir);if err!=nil||len(entries)!=2{t.Fatalf("temporary files left: %v %v",entries,err)}
}

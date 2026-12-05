package protocol

import("testing";"time";"strings")
func TestFileCreateValidationAndReceipt(t *testing.T){
 for _,name:=range []string{"../a.txt","x.sh","CON.txt","a/b.txt","a\u202e.txt",".hidden.txt"}{if ValidCreateText(name,"hello"){t.Errorf("accepted %q",name)}}
 for _,text:=range []string{"x\x00","x\u202e",strings.Repeat("x",MaxSharedFileBytes+1)}{if ValidCreateText("a.txt",text){t.Fatal("invalid text accepted")}}
 now:=time.Now()
 q:=RPCRequest{ID:"0123456789abcdef0123456789abcdef",Method:MethodFileCreate,Create:&FileCreateRequest{Name:"中文.txt",Text:"hello\n世界",DeadlineMillis:now.Add(time.Second).UnixMilli()}}
 if !q.Valid()||!q.Create.Live(now)||q.Create.Live(now.Add(2*time.Second)){t.Fatal("bad lifetime")}
 reply:=RPCResponse{ID:q.ID,Creation:&FileCreationReceipt{Name:q.Create.Name,Bytes:len(q.Create.Text),SHA256:TextSHA256(q.Create.Text)}}
 if !reply.MatchesRequest(q){t.Fatal("valid receipt rejected")}
 reply.Creation.SHA256=TextSHA256("different")
 if reply.MatchesRequest(q){t.Fatal("wrong content digest accepted")}
 q.Method=MethodTreeList
 if q.Valid(){t.Fatal("create payload accepted for read method")}
}

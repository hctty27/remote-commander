package store

import (
 "context"
 "errors"
 "fmt"
 "os"
 "sync"
 "sync/atomic"
 "testing"
 "time"
 "github.com/hctty27/remote-commander/internal/approval"
)

func TestPersistentApprovalLifecycle(t *testing.T){
 url:=os.Getenv("TEST_DATABASE_URL");if url==""{t.Skip("TEST_DATABASE_URL not configured")}
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 p,err:=Open(ctx,url);if err!=nil{t.Fatal(err)}
 if err=p.Migrate(ctx);err!=nil{p.Close();t.Fatal(err)}
 op:=approval.Operation{Issuer:"https://auth.example.com",Subject:"alice",DeviceID:fmt.Sprintf("approval-ci-%d",time.Now().UnixNano()),DeviceGeneration:"generation-1",Kind:"example.review",Arguments:[]byte("exact reviewed test bytes")}
 r,err:=p.CreateApproval(ctx,op,time.Minute);p.Close();if err!=nil{t.Fatal(err)}
 p,err=Open(ctx,url);if err!=nil{t.Fatal(err)}
 defer p.Close()
 defer func(){_,_=p.pool.Exec(context.Background(),"DELETE FROM operation_approvals WHERE device_id=$1",op.DeviceID);_,_=p.pool.Exec(context.Background(),"DELETE FROM audit_events WHERE device_id=$1",op.DeviceID)}()
 get:=func(id string,want approval.State){
  got,ok,err:=p.GetApproval(ctx,id);if err!=nil||!ok||got.State!=want{t.Fatalf("state=%v want=%v exists=%v err=%v",got.State,want,ok,err)}
 }
 get(r.ID,approval.Pending)
 if !errors.Is(p.ConsumeApproval(ctx,r.ID,op),approval.ErrDenied){t.Fatal("pending approval consumed")}
 bad:=op;bad.Arguments=[]byte("changed")
 if !errors.Is(p.DecideApproval(ctx,r.ID,bad,"reviewer",true),approval.ErrDenied){t.Fatal("mismatched operation approved")}
 if err:=p.DecideApproval(ctx,r.ID,op,"reviewer",true);err!=nil{t.Fatal(err)}
 get(r.ID,approval.Approved)
 for _,mutate:=range []func(*approval.Operation){
  func(o *approval.Operation){o.Subject="bob"},func(o *approval.Operation){o.Issuer="other"},func(o *approval.Operation){o.DeviceID="other"},func(o *approval.Operation){o.DeviceGeneration="generation-2"},func(o *approval.Operation){o.Kind="other"},func(o *approval.Operation){o.Arguments=[]byte("changed")},
 }{bad:=op;mutate(&bad);if !errors.Is(p.ConsumeApproval(ctx,r.ID,bad),approval.ErrDenied){t.Fatal("mismatched operation consumed")}}
 var successes atomic.Int32
 var wg sync.WaitGroup
 for i:=0;i<20;i++{wg.Add(1);go func(){defer wg.Done();err:=p.ConsumeApproval(ctx,r.ID,op);if err==nil{successes.Add(1)}else if !errors.Is(err,approval.ErrDenied){t.Errorf("consume: %v",err)}}()}
 wg.Wait();if successes.Load()!=1{t.Fatalf("consumed %d times",successes.Load())}
 get(r.ID,approval.Consumed)
 var count int
 if err:=p.pool.QueryRow(ctx,"SELECT count(*) FROM audit_events WHERE device_id=$1 AND action='approval.consume'",op.DeviceID).Scan(&count);err!=nil||count!=1{t.Fatalf("consume audit count %d err %v",count,err)}
 rejected,err:=p.CreateApproval(ctx,op,time.Minute);if err!=nil{t.Fatal(err)}
 if err:=p.DecideApproval(ctx,rejected.ID,op,"reviewer",false);err!=nil{t.Fatal(err)}
 get(rejected.ID,approval.Rejected)
 if !errors.Is(p.DecideApproval(ctx,rejected.ID,op,"reviewer",true),approval.ErrDenied){t.Fatal("rejection reversed")}
 expired,err:=p.CreateApproval(ctx,op,time.Minute);if err!=nil{t.Fatal(err)}
 if err:=p.DecideApproval(ctx,expired.ID,op,"reviewer",true);err!=nil{t.Fatal(err)}
 if _,err:=p.pool.Exec(ctx,"UPDATE operation_approvals SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1",expired.ID);err!=nil{t.Fatal(err)}
 get(expired.ID,approval.State("expired"))
 if !errors.Is(p.ConsumeApproval(ctx,expired.ID,op),approval.ErrDenied){t.Fatal("expired approval consumed")}
}

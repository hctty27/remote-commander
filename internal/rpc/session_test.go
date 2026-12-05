package rpc

import (
 "context"
 "errors"
 "testing"
 "time"
 "github.com/hctty27/remote-commander/internal/protocol"
)
func next(t *testing.T,s *Session)*protocol.RPCRequest{
 t.Helper()
 deadline:=time.Now().Add(2*time.Second)
 for time.Now().Before(deadline){if r:=s.Next();r!=nil{return r};time.Sleep(time.Millisecond)}
 t.Fatal("request not queued");return nil
}
func response(id string)protocol.RPCResponse{return protocol.RPCResponse{ID:id,Runtime:&protocol.RuntimeInfo{OS:"linux",Architecture:"amd64",LogicalCPU:2,GoVersion:"go-test"}}}
func TestSessionRequestResponse(t *testing.T){
 s:=New();defer s.Close()
 result:=make(chan protocol.RPCResponse,1);errs:=make(chan error,1)
 go func(){r,e:=s.Call(context.Background(),protocol.MethodRuntimeInfo);result<-r;errs<-e}()
 r:=next(t,s)
 other:=New();defer other.Close()
 if other.Deliver(response(r.ID)){t.Fatal("cross session response accepted")}
 if s.Deliver(response("00000000000000000000000000000000")){t.Fatal("unknown ID accepted")}
 if !s.Deliver(response(r.ID)){t.Fatal("valid response rejected")}
 if s.Deliver(response(r.ID)){t.Fatal("duplicate accepted")}
 select{case got:=<-result:if got.ID!=r.ID||got.Runtime==nil{t.Fatal("wrong response")};if err:=<-errs;err!=nil{t.Fatal(err)};case <-time.After(2*time.Second):t.Fatal("call did not complete")}
}
func TestSessionCancellationAndClose(t *testing.T){
 s:=New();ctx,cancel:=context.WithCancel(context.Background())
 done:=make(chan error,1)
 go func(){_,e:=s.Call(ctx,protocol.MethodRuntimeInfo);done<-e}()
 r:=next(t,s);cancel()
 if e:=<-done;!errors.Is(e,context.Canceled){t.Fatal(e)}
 if s.Deliver(response(r.ID)){t.Fatal("late reply accepted")}
 go func(){_,e:=s.Call(context.Background(),protocol.MethodRuntimeInfo);done<-e}()
 _=next(t,s);s.Close()
 if e:=<-done;!errors.Is(e,ErrClosed){t.Fatal(e)}
 if _,e:=s.Call(context.Background(),"shell");!errors.Is(e,ErrUnsupported){t.Fatal("unsupported method accepted")}
 if _,e:=s.Call(context.Background(),protocol.MethodRuntimeInfo);!errors.Is(e,ErrClosed){t.Fatal("closed session accepted")}
}
func TestSessionLimit(t *testing.T){
 s:=New();defer s.Close();done:=make(chan error,MaxPending)
 for i:=0;i<MaxPending;i++{go func(){_,e:=s.Call(context.Background(),protocol.MethodRuntimeInfo);done<-e}();_=next(t,s)}
 if _,e:=s.Call(context.Background(),protocol.MethodRuntimeInfo);!errors.Is(e,ErrBusy){t.Fatal("limit not enforced")}
 s.Close()
 for i:=0;i<MaxPending;i++{if e:=<-done;!errors.Is(e,ErrClosed){t.Fatal(e)}}
}

package approval

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)
func operation()Operation{return Operation{Issuer:"issuer",Subject:"alice",DeviceID:"work-win",DeviceGeneration:"generation-1",Kind:"example.write",Arguments:[]byte("exact reviewed arguments")}}
func TestApprovalBindingAndSingleUse(t *testing.T){
	now:=time.Now();op:=operation()
	r,err:=New(op,now,time.Minute);if err!=nil{t.Fatal(err)}
	if !errors.Is(r.Consume(op,now),ErrDenied){t.Fatal("pending must not be usable")}
	bad:=op;bad.Arguments=[]byte("changed arguments")
	if !errors.Is(r.Decide(bad,"admin",true,now),ErrDenied){t.Fatal("changed arguments must not be approved")}
	if err:=r.Decide(op,"admin",true,now);err!=nil{t.Fatal(err)}
	for _,change:=range []func(*Operation){
		func(o *Operation){o.Subject="bob"},func(o *Operation){o.Issuer="other"},func(o *Operation){o.DeviceID="other-device"},func(o *Operation){o.DeviceGeneration="generation-2"},func(o *Operation){o.Kind="other"},func(o *Operation){o.Arguments=[]byte("changed")},
	}{bad:=op;change(&bad);if !errors.Is(r.Consume(bad,now),ErrDenied){t.Fatal("changed operation accepted")}}
	var successes atomic.Int32;var wg sync.WaitGroup
	for i:=0;i<20;i++{wg.Add(1);go func(){defer wg.Done();if r.Consume(op,now)==nil{successes.Add(1)}}()}
	wg.Wait();if successes.Load()!=1{t.Fatalf("consumed %d times",successes.Load())}
	if r.State(now)!=Consumed{t.Fatal("incorrect final state")}
}
func TestApprovalRejectAndExpire(t *testing.T){
	now:=time.Now();op:=operation()
	r,_:=New(op,now,time.Minute)
	if err:=r.Decide(op,"admin",false,now);err!=nil{t.Fatal(err)}
	if r.State(now)!=Rejected||!errors.Is(r.Decide(op,"admin",true,now),ErrDenied)||!errors.Is(r.Consume(op,now),ErrDenied){t.Fatal("rejected approval reused")}
	r,_=New(op,now,time.Minute)
	if err:=r.Decide(op,"admin",true,now);err!=nil{t.Fatal(err)}
	if r.State(now.Add(time.Minute))!="expired"||!errors.Is(r.Consume(op,now.Add(time.Minute)),ErrDenied){t.Fatal("expired approval reused")}
}

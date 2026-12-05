// Package rpc implements bounded, connection-local requests.
// It does not authorize callers; mutation requests must be authorized before enqueue.
package rpc

import (
 "context"
 "crypto/rand"
 "encoding/hex"
 "errors"
 "sync"
 "time"
 "github.com/hctty27/remote-commander/internal/protocol"
)

var ErrClosed=errors.New("RPC session closed")
var ErrBusy=errors.New("RPC session request limit reached")
var ErrUnsupported=errors.New("RPC method not supported")
const MaxPending=8
const MaxWait=90*time.Second

type pending struct {
 request protocol.RPCRequest
 sent bool
 result chan protocol.RPCResponse
}

type Session struct {
 mu sync.Mutex
 pending map[string]*pending
 queue []string
 closed chan struct{}
 ready chan struct{}
 stopped bool
}

func New()*Session{return &Session{pending:make(map[string]*pending),closed:make(chan struct{}),ready:make(chan struct{},1)}}

func(s *Session)Call(ctx context.Context,method string)(protocol.RPCResponse,error){
 return s.call(ctx,method,"","")
}
func(s *Session)CallFile(ctx context.Context,name string)(protocol.RPCResponse,error){return s.call(ctx,protocol.MethodSharedFile,name,"")}
func(s *Session)CallTree(ctx context.Context,method,path,query string)(protocol.RPCResponse,error){
 if method!=protocol.MethodTreeRead&&method!=protocol.MethodTreeList&&method!=protocol.MethodTreeFind&&method!=protocol.MethodTreeSearch{return protocol.RPCResponse{},ErrUnsupported}
 return s.call(ctx,method,path,query)
}
func(s *Session)CallCreate(ctx context.Context,input protocol.FileCreateRequest)(protocol.RPCResponse,error){
 return s.callRequest(ctx,protocol.RPCRequest{Method:protocol.MethodFileCreate,Create:&input})
}
func(s *Session)call(ctx context.Context,method,name,query string)(protocol.RPCResponse,error){
 return s.callRequest(ctx,protocol.RPCRequest{Method:method,Name:name,Query:query})
}
func(s *Session)callRequest(ctx context.Context,request protocol.RPCRequest)(protocol.RPCResponse,error){
 request.ID="00000000000000000000000000000000"
 if !request.Valid(){return protocol.RPCResponse{},ErrUnsupported}
 ctx,cancel:=context.WithTimeout(ctx,MaxWait);defer cancel()
 if err:=ctx.Err();err!=nil{return protocol.RPCResponse{},err}
 random:=make([]byte,16)
 if _,err:=rand.Read(random);err!=nil{return protocol.RPCResponse{},err}
 id:=hex.EncodeToString(random)
 request.ID=id
 p:=&pending{request:request,result:make(chan protocol.RPCResponse,1)}
 s.mu.Lock()
 if s.stopped{s.mu.Unlock();return protocol.RPCResponse{},ErrClosed}
 if len(s.pending)>=MaxPending{s.mu.Unlock();return protocol.RPCResponse{},ErrBusy}
 s.pending[id]=p;s.queue=append(s.queue,id)
 select{case s.ready<-struct{}{}:default:}
 s.mu.Unlock()
 defer func(){
  s.mu.Lock();defer s.mu.Unlock()
  delete(s.pending,id)
  for i,q:=range s.queue{if q==id{s.queue=append(s.queue[:i],s.queue[i+1:]...);break}}
 }()
 select{
 case <-s.closed:return protocol.RPCResponse{},ErrClosed
 case <-ctx.Done():return protocol.RPCResponse{},ctx.Err()
 case r:=<-p.result:
  if err:=ctx.Err();err!=nil{return protocol.RPCResponse{},err}
  select{case <-s.closed:return protocol.RPCResponse{},ErrClosed;default:}
  return r,nil
 }
}

// Next hands out at most one queued request per heartbeat. No replay occurs.
func(s *Session)Next()*protocol.RPCRequest{
 s.mu.Lock();defer s.mu.Unlock()
 if s.stopped{return nil}
 for len(s.queue)>0{
  id:=s.queue[0];s.queue=s.queue[1:]
  if p:=s.pending[id];p!=nil&&!p.sent{p.sent=true;r:=p.request;return &r}
 }
 return nil
}

// Deliver ignores unknown, duplicate and expired IDs. Only a request already
// handed out on this connection can receive a reply.
func(s *Session)Deliver(r protocol.RPCResponse)bool{
 if !r.Valid(){return false}
 s.mu.Lock();defer s.mu.Unlock()
 p:=s.pending[r.ID]
 if s.stopped||p==nil||!p.sent||!r.MatchesRequest(p.request){return false}
 select{case p.result<-r:p.sent=false;return true;default:return false}
}

func(s *Session)Close(){
 s.mu.Lock();defer s.mu.Unlock()
 if !s.stopped{s.stopped=true;close(s.closed);s.queue=nil;clear(s.pending)}
}

// Ready coalesces queue wakeups; callers drain Next until nil.
func(s *Session)Ready()<-chan struct{}{return s.ready}

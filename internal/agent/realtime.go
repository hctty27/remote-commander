package agent

import (
 "context"
 "fmt"
 "time"
 "github.com/coder/websocket"
 "github.com/coder/websocket/wsjson"
 "github.com/hctty27/remote-commander/internal/protocol"
)

func runRealtime(parent context.Context,conn *websocket.Conn,cfg Config)error{
 interval:=cfg.HeartbeatInterval
 ctx,cancel:=context.WithCancel(parent);defer cancel()
 done:=make(chan struct{})
 defer func(){cancel();<-done}()
 write:=func(message protocol.AgentMessage)error{
  w,stop:=context.WithTimeout(ctx,5*time.Second);defer stop()
  return wsjson.Write(w,conn,message)
 }
 go func(){
  defer close(done)
  ticker:=time.NewTicker(interval);defer ticker.Stop()
  for{
   if err:=write(protocol.AgentMessage{Type:protocol.MessageHeartbeat,SentAt:time.Now().UTC()});err!=nil{cancel();return}
   select{case <-ctx.Done():return;case <-ticker.C:}
  }
 }()
 lastAck:=time.Now()
 for{
  read,stop:=context.WithDeadline(ctx,lastAck.Add(2*interval+10*time.Second))
  var msg protocol.AgentMessage
  err:=wsjson.Read(read,conn,&msg);stop()
  if err!=nil{return err}
  switch msg.Type{
  case protocol.MessageHeartbeatAck:
   if msg.Request!=nil||msg.Response!=nil{return fmt.Errorf("invalid heartbeat acknowledgement")}
   lastAck=time.Now()
  case protocol.MessageRPCRequest:
   if msg.Request==nil||msg.Response!=nil||!protocol.ValidRequestID(msg.Request.ID){return fmt.Errorf("invalid RPC request")}
   response:=localRPC(cfg,*msg.Request)
   if err:=write(protocol.AgentMessage{Type:protocol.MessageRPCResponse,Response:&response});err!=nil{return err}
  default:return fmt.Errorf("unsupported message")
  }
 }
}

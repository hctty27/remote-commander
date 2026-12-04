//go:build windows

package main

import (
	"context"
	"fmt"
	"log"
	"time"
	"golang.org/x/sys/windows/svc"
)

const serviceName = "RemoteCommanderAgent"
type agentService struct{}
func (agentService) Execute(_ []string,requests <-chan svc.ChangeRequest,status chan<- svc.Status)(bool,uint32){
	status<-svc.Status{State:svc.StartPending}
	ctx,cancel:=context.WithCancel(context.Background());defer cancel()
	done:=make(chan error,1);go func(){done<-runAgent(ctx,false,true)}()
	current:=svc.Status{State:svc.Running,Accepts:svc.AcceptStop|svc.AcceptShutdown}
	status<-current
	for {
		select {
		case err:=<-done:
			if err!=nil{log.Print(err);return true,1}
			return false,0
		case req,ok:=<-requests:
			if !ok{cancel();return false,0}
			switch req.Cmd{
			case svc.Interrogate:status<-current
			case svc.Stop,svc.Shutdown:
				status<-svc.Status{State:svc.StopPending,WaitHint:15000}
				cancel()
				select{case err:=<-done:if err!=nil{return true,1};return false,0;case <-time.After(15*time.Second):return true,2}
			}
		}
	}
}
func runPlatformService(pairOnly bool)(bool,error){
	isService,err:=svc.IsWindowsService();if err!=nil{return false,err}
	if !isService{return false,nil}
	if pairOnly{return true,fmt.Errorf("--pair-only is not allowed in service mode")}
	return true,svc.Run(serviceName,agentService{})
}

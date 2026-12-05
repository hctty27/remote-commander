package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
	"github.com/hctty27/remote-commander/internal/agent"
)

func main() {
	configPath:=flag.String("config","","absolute path to agent credentials")
	pairOnly:=flag.Bool("pair-only",false,"pair and save credentials, then exit")
	flag.Parse()
	if *configPath!="" { if err:=os.Setenv("AGENT_CONFIG_PATH",*configPath);err!=nil{log.Fatal(err)} }
	handled,err:=runPlatformService(*pairOnly)
	if err!=nil{log.Fatal(err)}
	if handled{return}
	ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM);defer stop()
	if err:=runAgent(ctx,*pairOnly,false);err!=nil{log.Fatal(err)}
}

func runAgent(ctx context.Context,pairOnly,service bool)error{
	serverURL,deviceID,deviceName:=os.Getenv("SERVER_URL"),os.Getenv("DEVICE_ID"),os.Getenv("DEVICE_NAME")
	if deviceName==""{deviceName,_=os.Hostname();if deviceName==""{deviceName="unknown-device"}}
	pairToken:=os.Getenv("PAIRING_TOKEN")
	token:=os.Getenv("AGENT_TOKEN")
	if service && (pairToken!="" || token!="" || pairOnly){return fmt.Errorf("service mode requires pre-paired saved credentials")}
	if pairOnly && pairToken==""{return fmt.Errorf("--pair-only requires PAIRING_TOKEN")}
	if pairToken!=""{
		pairCtx,cancel:=context.WithTimeout(ctx,25*time.Second)
		var err error
		token,err=agent.Pair(pairCtx,agent.PairConfig{ServerURL:serverURL,DeviceID:deviceID,DeviceName:deviceName,PairingToken:pairToken});cancel()
		if err!=nil{return fmt.Errorf("device pairing failed: %w",err)}
		path,err:=agent.SaveCredentials(agent.SavedCredentials{ServerURL:serverURL,DeviceID:deviceID,Token:token})
		if err!=nil{return fmt.Errorf("device paired but saving credentials failed: %w",err)}
		log.Printf("device %q paired; credentials saved to %s",deviceID,path)
		if pairOnly{return nil}
	}else if token==""{
		saved,err:=agent.LoadCredentials()
		if err!=nil{if errors.Is(err,os.ErrNotExist){return fmt.Errorf("no saved credentials; pair the device first")};return err}
		if serverURL!="" && serverURL!=saved.ServerURL{return fmt.Errorf("SERVER_URL differs from saved credentials")}
		if deviceID!="" && deviceID!=saved.DeviceID{return fmt.Errorf("DEVICE_ID differs from saved credentials")}
		serverURL,deviceID,token=saved.ServerURL,saved.DeviceID,saved.Token
	}
	interval:=15*time.Second
	if raw:=os.Getenv("AGENT_HEARTBEAT_INTERVAL");raw!=""{var err error;interval,err=time.ParseDuration(raw);if err!=nil{return fmt.Errorf("invalid heartbeat interval: %w",err)}}
	return agent.Run(ctx,agent.Config{ServerURL:serverURL,DeviceID:deviceID,Token:token,HeartbeatInterval:interval,EnableRuntimeInfo:os.Getenv("AGENT_ENABLE_RUNTIME_INFO")=="true",SharedDirectory:os.Getenv("AGENT_SHARED_DIRECTORY"),FileReadDirectory:os.Getenv("AGENT_FILE_READ_DIRECTORY"),FileTreeDirectory:os.Getenv("AGENT_FILE_TREE_DIRECTORY"),FileCreateDirectory:os.Getenv("AGENT_FILE_CREATE_DIRECTORY")},log.Printf)
}

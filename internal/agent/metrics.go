package agent

import (
 "context"
 "os"
 "runtime"
 "strings"
 "time"

 "github.com/hctty27/remote-commander/internal/protocol"
 "github.com/shirou/gopsutil/v4/cpu"
 "github.com/shirou/gopsutil/v4/disk"
 "github.com/shirou/gopsutil/v4/host"
 "github.com/shirou/gopsutil/v4/mem"
)

// Collect fixed aggregate counters only. No per-process data, path arguments,
// environment contents or directory listings are transmitted. Unavailable
// counters are omitted instead of being reported as zero.
func collectSystemMetrics()*protocol.SystemMetrics{
 ctx,cancel:=context.WithTimeout(context.Background(),2*time.Second)
 defer cancel()
 m:=&protocol.SystemMetrics{}
 if values,err:=cpu.PercentWithContext(ctx,250*time.Millisecond,false);err==nil&&len(values)==1&&values[0]>=0&&values[0]<=100{m.CPUPercent=&values[0]}
 if v,err:=mem.VirtualMemoryWithContext(ctx);err==nil&&v.Total>0&&v.Available<=v.Total{m.Memory=&protocol.Capacity{TotalBytes:v.Total,AvailableBytes:v.Available}}
 if root:=systemVolume();root!=""{
  if v,err:=disk.UsageWithContext(ctx,root);err==nil&&v.Total>0&&v.Free<=v.Total{m.SystemVolume=&protocol.Capacity{TotalBytes:v.Total,AvailableBytes:v.Free}}
 }
 if v,err:=host.UptimeWithContext(ctx);err==nil{m.UptimeSeconds=&v}
 return m
}

func systemVolume()string{
 if runtime.GOOS=="linux"{return "/"}
 if runtime.GOOS=="windows"{
  drive:=strings.ToUpper(os.Getenv("SystemDrive"))
  if len(drive)==2&&drive[0]>='A'&&drive[0]<='Z'&&drive[1]==':'{return drive+"\\"}
 }
 return ""
}

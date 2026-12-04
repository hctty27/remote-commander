package store

import (
 "context"
 "os"
 "sync"
 "testing"
 "time"
)

func TestConcurrentMigrations(t *testing.T){
 url:=os.Getenv("TEST_DATABASE_URL");if url==""{t.Skip("TEST_DATABASE_URL not configured")}
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 p,err:=Open(ctx,url);if err!=nil{t.Fatal(err)};defer p.Close()
 var wg sync.WaitGroup
 for i:=0;i<8;i++{wg.Add(1);go func(){defer wg.Done();if err:=p.Migrate(ctx);err!=nil{t.Errorf("migration: %v",err)}}()}
 wg.Wait()
}

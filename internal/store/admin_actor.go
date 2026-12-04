package store

import "context"

type adminActorKey struct{}
type adminActor struct {issuer,subject string}

// WithAdminActor is called only after server-side administrator authentication.
func WithAdminActor(ctx context.Context,issuer,subject string)context.Context{
 return context.WithValue(ctx,adminActorKey{},adminActor{issuer,subject})
}
func adminActorFrom(ctx context.Context)(string,string){
 actor,_:=ctx.Value(adminActorKey{}).(adminActor)
 return actor.issuer,actor.subject
}

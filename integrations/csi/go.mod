module github.com/iishabakaev/rs-pass/integrations/csi

go 1.27.0

require (
	github.com/iishabakaev/rs-pass/sdk/go v0.0.0
	google.golang.org/grpc v1.85.0
	sigs.k8s.io/secrets-store-csi-driver v1.6.2
)

require (
	golang.org/x/net v0.61.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261026165753-2ffab32bce7e // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace github.com/iishabakaev/rs-pass/sdk/go => ../../sdk/go

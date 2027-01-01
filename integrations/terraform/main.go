package main

import (
	"context"
	"fmt"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/iishabakaev/rs-pass/integrations/terraform/internal/provider"
)

func main() {
	if err := providerserver.Serve(context.Background(), provider.New, providerserver.ServeOpts{
		Address:         "registry.terraform.io/iishabakaev/rspass",
		ProtocolVersion: 6,
	}); err != nil {
		fmt.Fprintln(os.Stderr, "rs-pass: provider stopped")
		os.Exit(1)
	}
}

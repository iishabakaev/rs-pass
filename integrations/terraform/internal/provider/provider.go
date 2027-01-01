package provider

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	rspass "github.com/iishabakaev/rs-pass/sdk/go"
)

const tokenEnvironment = "RS_PASS_CONNECT_TOKEN"

// New returns a read-only provider backed by the connect API.
func New() provider.Provider { return &rspassProvider{} }

type rspassProvider struct{}

type providerModel struct {
	Endpoint       types.String `tfsdk:"endpoint"`
	CAPEM          types.String `tfsdk:"ca_pem"`
	AllowHTTP      types.Bool   `tfsdk:"allow_http"`
	TimeoutSeconds types.Int64  `tfsdk:"timeout_seconds"`
}

func (providerModel) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "rspass.providerModel{redacted}")
}

type connection struct {
	endpoint string
	token    string
	options  rspass.Options
}

func (connection) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "rspass.connection{redacted}")
}

func (*rspassProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "rspass"
	resp.Version = "dev"
}

func (*rspassProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Read-only access to rs-pass connect. Credentials come only from RS_PASS_CONNECT_TOKEN.",
		Attributes: map[string]schema.Attribute{
			"endpoint": schema.StringAttribute{
				Required:    true,
				Description: "HTTPS origin of connect, without credentials, query or fragment.",
			},
			"ca_pem": schema.StringAttribute{
				Optional:    true,
				Description: "PEM CA bundle replacing system roots, at most 1 MiB.",
			},
			"allow_http": schema.BoolAttribute{
				Optional:    true,
				Description: "Explicitly permit plaintext HTTP on a trusted network. Defaults to false.",
			},
			"timeout_seconds": schema.Int64Attribute{
				Optional:    true,
				Description: "Whole-request timeout in seconds, from 1 to 600. Defaults to 30.",
			},
		},
	}
}

func (*rspassProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var config providerModel
	if req.Config.Get(ctx, &config).HasError() {
		resp.Diagnostics.AddError("Invalid provider configuration", "Provider configuration could not be decoded.")
		return
	}
	if config.Endpoint.IsNull() || config.Endpoint.IsUnknown() || config.CAPEM.IsUnknown() ||
		config.AllowHTTP.IsUnknown() || config.TimeoutSeconds.IsUnknown() {
		resp.Diagnostics.AddError("Invalid provider configuration", "All configured provider attributes must be known before reading secrets.")
		return
	}
	configured, ok := config.connection()
	if !ok {
		resp.Diagnostics.AddError("Invalid provider configuration", "Check the endpoint, CA bundle, timeout and RS_PASS_CONNECT_TOKEN connect client credential.")
		return
	}
	resp.DataSourceData = configured
}

func (config providerModel) connection() (*connection, bool) {
	seconds := int64(30)
	if !config.TimeoutSeconds.IsNull() {
		seconds = config.TimeoutSeconds.ValueInt64()
	}
	if seconds < 1 || seconds > 600 {
		return nil, false
	}
	options := rspass.Options{
		AllowHTTP: config.AllowHTTP.ValueBool(),
		Timeout:   time.Duration(seconds) * time.Second,
	}
	if !config.CAPEM.IsNull() {
		pem := config.CAPEM.ValueString()
		if len(pem) > 1<<20 {
			return nil, false
		}
		options.RootCAs = x509.NewCertPool()
		if !options.RootCAs.AppendCertsFromPEM([]byte(pem)) {
			return nil, false
		}
	}
	configured := &connection{
		endpoint: config.Endpoint.ValueString(),
		token:    os.Getenv(tokenEnvironment),
		options:  options,
	}
	client, err := configured.client()
	if err != nil {
		return nil, false
	}
	client.Close()
	return configured, true
}

func (c *connection) client() (*rspass.Client, error) {
	return rspass.New(c.endpoint, c.token, c.options)
}

func (*rspassProvider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{func() datasource.DataSource { return &secretDataSource{} }}
}

func (*rspassProvider) Resources(context.Context) []func() resource.Resource { return nil }

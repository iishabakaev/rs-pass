package provider

import (
	"context"
	"fmt"
	"io"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ datasource.DataSourceWithConfigure = (*secretDataSource)(nil)

type secretDataSource struct {
	connection *connection
}

type secretModel struct {
	Vault types.String `tfsdk:"vault"`
	Item  types.String `tfsdk:"item"`
	Field types.String `tfsdk:"field"`
	Value types.String `tfsdk:"value"`
}

func (secretModel) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "rspass.secretModel{redacted}")
}

func (*secretDataSource) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "rspass.secretDataSource{redacted}")
}

func (*secretDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_secret"
}

func (*secretDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Read one literal field through connect. The sensitive plaintext value is retained in Terraform state and saved plans.",
		Attributes: map[string]schema.Attribute{
			"vault": schema.StringAttribute{Required: true, Description: "Literal vault UUID or unique prefix."},
			"item":  schema.StringAttribute{Required: true, Description: "Literal item UUID or exact title."},
			"field": schema.StringAttribute{Required: true, Description: "Literal field name."},
			"value": schema.StringAttribute{Computed: true, Sensitive: true, Description: "Plaintext field value; protect state, saved plans and downstream consumers."},
		},
	}
}

func (s *secretDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	configured, ok := req.ProviderData.(*connection)
	if !ok {
		resp.Diagnostics.AddError("Provider unavailable", "The connect client configuration is unavailable.")
		return
	}
	s.connection = configured
}

func (s *secretDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	if s.connection == nil {
		resp.Diagnostics.AddError("Provider unavailable", "Configure the provider before reading secrets.")
		return
	}
	var data secretModel
	if req.Config.Get(ctx, &data).HasError() {
		resp.Diagnostics.AddError("Invalid secret reference", "The secret reference could not be decoded.")
		return
	}
	if data.Vault.IsNull() || data.Vault.IsUnknown() || data.Item.IsNull() || data.Item.IsUnknown() ||
		data.Field.IsNull() || data.Field.IsUnknown() {
		resp.Diagnostics.AddError("Invalid secret reference", "Vault, item and field must be known non-null strings.")
		return
	}
	client, err := s.connection.client()
	if err != nil {
		resp.Diagnostics.AddError("Provider unavailable", "The connect client configuration is invalid.")
		return
	}
	defer client.Close()
	value, err := client.Read(ctx, data.Vault.ValueString(), data.Item.ValueString(), data.Field.ValueString())
	if err != nil {
		// SDK errors contain only fixed messages or an HTTP status, never request or response data.
		resp.Diagnostics.AddError("Secret read failed", err.Error())
		return
	}
	data.Value = types.StringValue(value)
	if resp.State.Set(ctx, &data).HasError() {
		resp.Diagnostics.AddError("Secret read failed", "The secret value could not be encoded into state.")
	}
}

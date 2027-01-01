// SPDX-License-Identifier: MPL-2.0
//go:build linux || darwin

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	rspass "github.com/iishabakaev/rs-pass/sdk/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	csi "sigs.k8s.io/secrets-store-csi-driver/provider/v1alpha1"
)

const maxContents = 1 << 20

var fileName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)

type provider struct {
	csi.UnimplementedCSIDriverProviderServer
	endpoint string
	options  rspass.Options
}

type object struct {
	Path  string `json:"path"`
	Vault string `json:"vault"`
	Item  string `json:"item"`
	Field string `json:"field"`
}

func (*provider) Version(context.Context, *csi.VersionRequest) (*csi.VersionResponse, error) {
	return &csi.VersionResponse{Version: "v1alpha1", RuntimeName: "rs-pass", RuntimeVersion: "0.1.0"}, nil
}

func (p *provider) Mount(ctx context.Context, request *csi.MountRequest) (*csi.MountResponse, error) {
	objects, err := parseObjects(request.GetAttributes())
	if err != nil {
		return nil, err
	}
	var secrets map[string]string
	if json.Unmarshal([]byte(request.GetSecrets()), &secrets) != nil {
		return nil, status.Error(codes.Unauthenticated, "invalid connect token data")
	}
	token := strings.TrimSpace(secrets["token"])
	if token == "" {
		return nil, status.Error(codes.Unauthenticated, "connect token required")
	}
	mode, err := strconv.ParseInt(request.GetPermission(), 10, 32)
	if err != nil || mode < 0 || mode > 0o777 || mode&0o133 != 0 {
		return nil, status.Error(codes.InvalidArgument, "invalid CSI file permissions")
	}
	client, err := rspass.New(p.endpoint, token, p.options)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "invalid connect token")
	}
	defer client.Close()
	response := &csi.MountResponse{}
	total := 0
	for _, object := range objects {
		value, err := client.Read(ctx, object.Vault, object.Item, object.Field)
		if err != nil {
			return nil, mountError(err)
		}
		total += len(value)
		if total > maxContents {
			return nil, status.Error(codes.ResourceExhausted, "mount contents exceed 1 MiB")
		}
		response.Files = append(response.Files, &csi.File{Path: object.Path, Mode: int32(mode), Contents: []byte(value)})
		response.ObjectVersion = append(response.ObjectVersion, &csi.ObjectVersion{
			Id: object.Path, Version: version(token, object, value),
		})
	}
	return response, nil
}

func parseObjects(attributes string) ([]object, error) {
	var parameters map[string]string
	var objects []object
	if json.Unmarshal([]byte(attributes), &parameters) != nil ||
		json.Unmarshal([]byte(parameters["objects"]), &objects) != nil ||
		len(objects) == 0 || len(objects) > 128 {
		return nil, status.Error(codes.InvalidArgument, "invalid rs-pass objects")
	}
	seen := make(map[string]bool, len(objects))
	for _, object := range objects {
		path := strings.ToLower(object.Path)
		if !fileName.MatchString(object.Path) || seen[path] ||
			object.Vault == "" || object.Item == "" || object.Field == "" {
			return nil, status.Error(codes.InvalidArgument, "invalid rs-pass object")
		}
		seen[path] = true
	}
	return objects, nil
}

func version(token string, object object, value string) string {
	mac := hmac.New(sha256.New, []byte(token))
	_ = json.NewEncoder(mac).Encode(object)
	_, _ = mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

func mountError(err error) error {
	var response *rspass.HTTPError
	if errors.As(err, &response) {
		switch response.StatusCode {
		case http.StatusUnauthorized:
			return status.Error(codes.Unauthenticated, "connect rejected the token")
		case http.StatusForbidden:
			return status.Error(codes.PermissionDenied, "connect denied access")
		case http.StatusNotFound:
			return status.Error(codes.NotFound, "connect field is unavailable")
		}
	}
	if errors.Is(err, rspass.ErrReference) {
		return status.Error(codes.InvalidArgument, "invalid connect reference")
	}
	return status.Error(codes.Unavailable, "connect read failed")
}

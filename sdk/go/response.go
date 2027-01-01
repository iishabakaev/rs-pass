package rspass

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"unicode/utf8"
)

const maxResponseBytes = 16 << 20

func (c *Client) read(ctx context.Context, fields bool, segments ...string) (string, map[string]string, error) {
	request, client, err := c.request(ctx, segments)
	if err != nil {
		return "", nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return "", nil, transportError(ctx, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", nil, &HTTPError{StatusCode: response.StatusCode}
	}
	if response.ContentLength > maxResponseBytes {
		return "", nil, ErrTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return "", nil, transportError(ctx, err)
	}
	if len(data) > maxResponseBytes {
		return "", nil, ErrTooLarge
	}
	if !utf8.Valid(data) {
		return "", nil, ErrResponse
	}
	return decodeResponse(data, fields)
}

func decodeResponse(data []byte, fields bool) (string, map[string]string, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	key := "value"
	if fields {
		key = "fields"
	}
	if !delimiter(decoder, '{') || !stringToken(decoder, key) {
		return "", nil, ErrResponse
	}
	var value string
	var values map[string]string
	var err error
	if fields {
		values, err = decodeFields(decoder)
	} else {
		value, err = readString(decoder)
	}
	if err != nil || !delimiter(decoder, '}') {
		return "", nil, ErrResponse
	}
	if _, err := decoder.Token(); err != io.EOF {
		return "", nil, ErrResponse
	}
	return value, values, nil
}

func decodeFields(decoder *json.Decoder) (map[string]string, error) {
	if !delimiter(decoder, '{') {
		return nil, ErrResponse
	}
	values := make(map[string]string)
	for decoder.More() {
		key, err := readString(decoder)
		if err != nil {
			return nil, ErrResponse
		}
		if _, exists := values[key]; exists {
			return nil, ErrResponse
		}
		value, err := readString(decoder)
		if err != nil {
			return nil, ErrResponse
		}
		values[key] = value
	}
	if !delimiter(decoder, '}') {
		return nil, ErrResponse
	}
	return values, nil
}

func readString(decoder *json.Decoder) (string, error) {
	token, err := decoder.Token()
	value, ok := token.(string)
	if err != nil || !ok {
		return "", ErrResponse
	}
	return value, nil
}

func stringToken(decoder *json.Decoder, expected string) bool {
	value, err := readString(decoder)
	return err == nil && value == expected
}

func delimiter(decoder *json.Decoder, expected json.Delim) bool {
	token, err := decoder.Token()
	return err == nil && token == expected
}

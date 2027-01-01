//go:build cgo && rspass_direct

package direct

/*
#ifndef __clang__
#define _Nullable
#define _Nonnull
#endif
#include "rs_pass_service_ffiFFI.h"
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"unicode/utf8"
	"unsafe"
)

var (
	ErrToken     = errors.New("rs-pass: invalid service account token")
	ErrReference = errors.New("rs-pass: invalid or unavailable field reference")
	ErrRelay     = errors.New("rs-pass: direct relay read failed")
	ErrClosed    = errors.New("rs-pass: direct reader is closed")
)

// Client must be closed. Copies use the same reader and lifecycle.
type Client struct {
	state *reader
}

type reader struct {
	sync.Mutex
	handle C.uint64_t
}

func (Client) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "rspass.DirectClient{redacted}")
}

// New opens a direct reader without contacting the relay.
func New(token string) (*Client, error) {
	if len(token) == 0 || len(token) > 1024*1024 || !utf8.ValidString(token) {
		return nil, ErrToken
	}
	if !compatible() {
		return nil, ErrRelay
	}
	input, err := lower(token)
	if err != nil {
		return nil, err
	}
	var status C.RustCallStatus
	handle := C.uniffi_rs_pass_service_ffi_fn_constructor_directreader_new(input, &status)
	if err := callError(status); err != nil {
		return nil, err
	}
	return &Client{state: &reader{handle: handle}}, nil
}

// Read pulls and verifies the relay before returning one exact field. Reads are
// synchronous and serialized. The native transport applies its own timeouts.
func (c *Client) Read(vault, item, field string) (string, error) {
	if len(vault) != 36 || !utf8.ValidString(vault) || len(item) == 0 || len(field) == 0 ||
		len(item) > 4096 || len(field) > 4096-len(item) ||
		!utf8.ValidString(item) || !utf8.ValidString(field) {
		return "", ErrReference
	}
	if c == nil || c.state == nil {
		return "", ErrClosed
	}
	c.state.Lock()
	defer c.state.Unlock()
	if c.state.handle == 0 {
		return "", ErrClosed
	}
	var args [3]C.RustBuffer
	for index, text := range []string{vault, item, field} {
		buffer, err := lower(text)
		if err != nil {
			for _, prior := range args[:index] {
				dispose(prior)
			}
			return "", err
		}
		args[index] = buffer
	}
	handle, err := c.state.cloneHandle()
	if err != nil {
		for _, buffer := range args {
			dispose(buffer)
		}
		return "", err
	}
	var status C.RustCallStatus
	value := C.uniffi_rs_pass_service_ffi_fn_method_directreader_read(handle, args[0], args[1], args[2], &status)
	defer dispose(value)
	if err := callError(status); err != nil {
		return "", err
	}
	return string(view(value)), nil
}

// Vaults returns the UUIDs carried by the token without contacting the relay.
func (c *Client) Vaults() ([]string, error) {
	if c == nil || c.state == nil {
		return nil, ErrClosed
	}
	c.state.Lock()
	defer c.state.Unlock()
	handle, err := c.state.cloneHandle()
	if err != nil {
		return nil, err
	}
	var status C.RustCallStatus
	value := C.uniffi_rs_pass_service_ffi_fn_method_directreader_vaults(handle, &status)
	defer dispose(value)
	if err := callError(status); err != nil {
		return nil, err
	}
	raw := view(value)
	if len(raw) < 4 {
		return nil, ErrRelay
	}
	count := int(binary.BigEndian.Uint32(raw))
	raw = raw[4:]
	if count < 0 || len(raw)%40 != 0 || len(raw)/40 != count {
		return nil, ErrRelay
	}
	vaults := make([]string, 0, count)
	for len(raw) != 0 {
		if binary.BigEndian.Uint32(raw) != 36 {
			return nil, ErrRelay
		}
		vaults = append(vaults, string(raw[4:40]))
		raw = raw[40:]
	}
	return vaults, nil
}

// Close waits for an active read and releases the native keys and temporary cache.
func (c *Client) Close() {
	if c == nil || c.state == nil {
		return
	}
	c.state.Lock()
	defer c.state.Unlock()
	if c.state.handle != 0 {
		var status C.RustCallStatus
		C.uniffi_rs_pass_service_ffi_fn_free_directreader(c.state.handle, &status)
		_ = callError(status)
		c.state.handle = 0
	}
}

func (r *reader) cloneHandle() (C.uint64_t, error) {
	if r.handle == 0 {
		return 0, ErrClosed
	}
	var status C.RustCallStatus
	handle := C.uniffi_rs_pass_service_ffi_fn_clone_directreader(r.handle, &status)
	return handle, callError(status)
}

func lower(text string) (C.RustBuffer, error) {
	var status C.RustCallStatus
	buffer := C.ffi_rs_pass_service_ffi_rustbuffer_alloc(C.uint64_t(len(text)), &status)
	if err := callError(status); err != nil {
		return C.RustBuffer{}, err
	}
	copy(view(buffer), text)
	return buffer, nil
}

func view(buffer C.RustBuffer) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(buffer.data)), int(buffer.len))
}

func dispose(buffer C.RustBuffer) {
	if buffer.data != nil {
		clear(view(buffer))
		var status C.RustCallStatus
		C.ffi_rs_pass_service_ffi_rustbuffer_free(buffer, &status)
	}
}

func callError(status C.RustCallStatus) error {
	defer dispose(status.errorBuf)
	if status.code == 0 {
		return nil
	}
	if data := view(status.errorBuf); status.code == 1 && len(data) == 4 {
		switch binary.BigEndian.Uint32(data) {
		case 1:
			return ErrToken
		case 2:
			return ErrReference
		case 4:
			return ErrClosed
		}
	}
	return ErrRelay
}

func compatible() bool {
	return C.ffi_rs_pass_service_ffi_uniffi_contract_version() == 30 &&
		C.uniffi_rs_pass_service_ffi_checksum_constructor_directreader_new() == 26952 &&
		C.uniffi_rs_pass_service_ffi_checksum_method_directreader_read() == 64177 &&
		C.uniffi_rs_pass_service_ffi_checksum_method_directreader_vaults() == 9879
}

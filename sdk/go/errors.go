package rspass

import (
	"errors"
	"strconv"
)

// Fixed errors deliberately omit URLs, credentials, references and response data.
var (
	ErrConfig    = errors.New("rs-pass: invalid client configuration")
	ErrToken     = errors.New("rs-pass: invalid connect client token")
	ErrReference = errors.New("rs-pass: invalid reference segments")
	ErrClosed    = errors.New("rs-pass: client is closed")
	ErrTransport = errors.New("rs-pass: request transport failed")
	ErrResponse  = errors.New("rs-pass: invalid response")
	ErrTooLarge  = errors.New("rs-pass: response exceeds 16 MiB")
)

// HTTPError reports a non-200 status without retaining the request or response.
// Use errors.As to distinguish 401, 403, 404, 503 and other HTTP statuses.
type HTTPError struct {
	StatusCode int
}

func (e *HTTPError) Error() string {
	return "rs-pass: HTTP status " + strconv.Itoa(e.StatusCode)
}

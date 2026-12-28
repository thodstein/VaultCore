//go:build !windows

package main

import "errors"

// dpapiUnprotect доступен только на Windows.
func dpapiUnprotect(_ []byte) ([]byte, error) {
	return nil, errors.New("dpapi доступен только на Windows")
}

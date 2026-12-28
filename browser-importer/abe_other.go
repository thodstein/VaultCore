//go:build !windows

package main

import "errors"

// decryptAppBoundKeyWindows доступно только на Windows (COM IElevator).
func decryptAppBoundKeyWindows(_ []byte, _ abeConfig) ([]byte, error) {
	return nil, errors.New("App-Bound Encryption (IElevator COM) доступно только на Windows")
}

func decryptAppBoundKey(_ []byte, _ string) ([]byte, error) {
	return nil, errors.New("App-Bound Encryption (IElevator COM) доступно только на Windows")
}

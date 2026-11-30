package transport

import "errors"

func platformSocket() (string, error) {
	return "", errors.New("transport: Windows is not supported yet")
}

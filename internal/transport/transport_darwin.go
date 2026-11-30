package transport

/*
#include <unistd.h>
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"strings"
	"unsafe"
)

func platformSocket() (string, error) {
	var buf [1024]C.char
	n := C.confstr(C._CS_DARWIN_USER_TEMP_DIR, (*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)))
	if n == 0 || int(n) > len(buf) {
		return "", errors.New("transport: cannot determine user temp dir")
	}
	dir := strings.TrimRight(C.GoString(&buf[0]), "/")
	return dir + "/" + socketName, nil
}

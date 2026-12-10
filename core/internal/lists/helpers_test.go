package lists

import (
	"io"
	"strings"
)

type io_reader = *strings.Reader

type readerMap map[string]io_reader

func (m readerMap) readers() map[string]io.Reader {
	out := map[string]io.Reader{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: © 2015 LabStack LLC and Echo contributors

package middleware

import (
	"io"
	"mime"
	"mime/multipart"
	"os"
	"runtime"

	"github.com/labstack/echo/v5"
)

// multipartBodyMemoryLimit is the amount of already-consumed request body that is kept in memory while
// extracting a form value. Larger bodies are spooled to disk so extracting a value never requires the
// whole request body to be resident in memory.
const multipartBodyMemoryLimit int64 = 1 << 20

// valuesFromMultipartForm extracts form values without expanding the whole multipart form. It stops as
// soon as enough matching values are found and rewinds the request body so the handler can still read
// the original bytes.
func valuesFromMultipartForm(c *echo.Context, name string, limit uint) ([]string, error) {
	result := make([]string, 0, limit)
	for _, value := range c.QueryParams()[name] {
		result = append(result, value)
		if uint(len(result)) >= limit {
			return result, nil
		}
	}

	req := c.Request()
	if req.Body == nil {
		return nil, errFormExtractorValueMissing
	}
	_, params, err := mime.ParseMediaType(req.Header.Get(echo.HeaderContentType))
	if err != nil || params["boundary"] == "" {
		return nil, errFormExtractorValueMissing
	}

	body := newRewindableBody(req.Body)
	req.Body = body
	defer body.rewind()

	reader := multipart.NewReader(body, params["boundary"])
	for uint(len(result)) < limit {
		part, nextErr := reader.NextPart()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			break
		}
		if part.FormName() != name || part.FileName() != "" {
			continue
		}
		value, readErr := io.ReadAll(part)
		if readErr != nil {
			break
		}
		result = append(result, string(value))
	}
	if len(result) == 0 {
		return nil, errFormExtractorValueMissing
	}
	return result, nil
}

// rewindableBody records the bytes read from the request body so they can be replayed by the next
// handler. Bytes are kept in memory up to multipartBodyMemoryLimit and then spilled to a temporary file.
type rewindableBody struct {
	source   io.ReadCloser
	store    bodyStore
	consumed int64
	pos      int64
	rewound  bool
}

func newRewindableBody(source io.ReadCloser) *rewindableBody {
	body := &rewindableBody{source: source}
	runtime.SetFinalizer(body, func(body *rewindableBody) {
		body.store.cleanup()
	})
	return body
}

func (b *rewindableBody) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if b.rewound {
		if b.pos < b.consumed {
			n, err := b.store.readAt(p, b.pos)
			if n > 0 {
				b.pos += int64(n)
				return n, nil
			}
			if err == io.EOF {
				return 0, io.ErrUnexpectedEOF
			}
			if err != nil {
				return 0, err
			}
		}
		return b.source.Read(p)
	}

	n, err := b.source.Read(p)
	if n > 0 {
		if storeErr := b.store.append(p[:n]); storeErr != nil {
			return n, storeErr
		}
		b.consumed += int64(n)
	}
	return n, err
}

func (b *rewindableBody) Close() error {
	bodyErr := b.source.Close()
	b.store.cleanup()
	runtime.SetFinalizer(b, nil)
	return bodyErr
}

func (b *rewindableBody) rewind() {
	b.rewound = true
	b.pos = 0
}

type bodyStore struct {
	mem  []byte
	file *os.File
	size int64
}

func (s *bodyStore) append(p []byte) error {
	if s.file == nil {
		if s.size+int64(len(p)) <= multipartBodyMemoryLimit {
			s.mem = append(s.mem, p...)
			s.size += int64(len(p))
			return nil
		}
		file, err := os.CreateTemp("", "echo-request-body-*")
		if err != nil {
			return err
		}
		s.file = file
		if len(s.mem) > 0 {
			if _, err := file.Write(s.mem); err != nil {
				s.cleanup()
				return err
			}
		}
		s.mem = nil
	}
	n, err := s.file.Write(p)
	if err != nil {
		return err
	}
	if n != len(p) {
		return io.ErrShortWrite
	}
	s.size += int64(len(p))
	return nil
}

func (s *bodyStore) readAt(p []byte, off int64) (int, error) {
	if s.file != nil {
		return s.file.ReadAt(p, off)
	}
	if off >= int64(len(s.mem)) {
		return 0, io.EOF
	}
	return copy(p, s.mem[off:]), nil
}

func (s *bodyStore) cleanup() {
	if s.file == nil {
		return
	}
	name := s.file.Name()
	_ = s.file.Close()
	_ = os.Remove(name)
	s.file = nil
}

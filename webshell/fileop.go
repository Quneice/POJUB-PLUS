package webshell

import (
	"context"
	"errors"
)

// ListDir lists a directory through the client.
func ListDir(ctx context.Context, c Client, dir string) ([]FileEntry, error) {
	return c.List(ctx, dir)
}

// ReadFile reads up to max bytes starting at offset (max is clamped to
// MaxFileChunk). It returns the data and whether more bytes remain.
func ReadFile(ctx context.Context, c Client, path string, offset, max int64) ([]byte, bool, error) {
	if offset < 0 {
		offset = 0
	}
	if max <= 0 || max > MaxFileChunk {
		max = MaxFileChunk
	}
	return c.Read(ctx, path, offset, max)
}

// WriteFile writes data (chunked at MaxFileChunk). When appendMode is false the
// existing file is overwritten by the first chunk.
func WriteFile(ctx context.Context, c Client, path string, data []byte, appendMode bool) (int, error) {
	return c.Write(ctx, path, data, appendMode)
}

// Mkdir creates a directory (recursive).
func Mkdir(ctx context.Context, c Client, path string) error {
	fo, ok := c.(FileOps)
	if !ok {
		return unsupported("mkdir")
	}
	return fo.Mkdir(ctx, path)
}

// Rename moves/renames a path.
func Rename(ctx context.Context, c Client, src, dst string) error {
	fo, ok := c.(FileOps)
	if !ok {
		return unsupported("rename")
	}
	return fo.Rename(ctx, src, dst)
}

// Delete removes a file or directory recursively.
func Delete(ctx context.Context, c Client, path string) error {
	fo, ok := c.(FileOps)
	if !ok {
		return unsupported("delete")
	}
	return fo.Delete(ctx, path)
}

// SupportsFileOps reports whether the client implements directory mutation.
func SupportsFileOps(c Client) bool {
	_, ok := c.(FileOps)
	return ok
}

// ClassifyError converts low-level errors into user-facing messages while
// preserving ErrUnsupported.
func ClassifyError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrUnsupported) {
		return err
	}
	return err
}

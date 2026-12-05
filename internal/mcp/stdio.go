package mcp

import (
	"bufio"
	"context"
	"errors"
	"io"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

// directConnection has no batch accumulator, replay store or asynchronous sink.
// A successful Write means the complete frame reached the supplied writer.
type directConnection struct {
	reader    io.ReadCloser
	writer    io.WriteCloser
	scanner   *bufio.Scanner
	writeMu   sync.Mutex
	closeOnce sync.Once
	closeErr  error
}

func newDirectConnection(reader io.ReadCloser, writer io.WriteCloser) *directConnection {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	return &directConnection{reader: reader, writer: writer, scanner: scanner}
}

func (c *directConnection) SessionID() string { return "" }

func (c *directConnection) Read(ctx context.Context) (jsonrpc.Message, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !c.scanner.Scan() {
		if err := c.scanner.Err(); err != nil {
			return nil, err
		}
		return nil, io.EOF
	}
	// DecodeMessage accepts a single JSON-RPC object and rejects batch arrays.
	return jsonrpc.DecodeMessage(c.scanner.Bytes())
}

func (c *directConnection) Write(ctx context.Context, message jsonrpc.Message) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	frame, err := jsonrpc.EncodeMessage(message)
	if err != nil {
		return err
	}
	frame = append(frame, '\n')
	n, err := c.writer.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

func (c *directConnection) Close() error {
	c.closeOnce.Do(func() { c.closeErr = errors.Join(c.reader.Close(), c.writer.Close()) })
	return c.closeErr
}

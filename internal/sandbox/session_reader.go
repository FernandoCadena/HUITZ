package sandbox

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"io"
	"strconv"
	"strings"
)

// sentinelReader scans the session shell's stdout, which (because command output
// is redirected to files) carries only our sentinel lines: "<nonce> <exitcode>".
// Each parsed sentinel is pushed on a channel; wait(nonce) returns the exit code
// of the matching command. Commands are serialized by the session mutex, so the
// next sentinel is always the awaited one.
type sentinelReader struct {
	lines chan sentinel
}

type sentinel struct {
	nonce string
	code  int
}

func newSentinelReader(r io.Reader) *sentinelReader {
	sr := &sentinelReader{lines: make(chan sentinel, 8)}
	go sr.loop(r)
	return sr
}

func (sr *sentinelReader) loop(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r\n")
		sp := strings.LastIndexByte(line, ' ')
		if sp <= 0 {
			continue
		}
		nonce, codeStr := line[:sp], line[sp+1:]
		if !strings.HasPrefix(nonce, noncePrefix) {
			continue
		}
		code, err := strconv.Atoi(strings.TrimSpace(codeStr))
		if err != nil {
			continue
		}
		sr.lines <- sentinel{nonce: nonce, code: code}
	}
	close(sr.lines)
}

// wait returns a channel delivering the exit code once the sentinel for nonce is
// seen. A closed stream (shell exited) yields 127.
func (sr *sentinelReader) wait(nonce string) <-chan int {
	out := make(chan int, 1)
	go func() {
		for s := range sr.lines {
			if s.nonce == nonce {
				out <- s.code
				return
			}
		}
		out <- 127 // stream closed before our sentinel: shell died
	}()
	return out
}

const noncePrefix = "@@HUITZ:"

func newNonce() string {
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	return noncePrefix + hex.EncodeToString(buf) + "@@"
}

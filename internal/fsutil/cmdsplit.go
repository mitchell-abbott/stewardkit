package fsutil

import (
	"errors"
	"strings"
)

func consumeQuotedCmdByte(cmd string, i int, quote byte, posix bool, cur *strings.Builder) (nextIdx int, nextQuote byte) {
	c := cmd[i]
	if posix && quote == '"' && c == '\\' && i+1 < len(cmd) {
		next := cmd[i+1]
		if next == '"' || next == '\\' || next == '$' || next == '`' || next == '\n' {
			if next != '\n' {
				cur.WriteByte(next)
			}
			return i + 1, quote
		}
	}
	if c == quote {
		return i, 0
	}
	cur.WriteByte(c)
	return i, quote
}

// SplitCommandLine splits a command-line string into argv without invoking a
// shell. When posix is true, it follows POSIX single/double quoting and
// backslash-escape rules; when posix is false (Windows), backslashes are
// preserved verbatim and matching quotes are stripped. Fails closed on empty
// input, NUL bytes, trailing unquoted backslashes (POSIX), or unclosed quotes.
func SplitCommandLine(cmd string, posix bool) ([]string, error) {
	if strings.TrimSpace(cmd) == "" {
		return nil, errors.New("command must be a non-empty command string")
	}
	if strings.ContainsRune(cmd, 0) {
		return nil, errors.New("command must not contain NUL bytes")
	}

	var argv []string
	var cur strings.Builder
	inToken := false
	var quote byte

	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if quote != 0 {
			i, quote = consumeQuotedCmdByte(cmd, i, quote, posix, &cur)
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v' {
			if inToken {
				argv = append(argv, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			inToken = true
			continue
		}
		if posix && c == '\\' {
			if i+1 >= len(cmd) {
				return nil, errors.New("invalid command syntax: No escaped character")
			}
			i++
			if cmd[i] != '\n' {
				cur.WriteByte(cmd[i])
				inToken = true
			}
			continue
		}
		cur.WriteByte(c)
		inToken = true
	}

	if quote != 0 {
		return nil, errors.New("invalid command syntax: No closing quotation")
	}
	if inToken {
		argv = append(argv, cur.String())
	}
	if len(argv) == 0 {
		return nil, errors.New("command must parse into non-empty arguments")
	}
	for _, part := range argv {
		if strings.TrimSpace(part) == "" || strings.ContainsRune(part, 0) {
			return nil, errors.New("command must parse into non-empty arguments")
		}
	}
	return argv, nil
}

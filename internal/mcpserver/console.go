package mcpserver

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
	textunicode "golang.org/x/text/encoding/unicode"
)

var consoleCodePages = map[int]encoding.Encoding{
	437:   charmap.CodePage437,
	850:   charmap.CodePage850,
	866:   charmap.CodePage866,
	932:   japanese.ShiftJIS,
	936:   simplifiedchinese.GB18030,
	949:   korean.EUCKR,
	950:   traditionalchinese.Big5,
	1200:  textunicode.UTF16(textunicode.LittleEndian, textunicode.IgnoreBOM),
	1201:  textunicode.UTF16(textunicode.BigEndian, textunicode.IgnoreBOM),
	1250:  charmap.Windows1250,
	1251:  charmap.Windows1251,
	1252:  charmap.Windows1252,
	1253:  charmap.Windows1253,
	1254:  charmap.Windows1254,
	1255:  charmap.Windows1255,
	1256:  charmap.Windows1256,
	1257:  charmap.Windows1257,
	1258:  charmap.Windows1258,
	20127: charmap.Windows1252,
	28591: charmap.ISO8859_1,
	65001: textunicode.UTF8,
}

func (s *Service) consoleCodePage(ctx context.Context, sessionID string) (int, error) {
	s.consoleMu.Lock()
	page, ok := s.consolePages[sessionID]
	s.consoleMu.Unlock()
	if ok {
		return page, nil
	}

	result, err := s.executeBytes(ctx, sessionID, "cmd.exe", []string{"/c", "chcp"})
	if err != nil {
		return 0, fmt.Errorf("query console code page: %w", err)
	}
	if result.Status != 0 {
		return 0, fmt.Errorf("query console code page: command exited with status %d", result.Status)
	}
	fields := strings.Fields(string(result.Stdout))
	if len(fields) == 0 {
		return 0, fmt.Errorf("query console code page: empty chcp output")
	}
	page, err = strconv.Atoi(fields[len(fields)-1])
	if err != nil {
		return 0, fmt.Errorf("query console code page: invalid chcp output %q", strings.TrimSpace(string(result.Stdout)))
	}
	s.consoleMu.Lock()
	if s.consolePages == nil {
		s.consolePages = make(map[string]int)
	}
	s.consolePages[sessionID] = page
	s.consoleMu.Unlock()
	return page, nil
}

func (s *Service) decodeConsoleOutput(ctx context.Context, sessionID string, data []byte) (string, error) {
	if len(data) == 0 || utf8.Valid(data) {
		return string(data), nil
	}
	page, err := s.consoleCodePage(ctx, sessionID)
	if err != nil {
		return "", err
	}
	decoder, ok := consoleCodePages[page]
	if !ok {
		return "", fmt.Errorf("unsupported console code page %d", page)
	}
	decoded, err := decoder.NewDecoder().Bytes(data)
	if err != nil {
		return "", fmt.Errorf("decode console output using code page %d: %w", page, err)
	}
	if !utf8.Valid(decoded) {
		return "", fmt.Errorf("decode console output using code page %d: result is not valid UTF-8", page)
	}
	return string(decoded), nil
}

func (s *Service) clearConsoleCodePages() {
	s.consoleMu.Lock()
	s.consolePages = nil
	s.consoleMu.Unlock()
}

func (s *Service) clearConsoleCodePage(sessionID string) {
	s.consoleMu.Lock()
	delete(s.consolePages, sessionID)
	s.consoleMu.Unlock()
}

func (s *Service) executeBytes(ctx context.Context, sessionID, exe string, args []string) (*sliverpb.Execute, error) {
	var result *sliverpb.Execute
	err := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.Execute(ctx, &sliverpb.ExecuteReq{Path: exe, Args: args, Output: true, Request: sessionRequest(sessionID)})
		return err
	})
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, fmt.Errorf("execute returned no response")
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return nil, err
	}
	return result, nil
}

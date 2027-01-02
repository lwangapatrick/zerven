package tlsutil

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/httpx"
)

const (
	maxPlainHTTPHeaderBytes = 4096
	plainHTTPReadTimeout    = 2 * time.Second
)

// ErrPlainHTTPRedirected is returned to crypto/tls after a plaintext HTTP/1.x request
// accidentally sent to an HTTPS port has been answered with a hardened 308/400/421 response.
var ErrPlainHTTPRedirected = errors.New("handled plaintext HTTP request on HTTPS listener")

type plainHTTPRedirectListener struct {
	net.Listener
	allowHost func(host string) bool
}

// WrapPlainHTTPRedirectListener wraps a raw TCP listener before `http.Server.ServeTLS`
// so accidental plaintext HTTP/1.x requests sent to an HTTPS port receive a clean
// `308 Permanent Redirect` (`Location: https://<validated-host><path>`) instead of a raw
// TLS record error, while real TLS handshakes (`0x16` ClientHello) pass straight through
// on the first byte check with zero extra syscalls, copies, or goroutines.
func WrapPlainHTTPRedirectListener(ln net.Listener, allowHost func(host string) bool) net.Listener {
	if ln == nil {
		return nil
	}
	return &plainHTTPRedirectListener{
		Listener:  ln,
		allowHost: allowHost,
	}
}

func (l *plainHTTPRedirectListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	port := ""
	if c.LocalAddr() != nil {
		if _, p, sErr := net.SplitHostPort(c.LocalAddr().String()); sErr == nil {
			port = p
		}
	}
	return &plainHTTPPeekConn{
		Conn:         c,
		listenerPort: port,
		allowHost:    l.allowHost,
	}, nil
}

type plainHTTPPeekConn struct {
	net.Conn
	listenerPort string
	allowHost    func(host string) bool
	checked      bool
	replay       []byte
}

func isHTTP1MethodPrefix(buf []byte) bool {
	for _, m := range []string{"GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "PATCH ", "OPTIONS "} {
		if len(buf) >= len(m) && string(buf[:len(m)]) == m {
			return true
		}
	}
	return false
}

func couldBeHTTP1MethodPrefix(buf []byte) bool {
	for _, m := range []string{"GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "PATCH ", "OPTIONS "} {
		n := len(buf)
		if n > len(m) {
			n = len(m)
		}
		if string(buf[:n]) == m[:n] {
			return true
		}
	}
	return false
}

func sanitizePlainRedirectPath(rawTarget string) (cleanPath, rawQuery string, ok bool) {
	if rawTarget == "" || rawTarget[0] != '/' || strings.HasPrefix(rawTarget, "//") {
		return "", "", false
	}
	for i := 0; i < len(rawTarget); i++ {
		c := rawTarget[i]
		if c <= 0x20 || c >= 0x7f || c == '\\' {
			return "", "", false
		}
	}
	pathPart, queryPart, _ := strings.Cut(rawTarget, "?")
	lowerPath := strings.ToLower(pathPart)
	if strings.Contains(lowerPath, "%2f") || strings.Contains(lowerPath, "%5c") || strings.Contains(lowerPath, "%00") {
		return "", "", false
	}
	decoded, err := url.PathUnescape(pathPart)
	if err != nil {
		return "", "", false
	}
	for i := 0; i < len(decoded); i++ {
		if decoded[i] < 0x20 || decoded[i] == 0x7f || decoded[i] == '\\' {
			return "", "", false
		}
	}
	for _, seg := range strings.Split(decoded, "/") {
		if seg == ".." || strings.Contains(strings.ToLower(seg), "%2e%2e") {
			return "", "", false
		}
	}
	cleaned := path.Clean(pathPart)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	if len(pathPart) > 1 && strings.HasSuffix(pathPart, "/") && !strings.HasSuffix(cleaned, "/") {
		cleaned += "/"
	}
	return cleaned, queryPart, true
}

func writeRawHTTPStatus(c net.Conn, headOnly bool, statusLine, extraHeaders, body string) {
	if headOnly {
		_, _ = fmt.Fprintf(c, "%s\r\n%sCache-Control: no-store\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\nContent-Length: %d\r\n\r\n",
			statusLine, extraHeaders, len(body))
		return
	}
	_, _ = fmt.Fprintf(c, "%s\r\n%sCache-Control: no-store\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s",
		statusLine, extraHeaders, len(body), body)
}

func (pc *plainHTTPPeekConn) handlePlainHTTP(initial []byte) (handled bool, replay []byte) {
	buf := make([]byte, 0, 512)
	buf = append(buf, initial...)

	_ = pc.Conn.SetDeadline(time.Now().Add(plainHTTPReadTimeout))

	var tmp [512]byte
	for !bytes.Contains(buf, []byte("\r\n\r\n")) && !bytes.Contains(buf, []byte("\n\n")) {
		if len(buf) < 8 && !couldBeHTTP1MethodPrefix(buf) {
			return false, buf
		}
		if len(buf) >= 8 && !isHTTP1MethodPrefix(buf) {
			return false, buf
		}
		if len(buf) >= maxPlainHTTPHeaderBytes {
			break
		}
		want := len(tmp)
		if rem := maxPlainHTTPHeaderBytes - len(buf); rem < want {
			want = rem
		}
		n, err := pc.Conn.Read(tmp[:want])
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			break
		}
	}

	if !isHTTP1MethodPrefix(buf) {
		return false, buf
	}

	headerEnd := bytes.Index(buf, []byte("\r\n\r\n"))
	lineSep := "\r\n"
	if headerEnd < 0 {
		headerEnd = bytes.Index(buf, []byte("\n\n"))
		lineSep = "\n"
	}
	if headerEnd < 0 {
		writeRawHTTPStatus(pc.Conn, false, "HTTP/1.1 400 Bad Request", "", "bad request\n")
		_ = pc.Conn.Close()
		return true, nil
	}

	lines := strings.Split(string(buf[:headerEnd]), lineSep)
	reqParts := strings.Split(lines[0], " ")
	if len(reqParts) != 3 || !strings.HasPrefix(reqParts[2], "HTTP/1.") {
		writeRawHTTPStatus(pc.Conn, false, "HTTP/1.1 400 Bad Request", "", "bad request\n")
		_ = pc.Conn.Close()
		return true, nil
	}
	method, rawTarget := reqParts[0], reqParts[1]
	headOnly := method == "HEAD"

	cleanPath, rawQuery, pathOK := sanitizePlainRedirectPath(rawTarget)
	if !pathOK {
		writeRawHTTPStatus(pc.Conn, headOnly, "HTTP/1.1 400 Bad Request", "", "bad request\n")
		_ = pc.Conn.Close()
		return true, nil
	}

	var rawHost string
	hostCount := 0
	for _, line := range lines[1:] {
		k, v, hasColon := strings.Cut(line, ":")
		if hasColon && strings.EqualFold(strings.TrimSpace(k), "Host") {
			hostCount++
			rawHost = strings.TrimSpace(v)
		}
	}
	if hostCount != 1 || rawHost == "" {
		writeRawHTTPStatus(pc.Conn, headOnly, "HTTP/1.1 400 Bad Request", "", "bad request\n")
		_ = pc.Conn.Close()
		return true, nil
	}
	for i := 0; i < len(rawHost); i++ {
		if rawHost[i] <= 0x20 || rawHost[i] >= 0x7f || rawHost[i] == '/' || rawHost[i] == '\\' {
			writeRawHTTPStatus(pc.Conn, headOnly, "HTTP/1.1 400 Bad Request", "", "bad request\n")
			_ = pc.Conn.Close()
			return true, nil
		}
	}

	bareHost := httpx.NormalizeHostHeader(rawHost)
	validHostSyntax := bareHost == "localhost" || net.ParseIP(bareHost) != nil || httpx.IsValidSANHostname(bareHost)
	if !validHostSyntax {
		writeRawHTTPStatus(pc.Conn, headOnly, "HTTP/1.1 400 Bad Request", "", "bad request\n")
		_ = pc.Conn.Close()
		return true, nil
	}
	if pc.allowHost != nil && !pc.allowHost(bareHost) {
		writeRawHTTPStatus(pc.Conn, headOnly, "HTTP/1.1 421 Misdirected Request", "", "421 misdirected request (unconfigured host)\n")
		_ = pc.Conn.Close()
		return true, nil
	}

	authority := bareHost
	if pc.listenerPort != "" && pc.listenerPort != "443" {
		authority = net.JoinHostPort(bareHost, pc.listenerPort)
	} else if strings.Contains(bareHost, ":") {
		authority = "[" + bareHost + "]"
	}

	location := "https://" + authority + cleanPath
	if rawQuery != "" {
		location += "?" + rawQuery
	}
	writeRawHTTPStatus(pc.Conn, headOnly, "HTTP/1.1 308 Permanent Redirect", "Location: "+location+"\r\n", "308 permanent redirect\n")
	_ = pc.Conn.Close()
	return true, nil
}

func (pc *plainHTTPPeekConn) Read(p []byte) (int, error) {
	if len(pc.replay) > 0 {
		n := copy(p, pc.replay)
		pc.replay = pc.replay[n:]
		return n, nil
	}
	if pc.checked || len(p) == 0 {
		return pc.Conn.Read(p)
	}

	n, err := pc.Conn.Read(p)
	if n == 0 {
		return 0, err
	}
	pc.checked = true

	// Fast path: TLS records always start with 0x16 (Handshake) or < 'A' — zero overhead!
	if p[0] < 'A' || p[0] > 'Z' {
		return n, err
	}

	handled, replay := pc.handlePlainHTTP(p[:n])
	if handled {
		return 0, ErrPlainHTTPRedirected
	}
	nCopy := copy(p, replay)
	if nCopy < len(replay) {
		pc.replay = replay[nCopy:]
	}
	if nCopy == 0 {
		return 0, io.EOF
	}
	return nCopy, nil
}

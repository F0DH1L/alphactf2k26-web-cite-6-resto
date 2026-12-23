package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type streamState struct {
	headers [][2]string
	body    []byte
}

type upstream struct {
	mu    sync.Mutex
	conn  net.Conn
	br    *bufio.Reader
	host  string
	port  string
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func (u *upstream) close() {
	if u.conn != nil {
		_ = u.conn.Close()
	}
	u.conn = nil
	u.br = nil
}

func (u *upstream) ensure() error {
	if u.conn != nil {
		return nil
	}
	for {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(u.host, u.port), 5*time.Second)
		if err == nil {
			u.conn = c
			u.br = bufio.NewReader(c)
			log.Printf("[edge] upstream connected")
			return nil
		}
		log.Printf("[edge] upstream connect failed: %v", err)
		time.Sleep(500 * time.Millisecond)
	}
}

func readHTTP1Response(br *bufio.Reader) (int, [][2]string, []byte, bool, error) {
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return 0, nil, nil, false, err
	}
	parts := strings.SplitN(strings.TrimRight(statusLine, "\r\n"), " ", 3)
	if len(parts) < 2 {
		return 0, nil, nil, false, fmt.Errorf("bad status line: %q", statusLine)
	}
	status, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, nil, nil, false, err
	}
	headers := [][2]string{}
	hmap := map[string]string{}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return 0, nil, nil, false, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(name))
		v := strings.TrimSpace(strings.TrimRight(value, "\r\n"))
		headers = append(headers, [2]string{k, v})
		hmap[k] = v
	}
	var body []byte
	if strings.EqualFold(hmap["transfer-encoding"], "chunked") {
		for {
			sizeLine, err := br.ReadString('\n')
			if err != nil {
				return 0, nil, nil, false, err
			}
			sizeStr := strings.TrimSpace(strings.SplitN(sizeLine, ";", 2)[0])
			n, err := strconv.ParseInt(sizeStr, 16, 64)
			if err != nil {
				return 0, nil, nil, false, err
			}
			if n == 0 {
				for {
					trailer, err := br.ReadString('\n')
					if err != nil {
						return 0, nil, nil, false, err
					}
					if trailer == "\r\n" || trailer == "\n" {
						break
					}
				}
				break
			}
			chunk := make([]byte, n+2)
			if _, err := io.ReadFull(br, chunk); err != nil {
				return 0, nil, nil, false, err
			}
			body = append(body, chunk[:n]...)
		}
	} else {
		n := 0
		if cl := hmap["content-length"]; cl != "" {
			n64, _ := strconv.ParseInt(strings.TrimSpace(cl), 10, 64)
			n = int(n64)
		}
		if n > 0 {
			body = make([]byte, n)
			if _, err := io.ReadFull(br, body); err != nil {
				return 0, nil, nil, false, err
			}
		}
	}
	closeConn := strings.EqualFold(hmap["connection"], "close")
	return status, headers, body, closeConn, nil
}

func (u *upstream) roundTrip(method, path string, headers [][2]string, body []byte) (int, [][2]string, []byte, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if err := u.ensure(); err != nil {
		return 0, nil, nil, err
	}
	host := env("DEFAULT_HOST", "resto.cite6.local")
	hmap := map[string]string{}
	for _, kv := range headers {
		hmap[strings.ToLower(kv[0])] = kv[1]
	}
	if v := hmap[":authority"]; v != "" {
		host = v
	}
	if v := hmap["host"]; v != "" {
		host = v
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, path)
	fmt.Fprintf(&b, "Host: %s\r\n", host)
	for _, kv := range headers {
		k := strings.ToLower(kv[0])
		v := kv[1]
		if strings.HasPrefix(k, ":") {
			continue
		}
		switch k {
		case "host", "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te", "trailer":
			continue
		}
		fmt.Fprintf(&b, "%s: %s\r\n", kv[0], v)
	}
	fmt.Fprintf(&b, "Connection: keep-alive\r\n\r\n")
	b.Write(body)

	_ = u.conn.SetDeadline(time.Now().Add(120 * time.Second))
	if _, err := u.conn.Write(b.Bytes()); err != nil {
		u.close()
		return 0, nil, nil, err
	}
	status, respHeaders, respBody, closeConn, err := readHTTP1Response(u.br)
	if err != nil {
		u.close()
		return 0, nil, nil, err
	}
	if closeConn {
		u.close()
	}
	return status, respHeaders, respBody, nil
}

func writeFrame(fr *http2.Framer, mu *sync.Mutex, fn func() error) error {
	mu.Lock()
	defer mu.Unlock()
	return fn()
}

func handleConn(c net.Conn, up *upstream) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(300 * time.Second))
	br := bufio.NewReader(c)
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(br, preface); err != nil {
		return
	}
	if string(preface) != http2.ClientPreface {
		return
	}
	fr := http2.NewFramer(c, br)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	var wmu sync.Mutex
	if err := writeFrame(fr, &wmu, func() error { return fr.WriteSettings() }); err != nil {
		return
	}
	streams := map[uint32]*streamState{}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = writeFrame(fr, &wmu, func() error { return fr.WriteSettingsAck() })
			}
		case *http2.MetaHeadersFrame:
			st := &streamState{}
			for _, hf := range f.Fields {
				st.headers = append(st.headers, [2]string{hf.Name, hf.Value})
			}
			streams[f.StreamID] = st
			method, path := "", ""
			for _, kv := range st.headers {
				if kv[0] == ":method" { method = kv[1] }
				if kv[0] == ":path" { path = kv[1] }
			}
			log.Printf("[edge] <- stream %d %s %s", f.StreamID, method, path)
			if f.StreamEnded() {
				go respond(fr, &wmu, up, f.StreamID, st)
				delete(streams, f.StreamID)
			}
		case *http2.DataFrame:
			st := streams[f.StreamID]
			if st != nil {
				st.body = append(st.body, f.Data()...)
			}
			_ = writeFrame(fr, &wmu, func() error { return fr.WriteWindowUpdate(f.StreamID, uint32(len(f.Data()))) })
			_ = writeFrame(fr, &wmu, func() error { return fr.WriteWindowUpdate(0, uint32(len(f.Data()))) })
			if f.StreamEnded() && st != nil {
				go respond(fr, &wmu, up, f.StreamID, st)
				delete(streams, f.StreamID)
			}
		case *http2.RSTStreamFrame:
			delete(streams, f.StreamID)
		case *http2.PingFrame:
			if !f.IsAck() {
				_ = writeFrame(fr, &wmu, func() error { return fr.WritePing(true, f.Data) })
			}
		case *http2.GoAwayFrame:
			return
		}
	}
}

func respond(fr *http2.Framer, wmu *sync.Mutex, up *upstream, streamID uint32, st *streamState) {
	method, path := "GET", "/"
	for _, kv := range st.headers {
		if kv[0] == ":method" { method = kv[1] }
		if kv[0] == ":path" { path = kv[1] }
	}
	status, respHeaders, respBody, err := up.roundTrip(method, path, st.headers, st.body)
	if err != nil {
		log.Printf("[edge] upstream error: %v", err)
		status = 502
		respHeaders = [][2]string{{"content-type", "text/plain"}}
		respBody = []byte("bad gateway")
	}
	var out []hpack.HeaderField
	out = append(out, hpack.HeaderField{Name: ":status", Value: strconv.Itoa(status)})
	haveLen := false
	for _, kv := range respHeaders {
		k := strings.ToLower(kv[0])
		if k == "connection" || k == "keep-alive" || k == "transfer-encoding" || k == "upgrade" || k == "proxy-connection" {
			continue
		}
		if k == "content-length" { haveLen = true }
		out = append(out, hpack.HeaderField{Name: k, Value: kv[1]})
	}
	if !haveLen {
		out = append(out, hpack.HeaderField{Name: "content-length", Value: strconv.Itoa(len(respBody))})
	}
	log.Printf("[edge] -> stream %d %s %s => %d body=%d", streamID, method, path, status, len(respBody))
	var hdrBuf bytes.Buffer
	enc := hpack.NewEncoder(&hdrBuf)
	for _, hf := range out {
		_ = enc.WriteField(hf)
	}
	endOnHeaders := len(respBody) == 0
	_ = writeFrame(fr, wmu, func() error { return fr.WriteHeaders(http2.HeadersFrameParam{StreamID: streamID, BlockFragment: hdrBuf.Bytes(), EndHeaders: true, EndStream: endOnHeaders}) })
	if !endOnHeaders {
		_ = writeFrame(fr, wmu, func() error { return fr.WriteData(streamID, true, respBody) })
	}
}

func main() {
	up := &upstream{host: env("UPSTREAM_HOST", "nginx"), port: env("UPSTREAM_PORT", "8080")}
	ln, err := net.Listen("tcp", env("LISTEN_HOST", "0.0.0.0")+":"+env("LISTEN_PORT", "8080"))
	if err != nil { log.Fatal(err) }
	log.Printf("[edge] listening on %s, upstream %s:%s", ln.Addr(), up.host, up.port)
	for {
		c, err := ln.Accept()
		if err != nil { log.Printf("[edge] accept: %v", err); continue }
		log.Printf("[edge] client %s", c.RemoteAddr())
		go handleConn(c, up)
	}
}

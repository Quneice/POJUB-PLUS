package webshell

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func extractB64After(s, prefix string) (string, string, bool) {
	i := strings.Index(s, prefix)
	if i < 0 {
		return "", "", false
	}
	rest := s[i+len(prefix):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		return "", "", false
	}
	b, err := base64.StdEncoding.DecodeString(rest[:j])
	if err != nil {
		return "", "", false
	}
	return string(b), rest[j:], true
}

func TestJSPJSClientWriteUsesJavaFileOutputStream(t *testing.T) {
	var gotPath, gotData string
	var gotAppend bool
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		code := r.FormValue("pass")
		if !strings.Contains(code, "FileOutputStream") {
			http.Error(w, "unexpected code", http.StatusBadRequest)
			return
		}
		calls++
		p, rest, ok := extractB64After(code, `var __p=new java.lang.String(__bd("`)
		if !ok {
			http.Error(w, "no path", 400)
			return
		}
		_ = rest
		d, _, ok := extractB64After(code, `var __d=__bd("`)
		if !ok {
			http.Error(w, "no data", 400)
			return
		}
		gotPath, gotData = p, d
		gotAppend = strings.Contains(code, `FileOutputStream(__p,true)`)
		_, _ = io.WriteString(w, "CTFP_INT:"+strconv.Itoa(len(d)))
	}))
	defer srv.Close()
	c, err := NewClientConfig(KindJSPJS, srv.URL, AuthConfig{}, "pass", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	n, err := c.Write(context.Background(), "/tmp/jsp-write.bin", []byte("hello-jsp"), false)
	if err != nil || n != len("hello-jsp") || calls != 1 {
		t.Fatalf("write = %d calls=%d err=%v", n, calls, err)
	}
	if gotPath != "/tmp/jsp-write.bin" || gotData != "hello-jsp" || gotAppend {
		t.Fatalf("path=%q data=%q append=%v", gotPath, gotData, gotAppend)
	}
	if _, err := c.Write(context.Background(), "/tmp/jsp-write.bin", []byte("more"), true); err != nil || !gotAppend {
		t.Fatalf("append write err=%v append=%v", err, gotAppend)
	}
}

func TestASPXClientWriteUsesFileStream(t *testing.T) {
	var gotPath, gotData string
	var gotAppend bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		code := r.FormValue("pass")
		if strings.Contains(code, "FromBase64String(Request.Item[") {
			start := strings.Index(code, `Request.Item["`) + len(`Request.Item["`)
			end := strings.Index(code[start:], `"]`)
			name := code[start : start+end]
			b, _ := base64.StdEncoding.DecodeString(r.FormValue(name))
			code = string(b)
		}
		if !strings.Contains(code, "System.IO.FileStream") {
			http.Error(w, "unexpected code", http.StatusBadRequest)
			return
		}
		p, rest, ok := extractB64After(code, `var __p=System.Text.Encoding.UTF8.GetString(System.Convert.FromBase64String("`)
		if !ok {
			http.Error(w, "no path", 400)
			return
		}
		_ = rest
		d, _, ok := extractB64After(code, `var __d=System.Convert.FromBase64String("`)
		if !ok {
			http.Error(w, "no data", 400)
			return
		}
		gotPath, gotData = p, d
		gotAppend = strings.Contains(code, "System.IO.FileMode.Append")
		_, _ = io.WriteString(w, "CTFP_INT:"+strconv.Itoa(len(d)))
	}))
	defer srv.Close()
	c, err := NewClientConfig(KindASPX, srv.URL, AuthConfig{}, "pass", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	n, err := c.Write(context.Background(), `C:\temp\aspx-write.bin`, []byte("hello-aspx"), false)
	if err != nil || n != len("hello-aspx") {
		t.Fatalf("write = %d err=%v", n, err)
	}
	if gotPath != `C:\temp\aspx-write.bin` || gotData != "hello-aspx" || gotAppend {
		t.Fatalf("path=%q data=%q append=%v", gotPath, gotData, gotAppend)
	}
	if _, err := c.Write(context.Background(), `C:\temp\aspx-write.bin`, []byte("more"), true); err != nil || !gotAppend {
		t.Fatalf("append write err=%v append=%v", err, gotAppend)
	}
}

func TestEncryptedJSPClientWriteRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	var gotPath, gotData string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		packet, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(body)))
		codeBytes, err := decryptGCM(key, packet)
		if err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		code := string(codeBytes)
		if !strings.Contains(code, "FileOutputStream") || !strings.Contains(code, "__out.print") {
			http.Error(w, "unexpected code", http.StatusBadRequest)
			return
		}
		p, _, _ := extractB64After(code, `var __p=new java.lang.String(__bd("`)
		d, _, _ := extractB64After(code, `var __d=__bd("`)
		gotPath, gotData = p, d
		resp, _ := encryptGCM(key, []byte("CTFP_INT:"+strconv.Itoa(len(d))))
		_, _ = io.WriteString(w, base64.StdEncoding.EncodeToString(resp))
	}))
	defer srv.Close()
	c, err := NewClientConfig(KindJSPEnc, srv.URL, AuthConfig{}, base64.StdEncoding.EncodeToString(key), srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	n, err := c.Write(context.Background(), "/tmp/jspenc-write.bin", []byte("hello-jspenc"), false)
	if err != nil || n != len("hello-jspenc") {
		t.Fatalf("write = %d err=%v", n, err)
	}
	if gotPath != "/tmp/jspenc-write.bin" || gotData != "hello-jspenc" {
		t.Fatalf("path=%q data=%q", gotPath, gotData)
	}
}

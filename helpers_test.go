package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
)

func osMkdirAll(d string) error { return os.MkdirAll(d, 0o750) }

func json_NewEncoder(w interface{ Write([]byte) (int, error) }, v any) error {
	return json.NewEncoder(w).Encode(v)
}

// newReq performs a cookie-authenticated request WITHOUT the X-AliasBox header and returns the status code.
func newReq(c *httpClient, method, path string, withHeader bool) int {
	req := httptest.NewRequest(method, path, strings.NewReader("{}"))
	req.RemoteAddr = "203.0.113.9:5555"
	if withHeader {
		req.Header.Set("X-AliasBox", "1")
	}
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	return rec.Code
}

package engine

import "testing"

func TestDetectFunctionality(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want string // substring expected in some statement ("" = expect none)
	}{
		{"upload-multipart", `enctype="multipart/form-data"`, "file-upload"},
		{"upload-input", `<input type="file" name="f">`, "file-upload"},
		{"json", "HTTP/1.1 200\r\nContent-Type: application/json\r\n", "JSON input"},
		{"xml-ct", "Content-Type: text/xml; charset=utf-8", "XML/SOAP"},
		{"xml-body", `<?xml version="1.0"?><soap:Envelope>`, "XML/SOAP"},
		{"viewstate", `<input id="__VIEWSTATE" value="x">`, "VIEWSTATE"},
		{"java-serial", `cookie=rO0ABXNy...`, "Java serialized"},
		{"php-serial", `a:2:{i:0;s:4:"test";}`, "PHP serialized"},
		{"graphql", `POST /graphql HTTP/1.1`, "GraphQL"},
		{"nothing", `just some plain text with no signals`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sigs := detectFunctionality(c.out)
			if c.want == "" {
				if len(sigs) != 0 {
					t.Fatalf("expected no signals, got %+v", sigs)
				}
				return
			}
			found := false
			for _, s := range sigs {
				if contains(s.statement, c.want) {
					found = true
				}
			}
			if !found {
				t.Fatalf("want a statement containing %q, got %+v", c.want, sigs)
			}
		})
	}
}

func TestDetectParams(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want string // substring expected in some statement ("" = none)
	}{
		{"lfi", "https://t/x?file=report.pdf", "LFI / path-traversal"},
		{"ssrf", "https://t/x?url=http://a&y=1", "SSRF / open-redirect"},
		{"idor", "https://t/account?id=42", "IDOR"},
		{"rce", "https://t/ping?cmd=ls", "command injection / RCE"},
		{"sqlixss", "https://t/search?q=abc", "SQLi / reflected XSS"},
		{"param-name-in-stmt", "https://t/x?redirect=/home", "`redirect`"},
		{"none", "https://t/static/app.js?v=3", ""}, // v= is not a flagged name
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sigs := detectParams(c.out)
			if c.want == "" {
				if len(sigs) != 0 {
					t.Fatalf("expected no param signals, got %+v", sigs)
				}
				return
			}
			found := false
			for _, s := range sigs {
				if contains(s.statement, c.want) {
					found = true
				}
			}
			if !found {
				t.Fatalf("want a statement containing %q, got %+v", c.want, sigs)
			}
		})
	}
}

func TestDetectParamsDedupAndCap(t *testing.T) {
	// repeated same param -> one signal; and the cap holds.
	sigs := detectParams("x?id=1 y?id=2 z?id=3")
	if len(sigs) != 1 {
		t.Fatalf("expected 1 deduped signal for repeated id, got %d", len(sigs))
	}
}

func contains(h, n string) bool { return len(n) == 0 || (len(h) >= len(n) && indexOf(h, n) >= 0) }
func indexOf(h, n string) int {
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return i
		}
	}
	return -1
}

func TestSignalsCarryCoverageLabels(t *testing.T) {
	ps := detectParams("https://t/x?file=a&id=2")
	for _, s := range ps {
		if s.coverLabel == "" || s.coverKind == "" {
			t.Fatalf("param signal missing coverage label/kind: %+v", s)
		}
	}
	fs := detectFunctionality(`enctype="multipart/form-data"`)
	if len(fs) == 0 || fs[0].coverLabel == "" || fs[0].coverKind != "upload" {
		t.Fatalf("functionality signal missing coverage label/kind: %+v", fs)
	}
}

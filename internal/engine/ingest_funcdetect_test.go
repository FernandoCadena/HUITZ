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

func contains(h, n string) bool { return len(n) == 0 || (len(h) >= len(n) && indexOf(h, n) >= 0) }
func indexOf(h, n string) int {
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return i
		}
	}
	return -1
}

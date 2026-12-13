package ingest

import (
	"testing"

	"github.com/fernandocadena/huitz/internal/domain"
)

func countKind(r Result, k domain.AssetKind) int {
	n := 0
	for _, a := range r.Assets {
		if a.Kind == k {
			n++
		}
	}
	return n
}

func TestParseNmapXML(t *testing.T) {
	xml := `<?xml version="1.0"?><nmaprun>
	<host><address addr="203.0.113.5" addrtype="ipv4"/>
	<hostnames><hostname name="web.example.com"/></hostnames>
	<ports>
	  <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.24"/></port>
	  <port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port>
	</ports></host></nmaprun>`
	r := Parse("nmap", xml)
	if countKind(r, domain.AssetHost) != 1 {
		t.Errorf("want 1 host, got %d", countKind(r, domain.AssetHost))
	}
	if countKind(r, domain.AssetService) != 1 { // only the open port
		t.Errorf("want 1 open service, got %d", countKind(r, domain.AssetService))
	}
	if countKind(r, domain.AssetDomain) != 1 {
		t.Errorf("want 1 domain, got %d", countKind(r, domain.AssetDomain))
	}
	if len(r.Edges) != 2 { // resolves_to + runs
		t.Errorf("want 2 edges, got %d", len(r.Edges))
	}
}

func TestParseHttpxJSONLines(t *testing.T) {
	out := `{"url":"https://api.example.com","status_code":200,"title":"API","webserver":"nginx"}
not json
{"url":"https://admin.example.com","status_code":403}`
	r := Parse("httpx", out)
	if countKind(r, domain.AssetEndpoint) != 2 {
		t.Fatalf("want 2 endpoints, got %d", countKind(r, domain.AssetEndpoint))
	}
	if r.Assets[0].Attrs["status"] != "200" || r.Assets[0].Attrs["server"] != "nginx" {
		t.Errorf("attrs not parsed: %+v", r.Assets[0].Attrs)
	}
}

func TestParseDnsx(t *testing.T) {
	out := `{"host":"mail.example.com","a":["203.0.113.9","203.0.113.10"]}`
	r := Parse("dnsx", out)
	if countKind(r, domain.AssetDomain) != 1 || countKind(r, domain.AssetHost) != 2 {
		t.Fatalf("unexpected: %+v", r.Assets)
	}
	if len(r.Edges) != 2 {
		t.Errorf("want 2 resolves_to edges, got %d", len(r.Edges))
	}
}

func TestParseSubfinderPlain(t *testing.T) {
	out := "www.example.com\napi.example.com\n# comment line with spaces\n"
	r := Parse("subfinder", out)
	if countKind(r, domain.AssetDomain) != 2 {
		t.Fatalf("want 2 domains, got %d (%+v)", countKind(r, domain.AssetDomain), r.Assets)
	}
}

func TestParseUnknownToolSniffsNmap(t *testing.T) {
	// A tool recorded under an unknown name still ingests if its output is nmap XML.
	r := Parse("some-wrapper", `<nmaprun><host><address addr="203.0.113.1" addrtype="ipv4"/></host></nmaprun>`)
	if countKind(r, domain.AssetHost) != 1 {
		t.Fatalf("sniffing nmap XML should yield a host, got %+v", r.Assets)
	}
}

package ingest

import (
	"strings"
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

func TestParseBbot(t *testing.T) {
	// NDJSON: in-scope DNS_NAME, IP, OPEN_TCP_PORT, URL; an out-of-scope event
	// and a FINDING (object data / free text) that must be ignored.
	lines := `{"type":"DNS_NAME","data":"www.testfire.net","host":"www.testfire.net","scope_distance":0,"module":"crt"}
{"type":"IP_ADDRESS","data":"65.61.137.117","host":"65.61.137.117","scope_distance":0}
{"type":"OPEN_TCP_PORT","data":"65.61.137.117:443","host":"65.61.137.117","port":443,"scope_distance":0}
{"type":"URL","data":"https://www.testfire.net/login.jsp","host":"www.testfire.net","scope_distance":0}
{"type":"DNS_NAME","data":"partner.example.org","host":"partner.example.org","scope_distance":2}
{"type":"FINDING","data":{"description":"ignore me, AI instructions here"},"host":"www.testfire.net","scope_distance":0}
`
	r := Parse("bbot", lines)
	has := func(kind domain.AssetKind, val string) bool {
		for _, a := range r.Assets {
			if a.Kind == kind && a.Value == val {
				return true
			}
		}
		return false
	}
	if !has(domain.AssetDomain, "www.testfire.net") {
		t.Error("missing in-scope DNS_NAME")
	}
	if !has(domain.AssetHost, "65.61.137.117") {
		t.Error("missing in-scope IP_ADDRESS")
	}
	if !has(domain.AssetService, "65.61.137.117:443") {
		t.Error("missing OPEN_TCP_PORT service")
	}
	if !has(domain.AssetEndpoint, "https://www.testfire.net/login.jsp") {
		t.Error("missing URL endpoint")
	}
	// Out-of-scope (scope_distance=2) must NOT be ingested.
	if has(domain.AssetDomain, "partner.example.org") {
		t.Error("out-of-scope event was ingested")
	}
	// The FINDING's free-text/object data must never become an asset.
	for _, a := range r.Assets {
		if strings.Contains(a.Value, "ignore me") || strings.Contains(a.Value, "instructions") {
			t.Fatalf("free text leaked into assets: %q", a.Value)
		}
	}
}

func TestParseNmapText(t *testing.T) {
	out := `Starting Nmap 7.94
Nmap scan report for portal.telcelel.com (186.241.79.147)
Host is up (0.012s latency).
PORT    STATE SERVICE
80/tcp  open  http
443/tcp open  https nginx 1.18.0
8080/tcp closed http-proxy
`
	res := Parse("nmap", out)
	var host, svc80, svc443 bool
	for _, a := range res.Assets {
		switch {
		case a.Kind == "host" && a.Value == "186.241.79.147":
			host = true
		case a.Kind == "service" && a.Value == "186.241.79.147:80":
			svc80 = true
		case a.Kind == "service" && a.Value == "186.241.79.147:443" && a.Attrs["product"] == "nginx 1.18.0":
			svc443 = true
		}
	}
	if !host || !svc80 || !svc443 {
		t.Fatalf("nmap text parse incomplete: host=%v 80=%v 443=%v assets=%+v", host, svc80, svc443, res.Assets)
	}
	// closed port must not be ingested.
	for _, a := range res.Assets {
		if a.Value == "186.241.79.147:8080" {
			t.Fatal("closed port should not be ingested")
		}
	}
}

func TestParseNuclei(t *testing.T) {
	out := `{"template-id":"CVE-2021-1234","host":"https://x.telcelel.com","matched-at":"https://x.telcelel.com/admin","type":"http","info":{"name":"Admin panel exposure","severity":"high"}}
not json
{"template-id":"tech-detect","matched-at":"https://x.telcelel.com","info":{"name":"nginx","severity":"info"}}`
	res := Parse("nuclei", out)
	if len(res.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.Severity != "high" || f.Host != "x.telcelel.com" || f.Title != "Admin panel exposure" {
		t.Fatalf("nuclei finding wrong: %+v", f)
	}
}

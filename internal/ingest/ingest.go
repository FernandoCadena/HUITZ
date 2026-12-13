// Package ingest turns raw tool output into asset-graph candidates. After a
// tool runs, the engine passes its name and captured stdout here; the matching
// parser extracts hosts, services and endpoints. The engine then scope-filters
// and writes them back, so the asset graph grows without the LLM having to
// transcribe every result by hand. Parsers are best-effort: unrecognized or
// partial output yields nothing rather than an error.
package ingest

import (
	"encoding/json"
	"encoding/xml"
	"strconv"
	"strings"

	"github.com/fernandocadena/huitz/internal/domain"
)

// Asset is a candidate node (company/first-task filled by the caller).
type Asset struct {
	Kind  domain.AssetKind
	Value string
	Attrs map[string]string
}

// Edge is a candidate relation between two candidate assets, by value.
type Edge struct {
	FromValue string
	ToValue   string
	Relation  string
}

// Result is what a parser extracted.
type Result struct {
	Assets []Asset
	Edges  []Edge
}

// Parse dispatches on the tool name, falling back to output sniffing (so a tool
// aliased or wrapped still ingests when its output shape is recognizable).
func Parse(tool, stdout string) Result {
	switch strings.ToLower(tool) {
	case "nmap":
		return parseNmapXML(stdout)
	case "httpx":
		return parseJSONLines(stdout, httpxLine)
	case "dnsx":
		return parseJSONLines(stdout, dnsxLine)
	case "subfinder":
		return parseSubfinder(stdout)
	}
	// Sniff: nmap XML on stdout regardless of the recorded name.
	if strings.Contains(stdout, "<nmaprun") {
		return parseNmapXML(stdout)
	}
	return Result{}
}

// ---- nmap -oX - ----

type nmapRun struct {
	Hosts []struct {
		Addresses []struct {
			Addr string `xml:"addr,attr"`
			Type string `xml:"addrtype,attr"`
		} `xml:"address"`
		Hostnames []struct {
			Name string `xml:"name,attr"`
		} `xml:"hostnames>hostname"`
		Ports []struct {
			Protocol string `xml:"protocol,attr"`
			PortID   string `xml:"portid,attr"`
			State    struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
			Service struct {
				Name    string `xml:"name,attr"`
				Product string `xml:"product,attr"`
				Version string `xml:"version,attr"`
			} `xml:"service"`
		} `xml:"ports>port"`
	} `xml:"host"`
}

func parseNmapXML(s string) Result {
	i := strings.Index(s, "<nmaprun")
	if i < 0 {
		return Result{}
	}
	var run nmapRun
	if err := xml.Unmarshal([]byte(s[i:]), &run); err != nil {
		return Result{}
	}
	var res Result
	for _, h := range run.Hosts {
		var ip string
		for _, a := range h.Addresses {
			if a.Type == "ipv4" || a.Type == "ipv6" {
				ip = a.Addr
			}
		}
		if ip == "" {
			continue
		}
		res.Assets = append(res.Assets, Asset{Kind: domain.AssetHost, Value: ip})
		for _, hn := range h.Hostnames {
			if hn.Name != "" {
				res.Assets = append(res.Assets, Asset{Kind: domain.AssetDomain, Value: hn.Name})
				res.Edges = append(res.Edges, Edge{FromValue: hn.Name, ToValue: ip, Relation: "resolves_to"})
			}
		}
		for _, p := range h.Ports {
			if p.State.State != "open" {
				continue
			}
			svc := ip + ":" + p.PortID
			attrs := map[string]string{"port": p.PortID, "protocol": p.Protocol}
			if p.Service.Name != "" {
				attrs["service"] = p.Service.Name
			}
			if p.Service.Product != "" {
				attrs["product"] = strings.TrimSpace(p.Service.Product + " " + p.Service.Version)
			}
			res.Assets = append(res.Assets, Asset{Kind: domain.AssetService, Value: svc, Attrs: attrs})
			res.Edges = append(res.Edges, Edge{FromValue: ip, ToValue: svc, Relation: "runs"})
		}
	}
	return res
}

// ---- JSON lines (httpx / dnsx -json) ----

type lineParser func(map[string]any) Result

func parseJSONLines(s string, fn lineParser) Result {
	var res Result
	for _, ln := range strings.Split(s, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || ln[0] != '{' {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(ln), &m) != nil {
			continue
		}
		r := fn(m)
		res.Assets = append(res.Assets, r.Assets...)
		res.Edges = append(res.Edges, r.Edges...)
	}
	return res
}

func httpxLine(m map[string]any) Result {
	url := str(m["url"])
	if url == "" {
		return Result{}
	}
	attrs := map[string]string{}
	if v := num(m["status_code"]); v != "" {
		attrs["status"] = v
	}
	if v := str(m["title"]); v != "" {
		attrs["title"] = v
	}
	if v := str(m["webserver"]); v != "" {
		attrs["server"] = v
	}
	if v := str(m["host"]); v != "" {
		attrs["host"] = v
	}
	return Result{Assets: []Asset{{Kind: domain.AssetEndpoint, Value: url, Attrs: attrs}}}
}

func dnsxLine(m map[string]any) Result {
	host := str(m["host"])
	if host == "" {
		return Result{}
	}
	res := Result{Assets: []Asset{{Kind: domain.AssetDomain, Value: host}}}
	for _, a := range arr(m["a"]) {
		ip := str(a)
		if ip == "" {
			continue
		}
		res.Assets = append(res.Assets, Asset{Kind: domain.AssetHost, Value: ip})
		res.Edges = append(res.Edges, Edge{FromValue: host, ToValue: ip, Relation: "resolves_to"})
	}
	return res
}

// ---- subfinder (plain lines or {"host":...}) ----

func parseSubfinder(s string) Result {
	var res Result
	for _, ln := range strings.Split(s, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		if ln[0] == '{' {
			var m map[string]any
			if json.Unmarshal([]byte(ln), &m) == nil {
				if h := str(m["host"]); h != "" {
					res.Assets = append(res.Assets, Asset{Kind: domain.AssetDomain, Value: h})
				}
			}
			continue
		}
		if looksLikeDomain(ln) {
			res.Assets = append(res.Assets, Asset{Kind: domain.AssetDomain, Value: ln})
		}
	}
	return res
}

func looksLikeDomain(s string) bool {
	return !strings.ContainsAny(s, " \t/\\:") && strings.Contains(s, ".")
}

// ---- small JSON coercers ----

func str(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func num(v any) string {
	switch n := v.(type) {
	case float64:
		return strconv.Itoa(int(n))
	case string:
		return n
	}
	return ""
}

func arr(v any) []any {
	if a, ok := v.([]any); ok {
		return a
	}
	return nil
}

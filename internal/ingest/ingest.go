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
	"net"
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
	case "bbot":
		return parseBbot(stdout)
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

// ---- bbot output.json (NDJSON events) ----
//
// bbot emits one JSON event per line. Its output is shaped by the target and by
// third parties (DNS records, pages, certificates, FINDING descriptions) and can
// carry text addressed at an AI. So this parser is deliberately narrow: it reads
// ONLY typed, validated fields (type, scope_distance, host, port and a string
// data value) and ingests an asset only when scope_distance == 0 (in scope).
// Free text (a FINDING description, or any object-valued data) is never parsed,
// never scoped and never turned into an action here.
func parseBbot(s string) Result {
	return parseJSONLines(s, bbotLine)
}

func bbotLine(m map[string]any) Result {
	// In-scope only: bbot's scope_distance==0 means the event is on the target
	// itself. Anything else (or missing) is third-party intel we do not auto-add.
	sd, ok := numField(m["scope_distance"])
	if !ok || sd != 0 {
		return Result{}
	}
	typ := strings.ToUpper(str(m["type"]))
	host := strings.ToLower(strings.TrimSpace(str(m["host"])))
	// data is used only when it is a plain string (a host/ip/url value); an
	// object-valued data (e.g. a FINDING description) is ignored.
	data := ""
	if ds, isStr := m["data"].(string); isStr {
		data = strings.TrimSpace(ds)
	}

	switch typ {
	case "DNS_NAME":
		v := firstNonEmpty(host, data)
		if looksLikeDomain(v) {
			return Result{Assets: []Asset{{Kind: domain.AssetDomain, Value: strings.ToLower(v)}}}
		}
	case "IP_ADDRESS":
		v := firstNonEmpty(data, host)
		if net.ParseIP(v) != nil {
			return Result{Assets: []Asset{{Kind: domain.AssetHost, Value: v}}}
		}
	case "OPEN_TCP_PORT":
		// data is "host:port"; prefer the typed host + port when present.
		hp := firstNonEmpty(data, host)
		h, port := hp, ""
		if hh, pp, err := splitHostMaybePortIngest(hp); err == nil {
			h, port = hh, pp
		}
		if port == "" {
			port = num(m["port"])
		}
		if h == "" {
			return Result{}
		}
		svc := h
		if port != "" {
			svc = h + ":" + port
		}
		res := Result{Assets: []Asset{{Kind: domain.AssetService, Value: svc, Attrs: map[string]string{"port": port}}}}
		// Link the service to its host node.
		if net.ParseIP(h) != nil {
			res.Assets = append(res.Assets, Asset{Kind: domain.AssetHost, Value: h})
		} else if looksLikeDomain(h) {
			res.Assets = append(res.Assets, Asset{Kind: domain.AssetDomain, Value: h})
		}
		res.Edges = []Edge{{FromValue: h, ToValue: svc, Relation: "exposes"}}
		return res
	case "URL", "URL_UNVERIFIED":
		if data != "" && strings.Contains(data, "://") {
			return Result{Assets: []Asset{{Kind: domain.AssetEndpoint, Value: data}}}
		}
	}
	return Result{}
}

// numField reads a JSON number (decoded as float64) as an int.
func numField(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return int(i), true
		}
	}
	return 0, false
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// splitHostMaybePortIngest splits "host:port" tolerating a bare host and IPv6.
func splitHostMaybePortIngest(s string) (host, port string, err error) {
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		return s, "", err
	}
	return h, p, nil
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

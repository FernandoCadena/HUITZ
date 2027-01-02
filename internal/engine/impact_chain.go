package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/fernandocadena/huitz/internal/domain"
)

// CWE-to-chaining-class mapping: each CWE maps to a class that defines
// follow-up attack recipes the planner should pursue after a finding.
var cweChainClass = map[string]string{
	// Injection
	"CWE-79":  "xss",
	"CWE-80":  "xss",
	"CWE-87":  "xss",
	"CWE-89":  "sqli",
	"CWE-564": "sqli",
	"CWE-90":  "ldapi",
	"CWE-91":  "xmli",
	"CWE-94":  "rce",
	"CWE-78":  "rce",
	"CWE-77":  "rce",
	"CWE-76":  "rce",
	// SSRF / request forgery
	"CWE-918": "ssrf",
	// LFI / path traversal
	"CWE-22": "lfi",
	"CWE-23": "lfi",
	"CWE-36": "lfi",
	"CWE-98": "rfi",
	// File upload
	"CWE-434": "upload",
	// SSTI
	"CWE-1336": "ssti",
	// Deserialization
	"CWE-502": "deser",
	// XXE
	"CWE-611": "xxe",
	// Auth / access
	"CWE-287": "auth_bypass",
	"CWE-306": "auth_bypass",
	"CWE-639": "idor",
	"CWE-284": "broken_access",
	"CWE-862": "broken_access",
	"CWE-863": "broken_access",
	// CSRF
	"CWE-352": "csrf",
	// Open redirect
	"CWE-601": "open_redirect",
	// Info disclosure
	"CWE-200": "info_leak",
	"CWE-209": "info_leak",
	"CWE-532": "info_leak",
	// Crypto
	"CWE-327": "weak_crypto",
	"CWE-328": "weak_crypto",
	"CWE-916": "weak_crypto",
	// Privesc
	"CWE-269": "privesc",
	"CWE-250": "privesc",
}

// chainRecipes maps each chaining class to ordered follow-up attack steps.
var chainRecipes = map[string][]string{
	"xss": {
		"Steal session cookie via document.cookie exfiltration",
		"Hijack admin session / escalate privileges",
		"Chain with CSRF for state-changing actions",
		"Attempt stored XSS for persistence",
	},
	"sqli": {
		"Extract database schema (information_schema)",
		"Dump credentials / sensitive tables",
		"Attempt stacked queries for write access",
		"Read files via LOAD_FILE / write webshell via INTO OUTFILE",
		"Attempt OS command execution (xp_cmdshell / sys_exec)",
	},
	"rce": {
		"Establish reverse shell or bind shell",
		"Enumerate local system (whoami, id, hostname, ifconfig)",
		"Harvest credentials (env vars, config files, history)",
		"Attempt privilege escalation",
		"Pivot to internal network",
	},
	"ssrf": {
		"Probe internal services (127.0.0.1, internal DNS)",
		"Read cloud metadata (if in scope)",
		"Chain with file:// for local file read",
		"Attempt port scanning of internal network",
		"Proxy requests to bypass authentication on internal services",
	},
	"lfi": {
		"Read /etc/passwd for user enumeration",
		"Read application config for credentials/keys",
		"Read log files for log poisoning → RCE",
		"Read proc/self/environ for secrets",
		"Chain with file upload for code execution",
	},
	"rfi": {
		"Include remote PHP/script for code execution",
		"Chain with webshell for persistent access",
	},
	"upload": {
		"Upload webshell (.php/.jsp/.aspx) with extension bypass",
		"Upload polyglot file (image+code)",
		"Bypass content-type / magic-bytes validation",
		"Execute uploaded file for RCE",
		"Chain with LFI if direct access is blocked",
	},
	"ssti": {
		"Identify template engine (Jinja2/Twig/Freemarker/etc.)",
		"Escalate from info disclosure to code execution",
		"Read environment variables / config",
		"Achieve RCE via template engine sandbox escape",
	},
	"deser": {
		"Identify serialization format (Java/PHP/Python/Ruby)",
		"Craft gadget chain for RCE",
		"Attempt file write / read via deserialization",
	},
	"xxe": {
		"Read local files via SYSTEM entity",
		"SSRF via external entity to internal hosts",
		"Exfiltrate data via out-of-band (OOB) channel",
		"Attempt billion laughs for availability impact",
	},
	"auth_bypass": {
		"Access admin panel / privileged endpoints",
		"Enumerate other users' data",
		"Escalate to highest privilege role",
		"Chain with other vulns using elevated access",
	},
	"idor": {
		"Enumerate other users' resources",
		"Access / modify sensitive data of other accounts",
		"Chain with auth bypass for full account takeover",
	},
	"broken_access": {
		"Access unauthorized endpoints/functions",
		"Horizontal privilege escalation (other users' data)",
		"Vertical privilege escalation (admin functions)",
	},
	"csrf": {
		"Forge state-changing requests (password change, email change)",
		"Chain with XSS for self-propagating attack",
		"Account takeover via CSRF on email/password change",
	},
	"open_redirect": {
		"Chain with OAuth for token theft",
		"Phishing: redirect to credential harvesting page",
		"Bypass SSRF filters via redirect",
	},
	"info_leak": {
		"Harvest credentials / API keys from leaked data",
		"Map internal architecture from error messages",
		"Use leaked info to target other vulnerabilities",
	},
	"weak_crypto": {
		"Crack weak hashes offline",
		"Forge tokens / sessions with weak algorithms",
		"Downgrade attack on TLS / authentication",
	},
	"privesc": {
		"Enumerate SUID/sudo/capabilities",
		"Exploit misconfigured permissions",
		"Kernel exploit for root/SYSTEM",
		"Credential harvesting from elevated context",
	},
	"ldapi": {
		"Enumerate LDAP directory (users, groups, OUs)",
		"Extract credentials / service accounts",
		"Modify LDAP entries for persistence",
	},
	"xmli": {
		"Extract data via XPath injection",
		"Bypass authentication via XPath true() injection",
	},
}

// suggestImpactChain checks if a finding's title/summary mentions a CWE or
// matches a known vuln class, and if so, records planned attack chain steps
// as follow-up recipes. Returns the number of steps suggested.
func (a *agent) suggestImpactChain(ctx context.Context, f domain.Finding) int {
	class := detectChainClass(f)
	if class == "" {
		return 0
	}
	recipes, ok := chainRecipes[class]
	if !ok || len(recipes) == 0 {
		return 0
	}

	existing, _ := a.eng.Store.ListChain(ctx, a.task.ID)
	existingLabels := make(map[string]bool, len(existing))
	for _, s := range existing {
		existingLabels[strings.ToLower(s.Label)] = true
	}

	added := 0
	baseSeq := len(existing)
	for i, recipe := range recipes {
		label := fmt.Sprintf("[%s] %s", class, recipe)
		if existingLabels[strings.ToLower(label)] {
			continue
		}
		_, err := a.eng.Store.AddChainStep(ctx, domain.ChainStep{
			TaskID:    a.task.ID,
			CompanyID: a.task.CompanyID,
			Seq:       baseSeq + i + 1,
			Label:     label,
			Status:    domain.ChainPlanned,
			Detail:    fmt.Sprintf("Auto-suggested from finding: %s (class: %s)", f.Title, class),
		})
		if err == nil {
			added++
		}
	}

	if added > 0 {
		a.eng.audit(ctx, a.task, "impact_chain.suggested", class,
			map[string]string{
				"finding_id": f.ID,
				"class":      class,
				"steps":      fmt.Sprint(added),
			})
	}
	return added
}

// detectChainClass extracts the CWE or vuln class from a finding.
func detectChainClass(f domain.Finding) string {
	text := strings.ToUpper(f.Title + " " + f.Summary + " " + f.CVSS)
	for cwe, class := range cweChainClass {
		if strings.Contains(text, cwe) {
			return class
		}
	}
	lower := strings.ToLower(f.Title + " " + f.Summary)
	keywords := map[string]string{
		"cross-site scripting":   "xss",
		"xss":                    "xss",
		"sql injection":          "sqli",
		"sqli":                   "sqli",
		"remote code execution":  "rce",
		"command injection":      "rce",
		"os command":             "rce",
		"server-side request":    "ssrf",
		"ssrf":                   "ssrf",
		"local file inclusion":   "lfi",
		"path traversal":         "lfi",
		"directory traversal":    "lfi",
		"lfi":                    "lfi",
		"remote file inclusion":  "rfi",
		"file upload":            "upload",
		"unrestricted upload":    "upload",
		"template injection":     "ssti",
		"ssti":                   "ssti",
		"deserialization":        "deser",
		"xml external entity":    "xxe",
		"xxe":                    "xxe",
		"authentication bypass":  "auth_bypass",
		"broken authentication":  "auth_bypass",
		"insecure direct object": "idor",
		"idor":                   "idor",
		"broken access control":  "broken_access",
		"missing authorization":  "broken_access",
		"csrf":                   "csrf",
		"cross-site request":     "csrf",
		"open redirect":          "open_redirect",
		"information disclosure": "info_leak",
		"information exposure":   "info_leak",
		"privilege escalation":   "privesc",
		"ldap injection":         "ldapi",
		"xpath injection":        "xmli",
	}
	for kw, class := range keywords {
		if strings.Contains(lower, kw) {
			return class
		}
	}
	return ""
}

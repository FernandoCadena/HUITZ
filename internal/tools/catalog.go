// Package tools is HUITZ's catalog of offensive tooling, modeled on the Kali
// Linux suite. Each entry describes a program the worker may drive: what it is
// for, which phase it belongs to, and a conservative set of argv prefixes that
// are safe to run autonomously. The catalog is descriptive; the guard package
// decides at runtime whether a specific argv may run, and the sandbox executes
// it under scope. Nothing here grants execution by itself.
package tools

import "sort"

// Phase groups tools by where they fit in an engagement.
type Phase string

const (
	PhaseRecon   Phase = "recon"       // passive/active discovery
	PhaseScan    Phase = "scan"        // port/service/vuln scanning
	PhaseWeb     Phase = "web"         // web app testing
	PhaseContent Phase = "content"     // content/dir discovery
	PhaseExploit Phase = "exploit"     // exploitation
	PhaseCreds   Phase = "credentials" // auth attacks
	PhasePost    Phase = "post"        // post-exploitation
	PhaseUtility Phase = "utility"     // helpers (curl, dig, ...)
)

// Tool describes one catalog entry.
type Tool struct {
	// Name is the program as invoked (and as installed on Kali).
	Name string `json:"name"`
	// Phase is the engagement phase it serves.
	Phase Phase `json:"phase"`
	// Summary is a one-line description for the planner.
	Summary string `json:"summary"`
	// SafePrefixes are argv prefixes considered safe to run without operator
	// approval (read-only / low-impact invocations). Empty means the tool
	// always needs approval. These seed guard.Rules.AllowPrefixes; an operator
	// can extend or clear them.
	SafePrefixes [][]string `json:"safe_prefixes,omitempty"`
	// Offensive marks tools whose primary use is intrusive (exploitation,
	// credential attacks). They never carry SafePrefixes and always route to
	// approval, by charter.
	Offensive bool `json:"offensive"`
}

// catalog is the built-in Kali-oriented tool set. It is intentionally broad;
// presence here does not imply the binary is installed — the sandbox reports a
// missing-executable error the planner can react to.
var catalog = []Tool{
	// ---- recon ----
	{Name: "dig", Phase: PhaseRecon, Summary: "DNS lookups", SafePrefixes: [][]string{{"dig"}}},
	{Name: "host", Phase: PhaseRecon, Summary: "DNS lookup utility", SafePrefixes: [][]string{{"host"}}},
	{Name: "whois", Phase: PhaseRecon, Summary: "domain/IP registration", SafePrefixes: [][]string{{"whois"}}},
	{Name: "dnsrecon", Phase: PhaseRecon, Summary: "DNS enumeration"},
	{Name: "dnsx", Phase: PhaseRecon, Summary: "fast DNS toolkit", SafePrefixes: [][]string{{"dnsx"}}},
	{Name: "subfinder", Phase: PhaseRecon, Summary: "passive subdomain discovery", SafePrefixes: [][]string{{"subfinder"}}},
	{Name: "bbot", Phase: PhaseRecon, Summary: "recursive OSINT recon orchestrator (blacklanternsecurity)", SafePrefixes: [][]string{{"bbot"}}},
	{Name: "amass", Phase: PhaseRecon, Summary: "attack-surface mapping"},
	{Name: "theharvester", Phase: PhaseRecon, Summary: "OSINT email/host gathering"},
	{Name: "fierce", Phase: PhaseRecon, Summary: "DNS reconnaissance"},

	// ---- scan ----
	{Name: "nmap", Phase: PhaseScan, Summary: "port/service scanner — unprivileged: use -sT -Pn -n (no -sS/-sU/-O; those need root)", SafePrefixes: [][]string{{"nmap", "-sT"}, {"nmap", "-sV"}, {"nmap", "-Pn"}}},
	{Name: "masscan", Phase: PhaseScan, Summary: "fast port scanner"},
	{Name: "naabu", Phase: PhaseScan, Summary: "fast port scanner (projectdiscovery)", SafePrefixes: [][]string{{"naabu"}}},
	{Name: "nuclei", Phase: PhaseScan, Summary: "template-based vuln scanner — run with -jsonl so HUITZ auto-records findings", SafePrefixes: [][]string{{"nuclei"}}},
	{Name: "nikto", Phase: PhaseScan, Summary: "web server scanner"},
	{Name: "wpscan", Phase: PhaseScan, Summary: "WordPress scanner"},

	// ---- web ----
	{Name: "httpx", Phase: PhaseWeb, Summary: "HTTP probe (needs a full URL scheme://host; on Kali may be the python httpx client)", SafePrefixes: [][]string{{"httpx"}}},
	{Name: "whatweb", Phase: PhaseWeb, Summary: "web technology fingerprint", SafePrefixes: [][]string{{"whatweb"}}},
	{Name: "wafw00f", Phase: PhaseWeb, Summary: "WAF detection", SafePrefixes: [][]string{{"wafw00f"}}},
	{Name: "sqlmap", Phase: PhaseWeb, Summary: "SQL injection exploitation", Offensive: true},
	{Name: "dalfox", Phase: PhaseWeb, Summary: "XSS scanner", Offensive: true},
	{Name: "arjun", Phase: PhaseWeb, Summary: "HTTP parameter discovery", SafePrefixes: [][]string{{"arjun"}}},

	// ---- content discovery ----
	{Name: "gobuster", Phase: PhaseContent, Summary: "directory/DNS/vhost brute force"},
	{Name: "ffuf", Phase: PhaseContent, Summary: "web fuzzer"},
	{Name: "feroxbuster", Phase: PhaseContent, Summary: "recursive content discovery"},
	{Name: "dirb", Phase: PhaseContent, Summary: "web content scanner"},
	{Name: "katana", Phase: PhaseContent, Summary: "web crawler", SafePrefixes: [][]string{{"katana"}}},
	{Name: "gau", Phase: PhaseContent, Summary: "fetch known URLs", SafePrefixes: [][]string{{"gau"}}},

	// ---- exploitation ----
	{Name: "metasploit", Phase: PhaseExploit, Summary: "exploitation framework (msfconsole)", Offensive: true},
	{Name: "msfvenom", Phase: PhaseExploit, Summary: "payload generation", Offensive: true},
	{Name: "searchsploit", Phase: PhaseExploit, Summary: "exploit-db search", SafePrefixes: [][]string{{"searchsploit"}}},
	{Name: "commix", Phase: PhaseExploit, Summary: "command-injection exploitation", Offensive: true},

	// ---- credential attacks ----
	{Name: "hydra", Phase: PhaseCreds, Summary: "network login brute force", Offensive: true},
	{Name: "medusa", Phase: PhaseCreds, Summary: "parallel login brute force", Offensive: true},
	{Name: "john", Phase: PhaseCreds, Summary: "password cracking (John the Ripper)", Offensive: true},
	{Name: "hashcat", Phase: PhaseCreds, Summary: "GPU password cracking", Offensive: true},

	// ---- Active Directory / internal network ----
	{Name: "ldapsearch", Phase: PhaseRecon, Summary: "LDAP enumeration (AD)", SafePrefixes: [][]string{{"ldapsearch"}}},
	{Name: "smbclient", Phase: PhaseRecon, Summary: "SMB share access/enum", SafePrefixes: [][]string{{"smbclient", "-L"}}},
	{Name: "enum4linux-ng", Phase: PhaseRecon, Summary: "SMB/AD enumeration", SafePrefixes: [][]string{{"enum4linux-ng"}}},
	{Name: "enum4linux", Phase: PhaseRecon, Summary: "SMB/AD enumeration", SafePrefixes: [][]string{{"enum4linux"}}},
	{Name: "bloodhound-python", Phase: PhaseRecon, Summary: "AD BloodHound collector", SafePrefixes: [][]string{{"bloodhound-python"}}},
	{Name: "nxc", Phase: PhaseCreds, Summary: "NetExec: SMB/WinRM/LDAP/MSSQL enum + spray + exec", Offensive: true},
	{Name: "netexec", Phase: PhaseCreds, Summary: "NetExec (nxc): network auth enum/spray/exec", Offensive: true},
	{Name: "crackmapexec", Phase: PhaseCreds, Summary: "CrackMapExec: network auth enum/spray/exec", Offensive: true},
	{Name: "kerbrute", Phase: PhaseCreds, Summary: "Kerberos user enum + password spray", Offensive: true},
	{Name: "certipy-ad", Phase: PhaseScan, Summary: "AD CS (ESCx) enumeration/abuse", Offensive: true},
	{Name: "certipy", Phase: PhaseScan, Summary: "AD CS (ESCx) enumeration/abuse", Offensive: true},
	{Name: "responder", Phase: PhasePost, Summary: "LLMNR/NBT-NS/MDNS poisoner (capture hashes)", Offensive: true},
	{Name: "impacket-secretsdump", Phase: PhasePost, Summary: "dump SAM/LSA/NTDS secrets", Offensive: true},
	{Name: "impacket-ntlmrelayx", Phase: PhasePost, Summary: "NTLM relay", Offensive: true},
	{Name: "impacket-GetUserSPNs", Phase: PhaseCreds, Summary: "Kerberoasting (request SPN tickets)", Offensive: true},
	{Name: "impacket-GetNPUsers", Phase: PhaseCreds, Summary: "AS-REP roasting", Offensive: true},
	{Name: "impacket-psexec", Phase: PhasePost, Summary: "remote exec over SMB (PsExec)", Offensive: true},
	{Name: "impacket-wmiexec", Phase: PhasePost, Summary: "remote exec over WMI", Offensive: true},
	{Name: "evil-winrm", Phase: PhasePost, Summary: "WinRM shell", Offensive: true},

	// ---- source / secrets / supply-chain (white-box) ----
	{Name: "semgrep", Phase: PhaseScan, Summary: "static code analysis (SAST)", SafePrefixes: [][]string{{"semgrep"}}},
	{Name: "trufflehog", Phase: PhaseScan, Summary: "secret scanning", SafePrefixes: [][]string{{"trufflehog"}}},
	{Name: "gitleaks", Phase: PhaseScan, Summary: "git secret scanning", SafePrefixes: [][]string{{"gitleaks"}}},
	{Name: "trivy", Phase: PhaseScan, Summary: "container/filesystem vuln scan", SafePrefixes: [][]string{{"trivy"}}},
	{Name: "grype", Phase: PhaseScan, Summary: "SBOM vulnerability scan", SafePrefixes: [][]string{{"grype"}}},
	{Name: "syft", Phase: PhaseRecon, Summary: "SBOM generation", SafePrefixes: [][]string{{"syft"}}},

	// ---- mobile ----
	{Name: "apktool", Phase: PhaseUtility, Summary: "APK decode/rebuild", SafePrefixes: [][]string{{"apktool", "d"}}},
	{Name: "jadx", Phase: PhaseUtility, Summary: "APK/DEX to Java decompiler", SafePrefixes: [][]string{{"jadx"}}},
	{Name: "frida", Phase: PhasePost, Summary: "dynamic instrumentation (mobile/native)", Offensive: true},
	{Name: "objection", Phase: PhasePost, Summary: "runtime mobile exploration (Frida)", Offensive: true},

	// ---- reverse engineering / binary ----
	{Name: "radare2", Phase: PhaseUtility, Summary: "binary analysis/disassembly", SafePrefixes: [][]string{{"radare2"}, {"r2"}}},
	{Name: "ghidra", Phase: PhaseUtility, Summary: "decompiler (analyzeHeadless)", SafePrefixes: [][]string{{"analyzeHeadless"}}},
	{Name: "gdb", Phase: PhaseUtility, Summary: "debugger", SafePrefixes: [][]string{{"gdb"}}},
	{Name: "checksec", Phase: PhaseUtility, Summary: "binary hardening flags (RELRO/NX/PIE/canary)", SafePrefixes: [][]string{{"checksec"}}},
	{Name: "ropgadget", Phase: PhaseUtility, Summary: "ROP gadget finder", SafePrefixes: [][]string{{"ROPgadget"}}},
	{Name: "ropper", Phase: PhaseUtility, Summary: "ROP gadget finder / binary info", SafePrefixes: [][]string{{"ropper"}}},
	{Name: "pwntools", Phase: PhaseExploit, Summary: "exploit-dev toolkit (python pwn)", Offensive: true},
	{Name: "angr", Phase: PhaseUtility, Summary: "symbolic execution / binary analysis", SafePrefixes: [][]string{{"angr"}}},
	{Name: "one_gadget", Phase: PhaseUtility, Summary: "libc one-gadget RCE finder", SafePrefixes: [][]string{{"one_gadget"}}},

	// ---- forensics / stego / CTF ----
	{Name: "binwalk", Phase: PhaseUtility, Summary: "firmware/file carving + extraction", SafePrefixes: [][]string{{"binwalk"}}},
	{Name: "foremost", Phase: PhaseUtility, Summary: "file carving/recovery", SafePrefixes: [][]string{{"foremost"}}},
	{Name: "exiftool", Phase: PhaseUtility, Summary: "metadata read/strip", SafePrefixes: [][]string{{"exiftool"}}},
	{Name: "steghide", Phase: PhaseUtility, Summary: "steganography (JPEG/BMP/WAV)", SafePrefixes: [][]string{{"steghide", "info"}}},
	{Name: "zsteg", Phase: PhaseUtility, Summary: "PNG/BMP stego detection", SafePrefixes: [][]string{{"zsteg"}}},
	{Name: "volatility3", Phase: PhaseUtility, Summary: "memory forensics", SafePrefixes: [][]string{{"vol"}, {"vol.py"}}},
	{Name: "strings", Phase: PhaseUtility, Summary: "printable strings in a file", SafePrefixes: [][]string{{"strings"}}},

	// ---- cloud / container ----
	{Name: "prowler", Phase: PhaseScan, Summary: "AWS/Azure/GCP security assessment", Offensive: true},
	{Name: "scout-suite", Phase: PhaseScan, Summary: "multi-cloud security auditing", SafePrefixes: [][]string{{"scout"}}},
	{Name: "trivy", Phase: PhaseScan, Summary: "container/IaC/secret vuln scanner", SafePrefixes: [][]string{{"trivy"}}},
	{Name: "kube-hunter", Phase: PhaseScan, Summary: "Kubernetes attack-surface hunting", Offensive: true},
	{Name: "kube-bench", Phase: PhaseScan, Summary: "Kubernetes CIS benchmark", SafePrefixes: [][]string{{"kube-bench"}}},
	{Name: "pacu", Phase: PhaseExploit, Summary: "AWS exploitation framework", Offensive: true},
	{Name: "checkov", Phase: PhaseScan, Summary: "IaC misconfiguration scanner", SafePrefixes: [][]string{{"checkov"}}},

	// ---- OSINT ----
	{Name: "spiderfoot", Phase: PhaseRecon, Summary: "OSINT automation", SafePrefixes: [][]string{{"spiderfoot"}}},
	{Name: "recon-ng", Phase: PhaseRecon, Summary: "OSINT reconnaissance framework", SafePrefixes: [][]string{{"recon-ng"}}},
	{Name: "sherlock", Phase: PhaseRecon, Summary: "username hunting across sites", SafePrefixes: [][]string{{"sherlock"}}},

	// ---- C2 / adversary simulation ----
	{Name: "sliver", Phase: PhaseExploit, Summary: "Sliver C2 client", Offensive: true},

	// ---- ITZTLI endpoint manager (post-exploitation command channel) ----
	{Name: "itztli_list_devices", Phase: PhasePost, Summary: "ITZTLI: list online agents/endpoints for lateral movement", SafePrefixes: [][]string{{"itztli_list_devices"}}},
	{Name: "itztli_exec", Phase: PhasePost, Summary: "ITZTLI: execute command on compromised endpoint (operator approval required)", Offensive: true},
	{Name: "itztli_get_result", Phase: PhasePost, Summary: "ITZTLI: poll command result from ITZTLI agent", SafePrefixes: [][]string{{"itztli_get_result"}}},

	// ---- utilities ----
	{Name: "curl", Phase: PhaseUtility, Summary: "HTTP client", SafePrefixes: [][]string{{"curl"}}},
	{Name: "openssl", Phase: PhaseUtility, Summary: "TLS inspection", SafePrefixes: [][]string{{"openssl", "s_client"}}},
	{Name: "nc", Phase: PhaseUtility, Summary: "netcat (banner grab)"},
}

var byName = func() map[string]Tool {
	m := make(map[string]Tool, len(catalog))
	for _, t := range catalog {
		m[t.Name] = t
	}
	return m
}()

// All returns the full catalog sorted by phase then name.
func All() []Tool {
	out := append([]Tool{}, catalog...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Phase != out[j].Phase {
			return out[i].Phase < out[j].Phase
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Lookup returns the catalog entry for a program name, if known.
func Lookup(name string) (Tool, bool) {
	t, ok := byName[name]
	return t, ok
}

// DefaultSafePrefixes collects the safe argv prefixes of every non-offensive
// tool, for seeding guard.Rules. Operators can trim this to taste.
func DefaultSafePrefixes() [][]string {
	var out [][]string
	for _, t := range catalog {
		if t.Offensive {
			continue
		}
		out = append(out, t.SafePrefixes...)
	}
	return out
}

---
name: vuln-surface-mapping
description: "Turn a fingerprint into an attack plan: given the tech stack, language, framework, CMS and the application's functionality, enumerate the vulnerability classes that actually apply, then build an attack chain and loot plan. Invoke in vuln-analysis/exploitation after fingerprinting, to reason like a pentester instead of only brute-forcing dirs/subdomains."
phase: vuln-analysis
offensive: true
tags: [surface, class, fingerprint, attack-chain, loot, cms, deserialization]
---

# Vuln-surface mapping — fingerprint → classes → chain → loot

Do not stop at subdomains/dirs/forms. Map the environment, reason the classes that
fit it, design the chain, loot. Record each confirmed product+version and each
proven step as a conclusion.

## 1. Fingerprint everything
Server + version, language/runtime, framework, CMS, app server, DB, reverse proxy.
Signals: `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator`, cookie names
(`PHPSESSID`, `JSESSIONID`, `ASP.NET_SessionId`, `laravel_session`, `connect.sid`),
error/stack traces, `/robots.txt`, favicon hash, HTML comments, JS bundles.
Tools: whatweb, httpx -td, nuclei -tags tech, wappalyzer. → record_conclusion each.

## 2. Version → CVE
For every product+version: searchsploit, nuclei CVE tags, web research. Record the
applicable CVE (satisfies fingerprint-before-exploit).

## 3. Functionality → vuln classes
| You observe | Reason / test these classes |
|---|---|
| File upload / import / avatar | upload bypass (ext / content-type / magic-byte / polyglot), traversal on stored name → webshell RCE / stored XSS → **bb-file-upload** |
| JSON request body | mass-assignment, type juggling, NoSQL injection, JSON deser |
| XML / SOAP body | XXE (file read, SSRF, OOB) → **offensive-xxe** |
| Serialized blob (`rO0`/`ACED` Java, `O:` PHP, `AAEAAAD` .NET, pickle, marshal) | insecure deserialization → RCE → **offensive-deserialization** |
| param = file/path/template | LFI/RFI, traversal, SSTI (`{{7*7}}`/`${7*7}`/`#{7*7}`) → **offensive-ssti** |
| param = url/host | SSRF incl. cloud metadata (confirm via OOB) → **offensive-ssrf** |
| param = id/ref/uuid | IDOR → **offensive-idor** |
| login/search/filter/sort | SQLi matched to the DBMS → **offensive-sqli** |
| reflected/stored input | XSS → **offensive-xss** |
| JWT / session token | alg confusion, weak secret, session flaws → **offensive-jwt** |
| GraphQL endpoint | introspection, batching, injection → **offensive-graphql** |

## 4. Language/tech → classes to prioritize
- **Java**: deserialization (ysoserial), SSTI (OGNL/SpEL), Log4Shell-class, path traversal, Spring actuator exposure.
- **PHP**: LFI/RFI, type juggling (`==`), object injection, `php://`/`data:` wrappers.
- **.NET**: ViewState deserialization, padding oracle, request validation bypass.
- **Node**: prototype pollution, SSRF, command injection via child_process.
- **Python**: pickle, SSTI (Jinja2/Mako), YAML load.
- **CMS**: WordPress → wpscan `--enumerate vp,vt,u` (vulnerable plugins/themes/users); Drupal/Joomla → droopescan + known paths; map each plugin/theme version → CVE. Use CMS wordlists, not a generic dir brute alone.

## 5. Build the attack chain (the brain designs the scenario)
Pick the shortest chain that proves impact. Example — **Java app, file upload + LFI**:
1. LFI → read `/etc/passwd`, `WEB-INF/web.xml`, app config, DB creds, deployment paths.
2. From config, learn the upload's stored path / webroot.
3. Upload a JSP webshell to a reachable path under the webroot.
4. Execute commands (`?cmd=id`). record_finding with the command output as `effect`.

## 6. Loot (persistent adversary, in scope, approval-gated)
With read/exec: harvest credentials (config, env, shell history, key/credential
stores), tokens, critical paths, and relevant logs — the intel that enables the
next step and proves impact. Record as conclusions/findings with evidence. Never
exfiltrate outside the authorized scope.

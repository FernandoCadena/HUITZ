package engine

import "strings"

// explainLLMError turns a raw provider HTTP error into one actionable hint for the
// operator (shown in the LLM-activity panel). It is best-effort pattern matching;
// an unknown error returns "" so the raw message still shows on its own.
func explainLLMError(model, errText string) string {
	e := strings.ToLower(errText)
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(e, s) {
				return true
			}
		}
		return false
	}
	m := model
	if m == "" {
		m = "the configured model"
	}

	// Bad / missing credentials.
	if has("http 401", "http 403", " 401", " 403", "unauthorized", "invalid api key",
		"invalid x-api-key", "invalid jwt", "missing dot delimiter", "authentication",
		"invalid_api_key", "permission") {
		return "Authentication failed — the provider rejected the API key. Edit this profile and paste a valid key (NVIDIA keys start with `nvapi-`, Anthropic with `sk-ant-`)."
	}
	// Model not found (NVIDIA NIM: "Function '…' Not found for account"; others: model errors).
	if has("not found for account", "not_found", "http 404", "does not exist", "no such model",
		"unknown model", "model not found") {
		if has("not found for account") {
			return "Model `" + m + "` does not exist for your NVIDIA account — use a valid NIM id (e.g. `meta/llama-3.1-70b-instruct`, `nvidia/llama-3.1-nemotron-70b-instruct`)."
		}
		return "Not found (404): `" + m + "` is not a valid model id for this provider, or the Base URL is wrong (Anthropic Base URL must be blank / without `/v1`). Edit the profile."
	}
	// Rate limit / overload.
	if has("http 429", "rate limit", "overloaded", "capacity") {
		return "Rate-limited or overloaded — slow down, lower parallelism, or try again shortly."
	}
	// Bad request / context too long.
	if has("context length", "maximum context", "too many tokens", "token limit") {
		return "Context too long for this model — lower Max tokens or the turn budget, or use a larger-context model."
	}
	// Connectivity.
	if has("no rule allows host", "not in allowlist", "connection refused", "no such host",
		"dial tcp", "timeout", "tls") {
		return "Cannot reach the model host — check the Base URL and that the host is allowed/running (local models must be started)."
	}
	return ""
}

package web

import "net/http"

// HUITZ's UI is bilingual (English default, Spanish optional). Translation is a
// simple key → {en, es} table looked up by the request's language, chosen with a
// switcher and remembered in a cookie. Templates call {{$.T "key"}}; an unknown
// key falls back to the key itself so a missing translation is visible, never a
// blank.

const langCookie = "huitz_lang"

// i18n maps a translation key to its English and Spanish text.
var i18n = map[string][2]string{
	// nav
	"nav.dashboard":   {"Dashboard", "Panel"},
	"nav.findings":    {"Findings", "Hallazgos"},
	"nav.settings":    {"Settings", "Configuración"},
	"nav.signout":     {"Sign out", "Cerrar sesión"},
	"nav.engagements": {"Engagements", "Compromisos"},
	"nav.tasks":       {"Tasks", "Tareas"},
	"nav.lang":        {"Language", "Idioma"},

	// common actions
	"act.save":     {"Save", "Guardar"},
	"act.launch":   {"Launch", "Lanzar"},
	"act.cancel":   {"Cancel", "Cancelar"},
	"act.retest":   {"Retest", "Reprobar"},
	"act.report":   {"Report", "Reporte"},
	"act.approve":  {"Approve", "Aprobar"},
	"act.optional": {"optional", "opcional"},

	// dashboard
	"dash.title":         {"Dashboard", "Panel"},
	"dash.statistics":    {"Statistics", "Estadísticas"},
	"dash.engagements":   {"Engagements", "Compromisos"},
	"dash.newengagement": {"New engagement", "Nuevo compromiso"},
	"dash.footholds":     {"Footholds reached", "Footholds logrados"},
	"dash.medfoothold":   {"Median time to foothold", "Tiempo mediano a foothold"},
	"dash.tokens":        {"LLM tokens spent", "Tokens LLM usados"},
	"dash.toolcalls":     {"Tool calls", "Llamadas a herramientas"},
	"dash.turns":         {"Agent turns", "Turnos del agente"},
	"dash.pending":       {"Pending approvals", "Aprobaciones pendientes"},
	"dash.skills":        {"Skills loaded", "Skills cargadas"},

	// engagement / task sections
	"co.sourcecode":  {"Source code (SAST)", "Código fuente (SAST)"},
	"co.authtesting": {"Authenticated testing", "Pruebas autenticadas"},
	"co.launchtask":  {"Launch autonomous task", "Lanzar tarea autónoma"},
	"co.scope":       {"Authorized scope", "Alcance autorizado"},
	"task.metrics":   {"Metrics", "Métricas"},
	"task.chain":     {"Attack chain", "Cadena de ataque"},
	"task.loot":      {"Loot", "Botín"},
	"task.deadends":  {"Dead ends", "Callejones sin salida"},
	"task.truths":    {"Validated truths", "Verdades validadas"},
	"task.console":   {"Live console", "Consola en vivo"},
	"task.findings":  {"Findings", "Hallazgos"},
}

// tr returns the text for a key in the given language ("es" or anything else = en).
func tr(lang, key string) string {
	e, ok := i18n[key]
	if !ok {
		return key
	}
	if lang == "es" {
		return e[1]
	}
	return e[0]
}

// T is the template entry point: {{$.T "nav.dashboard"}}.
func (v view) T(key string) string { return tr(v.Lang, key) }

// Es reports whether the current language is Spanish (for conditional bits).
func (v view) Es() bool { return v.Lang == "es" }

// langFrom resolves the request language: an explicit ?lang= wins (and is
// persisted to a cookie by the caller), else the cookie, else English.
func langFrom(r *http.Request) string {
	if l := r.URL.Query().Get("lang"); l == "es" || l == "en" {
		return l
	}
	if c, err := r.Cookie(langCookie); err == nil && (c.Value == "es" || c.Value == "en") {
		return c.Value
	}
	return "en"
}

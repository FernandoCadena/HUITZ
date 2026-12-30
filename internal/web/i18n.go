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
	"nav.users":       {"Users", "Usuarios"},
	"nav.notasks":     {"No tasks yet", "Sin tareas aún"},

	// users admin
	"users.title":      {"Users", "Usuarios"},
	"users.hint":       {"Accounts that can sign in. Members see only their own engagements; the rest of the platform (skills, agents, LLM config) is shared. Admins see the general state and manage users.", "Cuentas que pueden iniciar sesión. Los miembros solo ven sus propios compromisos; el resto de la plataforma (skills, agentes, config LLM) es compartido. Los admins ven el estado general y gestionan usuarios."},
	"users.role":       {"Role", "Rol"},
	"users.reset":      {"Reset", "Restablecer"},
	"users.add":        {"Add a user", "Agregar usuario"},
	"users.create":     {"Create user", "Crear usuario"},
	"users.memberhint": {"A member can create and see only their own engagements; everything else is shared. New users must change their password on first sign-in.", "Un miembro puede crear y ver solo sus propios compromisos; todo lo demás es compartido. Los usuarios nuevos deben cambiar su contraseña al primer inicio de sesión."},

	// API keys
	"apikeys.title":    {"API keys", "Claves API"},
	"apikeys.hint":     {"Personal keys for the HTTP API. A key carries YOUR role and engagement scope — a member's key can only touch their own engagements. Only the hash is stored.", "Claves personales para la API HTTP. Una clave lleva TU rol y alcance — la clave de un miembro solo puede tocar sus propios compromisos. Solo se guarda el hash."},
	"apikeys.copynow":  {"Copy this key now — it is shown only once:", "Copia esta clave ahora — se muestra solo una vez:"},
	"apikeys.created":  {"Created", "Creada"},
	"apikeys.lastused": {"Last used", "Último uso"},
	"apikeys.revoke":   {"Revoke", "Revocar"},
	"apikeys.create":   {"Create key", "Crear clave"},
	"apikeys.nameph":   {"name (e.g. ci-pipeline)", "nombre (p. ej. ci-pipeline)"},
	"apikeys.usage":    {"Use it on the API:", "Úsala en la API:"},

	// common actions
	"act.save":        {"Save", "Guardar"},
	"act.launch":      {"Launch", "Lanzar"},
	"act.cancel":      {"Cancel", "Cancelar"},
	"act.retest":      {"Retest", "Reprobar"},
	"act.report":      {"Report", "Reporte"},
	"act.approve":     {"Approve", "Aprobar"},
	"act.optional":    {"optional", "opcional"},
	"act.edit":        {"Edit", "Editar"},
	"act.editprofile": {"Edit profile", "Editar perfil"},
	"b.saveprofile":   {"Save changes", "Guardar cambios"},

	// dashboard
	"dash.title":         {"Dashboard", "Panel"},
	"dash.statistics":    {"Statistics", "Estadísticas"},
	"dash.engagements":   {"Engagements", "Compromisos"},
	"dash.newengagement": {"New engagement", "Nuevo compromiso"},
	"dash.footholds":     {"Footholds reached", "Footholds logrados"},
	"b.advance_phase":    {"Force advance", "Forzar avance"},
	"b.advance_hint":     {"Move this task to the next methodology phase now (it applies at the next turn).", "Mueve esta tarea a la siguiente fase de la metodología ahora (se aplica en el próximo turno)."},
	"dash.intel":         {"CVE intel", "Intel CVE"},
	"dash.intelresearch": {"CVE research (recent)", "Investigación CVE (reciente)"},
	"dash.intelhint":     {"Automatic fingerprint→version→CVE lookups (tentative background intel — verify before acting).", "Búsquedas automáticas fingerprint→versión→CVE (intel tentativa de fondo — verifícala antes de actuar)."},
	"dash.intelsource":   {"Source", "Fuente"},
	"col.detail":         {"Detail", "Detalle"},
	"col.engagement":     {"Engagement", "Compromiso"},
	"col.time":           {"Time", "Hora"},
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
	"loot.enghint":   {"Credentials, tokens and critical paths harvested across this engagement's tasks. Stored locally for reuse and the report; never exfiltrated. Treat as sensitive.", "Credenciales, tokens y rutas críticas recolectadas en las tareas de este compromiso. Guardado localmente para reutilizar y para el reporte; nunca se exfiltra. Trátalo como sensible."},
	"loot.kind":      {"Kind", "Tipo"},
	"loot.value":     {"Value", "Valor"},
	"loot.source":    {"Source", "Fuente"},
	"task.deadends":  {"Dead ends", "Callejones sin salida"},
	"task.truths":    {"Validated truths", "Verdades validadas"},
	"task.console":   {"Live console", "Consola en vivo"},
	"task.findings":  {"Findings", "Hallazgos"},

	// buttons / actions
	"b.create":          {"Create", "Crear"},
	"b.add":             {"Add", "Agregar"},
	"b.delete":          {"Delete", "Eliminar"},
	"b.deny":            {"Deny", "Denegar"},
	"b.verify":          {"Verify", "Verificar"},
	"b.confirm":         {"Confirm", "Confirmar"},
	"b.reverify":        {"Re-verify", "Re-verificar"},
	"b.reverifynow":     {"↻ Re-verify now", "↻ Re-verificar ahora"},
	"b.cancel_task":     {"Cancel task", "Cancelar tarea"},
	"b.pause_task":      {"Pause task", "Pausar tarea"},
	"b.resume_task":     {"Resume task", "Reanudar tarea"},
	"b.pause_eng":       {"Pause engagement", "Pausar compromiso"},
	"b.resume_eng":      {"Resume engagement", "Reanudar compromiso"},
	"b.approve_all":     {"Approve all pending", "Aprobar todo lo pendiente"},
	"b.approve_auto":    {"Approve all & auto-approve the rest", "Aprobar todo y auto-aprobar lo demás"},
	"b.answer_resume":   {"Answer & resume", "Responder y reanudar"},
	"b.addprofile":      {"Add / update profile", "Agregar / actualizar perfil"},
	"b.changepw":        {"Change password", "Cambiar contraseña"},
	"b.updatepw":        {"Update password", "Actualizar contraseña"},
	"b.activate2fa":     {"Activate 2FA", "Activar 2FA"},
	"b.disable2fa":      {"Disable 2FA", "Desactivar 2FA"},
	"b.autoapprove_off": {"Turn auto-approve off", "Desactivar auto-aprobación"},
	"b.clearoverride":   {"Clear override (use env)", "Limpiar override (usar env)"},
	"b.retestnow":       {"Re-verify now", "Re-verificar ahora"},

	// headings
	"h.approvals":   {"Approvals", "Aprobaciones"},
	"h.opquestions": {"Operator questions", "Preguntas al operador"},
	"h.audit":       {"Audit", "Auditoría"},
	"h.methodology": {"Methodology pipeline", "Flujo de la metodología"},
	"h.plangraph":   {"Plan & methodology graph", "Grafo de plan y metodología"},
	"h.methodgraph": {"Plan & methodology graph", "Grafo de plan y metodología"},
	"h.llmsimple":   {"LLM configuration (simple — one model)", "Configuración LLM (simple — un modelo)"},
	"h.llmprofiles": {"LLM profiles (the model pool)", "Perfiles LLM (pool de modelos)"},
	"h.twofactor":   {"Two-factor authentication (TOTP)", "Autenticación de dos factores (TOTP)"},
	"h.changepw":    {"Change password", "Cambiar contraseña"},
	"h.steering":    {"Steering", "Dirección"},
	"h.evidence":    {"Evidence ledger", "Registro de evidencia"},

	// form labels
	"f.goal":            {"Goal", "Objetivo"},
	"f.name":            {"Name", "Nombre"},
	"f.model":           {"Model", "Modelo"},
	"f.provider":        {"Provider", "Proveedor"},
	"f.baseurl":         {"Base URL", "URL base"},
	"f.apikey":          {"API key", "Clave API"},
	"f.maxtokens":       {"Max tokens", "Tokens máx."},
	"f.turnbudget":      {"Turn budget", "Presupuesto de turnos"},
	"f.priority":        {"Priority", "Prioridad"},
	"f.instructions":    {"Instructions", "Instrucciones"},
	"f.defaultskills":   {"Default skills", "Skills por defecto"},
	"f.username":        {"Username", "Usuario"},
	"f.password":        {"Password", "Contraseña"},
	"f.newpassword":     {"New password", "Nueva contraseña"},
	"f.currentpassword": {"Current password", "Contraseña actual"},
	"f.modelprofile":    {"Model profile (optional)", "Perfil de modelo (opcional)"},
	"f.persona":         {"Agent persona (optional)", "Perfil del agente (opcional)"},
	"f.code":            {"Code", "Código"},
	"f.loginurl":        {"Login URL", "URL de login"},
	"f.cookie":          {"Session cookie", "Cookie de sesión"},
	"f.authheader":      {"Auth header", "Cabecera de auth"},
	"f.loggedcheck":     {"Logged-in check", "Comprobación de sesión"},

	// auth pages
	"auth.operator": {"Operator", "Operador"},
	"auth.signin":   {"Sign in", "Iniciar sesión"},
	"auth.6digit":   {"6-digit code", "Código de 6 dígitos"},
	"auth.confirm":  {"Confirm", "Confirmar"},
	"auth.defwarn":  {"The shipped default credential must be replaced before you continue.", "Debes reemplazar la credencial por defecto antes de continuar."},
	"auth.min10":    {"At least 10 characters, and different from your operator name.", "Al menos 10 caracteres y distinta de tu nombre de operador."},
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

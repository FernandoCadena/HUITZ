// Package notify delivers operator alerts for notable engagement events (a task
// reaching a foothold, a high/critical finding) to a webhook and/or by email, so
// the operator does not have to watch the dashboard. All delivery is best-effort
// and asynchronous: a failure is logged by the caller's audit trail, never fatal.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/smtp"
	"strings"
	"time"
)

// Config is the notifier wiring. A zero Config yields a nil Notifier (disabled).
type Config struct {
	WebhookURL string // generic JSON POST target (Slack/Discord-compatible "text" + fields)
	SMTPHost   string
	SMTPPort   string
	SMTPUser   string
	SMTPPass   string
	SMTPFrom   string
	SMTPTo     string // comma-separated recipients
}

func (c Config) enabled() bool {
	return strings.TrimSpace(c.WebhookURL) != "" ||
		(strings.TrimSpace(c.SMTPHost) != "" && strings.TrimSpace(c.SMTPTo) != "")
}

// Event is one alert.
type Event struct {
	Kind     string `json:"kind"`     // "foothold" | "finding"
	Severity string `json:"severity"` // for findings
	Title    string `json:"title"`
	Company  string `json:"company"`
	TaskID   string `json:"task_id"`
	At       string `json:"at"`
}

// Notifier sends events. Nil is a valid, do-nothing Notifier.
type Notifier struct {
	cfg    Config
	client *http.Client
}

// New returns a Notifier, or nil when nothing is configured.
func New(cfg Config) *Notifier {
	if !cfg.enabled() {
		return nil
	}
	return &Notifier{cfg: cfg, client: &http.Client{Timeout: 10 * time.Second}}
}

// Send delivers an event in the background. Safe to call on a nil Notifier.
func (n *Notifier) Send(ev Event) {
	if n == nil {
		return
	}
	if ev.At == "" {
		ev.At = time.Now().Format(time.RFC3339)
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if n.cfg.WebhookURL != "" {
			n.postWebhook(ctx, ev)
		}
		if n.cfg.SMTPHost != "" && n.cfg.SMTPTo != "" {
			n.sendMail(ev)
		}
	}()
}

func (n *Notifier) line(ev Event) string {
	switch ev.Kind {
	case "foothold":
		return fmt.Sprintf("HUITZ: foothold reached — %s (%s)", ev.Company, ev.Title)
	case "finding":
		return fmt.Sprintf("HUITZ: %s finding — %s (%s)", strings.ToUpper(ev.Severity), ev.Title, ev.Company)
	default:
		return fmt.Sprintf("HUITZ: %s — %s (%s)", ev.Kind, ev.Title, ev.Company)
	}
}

func (n *Notifier) postWebhook(ctx context.Context, ev Event) {
	// "text" makes it render in Slack/Discord/Mattermost; the structured fields
	// ride along for other consumers.
	payload := map[string]any{"text": n.line(ev), "event": ev}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.cfg.WebhookURL, bytes.NewReader(b))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "huitz-notifier")
	resp, err := n.client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}

func (n *Notifier) sendMail(ev Event) {
	to := []string{}
	for _, r := range strings.Split(n.cfg.SMTPTo, ",") {
		if r = strings.TrimSpace(r); r != "" {
			to = append(to, r)
		}
	}
	if len(to) == 0 {
		return
	}
	from := n.cfg.SMTPFrom
	if from == "" {
		from = n.cfg.SMTPUser
	}
	subject := n.line(ev)
	body := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\n\r\n%s\r\nTask: %s\r\nAt: %s\r\n",
		from, strings.Join(to, ", "), subject, subject, ev.TaskID, ev.At)
	addr := n.cfg.SMTPHost + ":" + n.cfg.SMTPPort
	var auth smtp.Auth
	if n.cfg.SMTPUser != "" {
		auth = smtp.PlainAuth("", n.cfg.SMTPUser, n.cfg.SMTPPass, n.cfg.SMTPHost)
	}
	_ = smtp.SendMail(addr, auth, from, to, []byte(body))
}

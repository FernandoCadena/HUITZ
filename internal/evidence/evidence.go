// Package evidence is HUITZ's tamper-evident "receipts" ledger. Every captured
// artifact — above all the HTTP request/response flows the egress proxy records —
// is appended as a content-addressed, hash-chained, optionally Ed25519-signed
// entry. The raw bytes live on disk under <dir>/<task>/<sha256>.bin; the store
// row is the verifiable index. Because each entry chains the previous one and the
// chain head is signed, editing a blob or a row is detectable: `huitz evidence
// verify` recomputes hashes and checks signatures.
//
// This mirrors ARTEX's idea that a finding keeps the exact traffic that proves it,
// and that the proof survives independent verification.
package evidence

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/store"
)

// Logger appends to and verifies the evidence ledger.
type Logger struct {
	st   *store.Store
	dir  string
	priv ed25519.PrivateKey // nil when signing is disabled
	pub  ed25519.PublicKey
	mu   sync.Mutex // serializes append (seq + chain continuity)
}

// New prepares the evidence directory and loads or creates the signing key.
// Signing makes the chain head attestable; if the key cannot be created the
// ledger still works (hash chain only), which Verify reports honestly.
func New(st *store.Store, dir string) (*Logger, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("evidence dir: %w", err)
	}
	l := &Logger{st: st, dir: dir}
	if err := l.loadOrCreateKey(); err != nil {
		return nil, err
	}
	return l, nil
}

// RemoveTask deletes a task's evidence blobs from disk. The signing key and
// other tasks are untouched.
func (l *Logger) RemoveTask(taskID string) error {
	if taskID == "" {
		return nil
	}
	return os.RemoveAll(filepath.Join(l.dir, taskID))
}

func (l *Logger) keyPath() string { return filepath.Join(l.dir, "signing.ed25519") }
func (l *Logger) pubPath() string { return filepath.Join(l.dir, "signing.pub") }

func (l *Logger) loadOrCreateKey() error {
	if b, err := os.ReadFile(l.keyPath()); err == nil && len(b) == ed25519.SeedSize {
		l.priv = ed25519.NewKeyFromSeed(b)
		l.pub = l.priv.Public().(ed25519.PublicKey)
		return nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate signing key: %w", err)
	}
	if err := os.WriteFile(l.keyPath(), priv.Seed(), 0o600); err != nil {
		return fmt.Errorf("write signing key: %w", err)
	}
	_ = os.WriteFile(l.pubPath(), []byte(hex.EncodeToString(pub)), 0o644)
	l.priv, l.pub = priv, pub
	return nil
}

// PublicKeyHex returns the hex-encoded verification key.
func (l *Logger) PublicKeyHex() string { return hex.EncodeToString(l.pub) }

func (l *Logger) blobPath(taskID, sha string) string {
	return filepath.Join(l.dir, taskID, sha+".bin")
}

// ContentPath is where a record's bytes live on disk.
func (l *Logger) ContentPath(e domain.Evidence) string {
	return l.blobPath(e.TaskID, e.ContentSHA256)
}

// ReadContent returns the stored bytes for a record.
func (l *Logger) ReadContent(e domain.Evidence) ([]byte, error) {
	return os.ReadFile(l.blobPath(e.TaskID, e.ContentSHA256))
}

// canonicalMeta renders metadata deterministically so the chain hash is stable.
func canonicalMeta(meta map[string]string) string {
	keys := make([]string, 0, len(meta))
	for k := range meta {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(meta[k])
		b.WriteByte('\n')
	}
	return b.String()
}

// chainHash binds a record to its predecessor and content.
func chainHash(prevChain, contentSHA string, kind domain.EvidenceKind, meta map[string]string) string {
	h := sha256.New()
	h.Write([]byte(prevChain))
	h.Write([]byte{'\n'})
	h.Write([]byte(contentSHA))
	h.Write([]byte{'\n'})
	h.Write([]byte(kind))
	h.Write([]byte{'\n'})
	h.Write([]byte(canonicalMeta(meta)))
	return hex.EncodeToString(h.Sum(nil))
}

// Log appends one record: it stores the content by hash, links the chain and
// signs the head. It is safe for concurrent callers (e.g. many proxy flows).
func (l *Logger) Log(ctx context.Context, taskID string, kind domain.EvidenceKind, content []byte, meta map[string]string) (domain.Evidence, error) {
	if taskID == "" {
		return domain.Evidence{}, errors.New("evidence: taskID required")
	}
	sum := sha256.Sum256(content)
	contentSHA := hex.EncodeToString(sum[:])

	// Persist the blob (idempotent: same content -> same path).
	if err := os.MkdirAll(filepath.Join(l.dir, taskID), 0o750); err != nil {
		return domain.Evidence{}, err
	}
	bp := l.blobPath(taskID, contentSHA)
	if _, err := os.Stat(bp); os.IsNotExist(err) {
		if err := os.WriteFile(bp, content, 0o640); err != nil {
			return domain.Evidence{}, fmt.Errorf("write evidence blob: %w", err)
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	last, ok, err := l.st.LastEvidence(ctx, taskID)
	if err != nil {
		return domain.Evidence{}, err
	}
	seq := 1
	prev := ""
	if ok {
		seq = last.Seq + 1
		prev = last.ChainHash
	}
	if meta == nil {
		meta = map[string]string{}
	}
	ch := chainHash(prev, contentSHA, kind, meta)
	sig := ""
	if l.priv != nil {
		sig = base64.StdEncoding.EncodeToString(ed25519.Sign(l.priv, []byte(ch)))
	}
	rec := domain.Evidence{
		TaskID: taskID, Seq: seq, Kind: kind, ContentSHA256: contentSHA,
		PrevChain: prev, ChainHash: ch, Signature: sig,
		Size: int64(len(content)), Meta: meta, CreatedAt: time.Now().UTC(),
	}
	return l.st.AppendEvidence(ctx, rec)
}

// Report is the outcome of verifying one or more task ledgers.
type Report struct {
	Tasks    int      `json:"tasks"`
	Records  int      `json:"records"`
	Signed   int      `json:"signed"`
	OK       bool     `json:"ok"`
	Problems []string `json:"problems,omitempty"`
}

// Verify re-checks a task's ledger end to end: content hashes against the blobs,
// chain continuity, and signatures against the configured public key.
func (l *Logger) Verify(ctx context.Context, taskID string) (Report, error) {
	rep := Report{OK: true}
	recs, err := l.st.ListEvidence(ctx, taskID)
	if err != nil {
		return rep, err
	}
	if len(recs) > 0 {
		rep.Tasks = 1
	}
	prev := ""
	wantSeq := 1
	for _, e := range recs {
		rep.Records++
		where := fmt.Sprintf("task %s seq %d", short(taskID), e.Seq)

		if e.Seq != wantSeq {
			rep.OK = false
			rep.Problems = append(rep.Problems, fmt.Sprintf("%s: expected seq %d", where, wantSeq))
		}
		wantSeq = e.Seq + 1

		// content hash vs stored blob
		data, err := l.ReadContent(e)
		if err != nil {
			rep.OK = false
			rep.Problems = append(rep.Problems, fmt.Sprintf("%s: missing blob (%v)", where, err))
		} else {
			sum := sha256.Sum256(data)
			if hex.EncodeToString(sum[:]) != e.ContentSHA256 {
				rep.OK = false
				rep.Problems = append(rep.Problems, fmt.Sprintf("%s: blob content hash mismatch", where))
			}
		}

		// chain continuity
		if e.PrevChain != prev {
			rep.OK = false
			rep.Problems = append(rep.Problems, fmt.Sprintf("%s: prev chain does not link", where))
		}
		want := chainHash(e.PrevChain, e.ContentSHA256, e.Kind, e.Meta)
		if want != e.ChainHash {
			rep.OK = false
			rep.Problems = append(rep.Problems, fmt.Sprintf("%s: chain hash mismatch (row tampered)", where))
		}
		prev = e.ChainHash

		// signature
		if e.Signature != "" {
			rep.Signed++
			sig, derr := base64.StdEncoding.DecodeString(e.Signature)
			if derr != nil || l.pub == nil || !ed25519.Verify(l.pub, []byte(e.ChainHash), sig) {
				rep.OK = false
				rep.Problems = append(rep.Problems, fmt.Sprintf("%s: bad signature", where))
			}
		}
	}
	return rep, nil
}

// VerifyAll verifies every task that has ledger records.
func (l *Logger) VerifyAll(ctx context.Context) (Report, error) {
	ids, err := l.st.ListAllEvidenceTasks(ctx)
	if err != nil {
		return Report{}, err
	}
	agg := Report{OK: true}
	for _, id := range ids {
		r, err := l.Verify(ctx, id)
		if err != nil {
			return agg, err
		}
		agg.Tasks += r.Tasks
		agg.Records += r.Records
		agg.Signed += r.Signed
		if !r.OK {
			agg.OK = false
		}
		agg.Problems = append(agg.Problems, r.Problems...)
	}
	return agg, nil
}

func short(id string) string {
	if len(id) >= 8 {
		return id[:8]
	}
	return id
}

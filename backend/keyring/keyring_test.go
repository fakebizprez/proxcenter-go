package keyring

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/secret"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

type vectors struct {
	AppSecret, AppsecretKekRef, DekHex, WrappedDek, Pepper, WrappedPepper  string
	Kid, Plaintext, V2Ciphertext, LegacyCiphertext, FileKekHex, FileKekRef string

	// From node.json, made by testdata/make.mjs with the Node code.
	RecoveryPublic, RecoveryPrivateHex, Escrowed, KekToKMS, KekFromKMS string
}

func load(t testing.TB) vectors {
	t.Helper()
	var v vectors
	for _, file := range []string{"../secret/testdata/kek-vectors.json", "testdata/node.json"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
	}
	return v
}

// unopenable is a wrapping no key opens, like a key service that stopped.
const unopenable = "AAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA==.AAAA"

type install struct {
	*vectors
	t   testing.TB
	db  *pgxpool.Pool
	env map[string]string
	log bytes.Buffer
}

func newInstall(t testing.TB) *install {
	v := load(t)
	return &install{vectors: &v, t: t, db: pgtest.New(t), env: map[string]string{"APP_SECRET": v.AppSecret}}
}

func (i *install) process() *Keys {
	i.t.Helper()
	log := slog.New(slog.NewTextHandler(&i.log, nil))
	k, err := New(i.db, log, func(name string) string { return i.env[name] })
	if err != nil {
		i.t.Fatal(err)
	}
	return k
}

func (i *install) exec(sql string, args ...any) {
	i.t.Helper()
	if _, err := i.db.Exec(context.Background(), sql, args...); err != nil {
		i.t.Fatal(err)
	}
}

func (i *install) add(kid, purpose, wrapped, ref, state string) {
	i.t.Helper()
	i.exec(`INSERT INTO encryption_keys (kid, purpose, wrapped, kek_ref, state) VALUES ($1, $2, $3, $4, $5)`, kid, purpose, wrapped, ref, state)
}

func (i *install) addKeys() {
	i.add(i.Kid, "dek", i.WrappedDek, i.AppsecretKekRef, "active")
	i.add("pepper", "pepper", i.WrappedPepper, i.AppsecretKekRef, "active")
}

func (i *install) count(where string) (n int) {
	i.t.Helper()
	if err := i.db.QueryRow(context.Background(), "SELECT count(*) FROM "+where).Scan(&n); err != nil {
		i.t.Fatal(err)
	}
	return n
}

func (i *install) refresh(k *Keys) {
	i.t.Helper()
	if err := k.Refresh(context.Background()); err != nil {
		i.t.Fatal(err)
	}
}

func (i *install) beat(k *Keys) {
	i.t.Helper()
	if err := k.beat(context.Background()); err != nil {
		i.t.Fatal(err)
	}
}

func (i *install) opens(k *Keys, value string) {
	i.t.Helper()
	if got, err := k.Decrypt(value); err != nil || got != i.Plaintext {
		i.t.Errorf("got %q, %v", got, err)
	}
}

func TestReadsStoredKeys(t *testing.T) {
	i := newInstall(t)
	k := i.process()
	i.refresh(k)
	if k.Pepper() != i.AppSecret {
		t.Error("without a stored pepper, it is not APP_SECRET")
	}
	i.opens(k, i.LegacyCiphertext)
	if sealed, err := k.Encrypt("x"); err != nil || strings.HasPrefix(sealed, "v2:") {
		t.Errorf("without a data key: %q, %v", sealed, err)
	}

	i.addKeys()
	i.add("0f0f0f0f", "dek", i.WrappedDek, "file:deadbeef", "retiring")
	i.add("0e0e0e0e", "dek", i.WrappedDek, "vault:transit/gone", "retired")
	i.add("not-a-kid", "dek", i.WrappedDek, i.AppsecretKekRef, "retiring")
	kek, err := secret.AppSecretKEK(i.AppSecret)
	if err != nil {
		t.Fatal(err)
	}
	short, err := secret.Wrap(kek, []byte("short"))
	if err != nil {
		t.Fatal(err)
	}
	i.add("0d0d0d0d", "dek", short, i.AppsecretKekRef, "retiring")
	i.refresh(k)
	i.opens(k, i.V2Ciphertext)
	i.opens(k, i.LegacyCiphertext)
	if k.Pepper() != i.Pepper {
		t.Error("the stored pepper is not used")
	}
	if sealed, err := k.Encrypt("x"); err != nil || !strings.HasPrefix(sealed, "v2:"+i.Kid+":") {
		t.Errorf("with a data key: %q, %v", sealed, err)
	}
	if !slices.Equal(k.kids, []string{i.Kid}) {
		t.Errorf("holds %v", k.kids)
	}
	if log := i.log.String(); !strings.Contains(log, "0f0f0f0f") || strings.Contains(log, "0e0e0e0e") {
		t.Errorf("a key that does not open is reported, unless it is retired: %s", log)
	}

	// A retired key still reads, and never seals.
	i.exec(`UPDATE encryption_keys SET state = 'retired' WHERE kid = $1`, i.Kid)
	i.refresh(k)
	i.opens(k, i.V2Ciphertext)
	if sealed, _ := k.Encrypt("x"); strings.HasPrefix(sealed, "v2:") {
		t.Error("sealed with a retired key")
	}
}

func TestUnavailable(t *testing.T) {
	ctx := context.Background()
	i := newInstall(t)
	k := i.process()
	status := func() (int, string) {
		w := httptest.NewRecorder()
		k.Require(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		return w.Code, w.Body.String()
	}
	if code, body := status(); code != 503 || body != `{"error":"key_unavailable"}` {
		t.Errorf("before the first load: %d %s", code, body)
	}

	const message = "the active encryption keys cannot be unwrapped with the configured key-encrypting key: "
	refused := func(name, want string) {
		t.Helper()
		if err := k.Refresh(ctx); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
		if code, _ := status(); code != 503 {
			t.Errorf("%s: %d", name, code)
		}
	}
	i.addKeys()
	i.exec(`UPDATE encryption_keys SET wrapped = $1 WHERE kid = $2`, unopenable, i.Kid)
	refused("a data key that does not open", message+i.Kid)
	i.exec(`UPDATE encryption_keys SET wrapped = $1, kek_ref = 'vault:transit/gone' WHERE kid = $2`, i.WrappedDek, i.Kid)
	refused("an unknown key-encrypting key", message+i.Kid)
	i.exec(`UPDATE encryption_keys SET kek_ref = $1`, i.AppsecretKekRef)
	i.exec(`UPDATE encryption_keys SET wrapped = $1 WHERE kid = 'pepper'`, unopenable)
	refused("a pepper that does not open", message+"pepper")
	i.exec(`UPDATE encryption_keys SET wrapped = $1 WHERE kid = 'pepper'`, i.WrappedPepper)
	i.exec(`INSERT INTO encryption_kek_settings (id, sealed) VALUES ('kek', $1)`, unopenable)
	refused("settings that do not open", "cannot be read with this APP_SECRET")
	i.exec(`DELETE FROM encryption_kek_settings`)

	i.refresh(k)
	if code, _ := status(); code != 204 {
		t.Errorf("after recovery: %d", code)
	}

	// Once held, a key survives the loss of what opens it.
	i.exec(`UPDATE encryption_keys SET wrapped = $1`, unopenable)
	i.refresh(k)
	i.refresh(k)
	i.opens(k, i.V2Ciphertext)
	if k.Pepper() != i.Pepper {
		t.Error("lost the pepper")
	}

	gone, cancel := context.WithCancel(ctx)
	cancel()
	if err := k.Refresh(gone); err == nil || k.Err() != nil {
		t.Errorf("a caller that gave up made the keys unavailable: %v, %v", err, k.Err())
	}
}

func TestMissingKEKFile(t *testing.T) {
	i := newInstall(t)
	file := filepath.Join(t.TempDir(), "kek")
	i.env["PROXCENTER_KEK_PROVIDER"], i.env["PROXCENTER_KEK_FILE"] = "file", file
	k := i.process()
	if err := k.Refresh(context.Background()); err == nil || k.Err() == nil {
		t.Fatal("loaded without its key file")
	}
	if err := os.WriteFile(file, []byte(i.FileKekHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	i.beat(k)
	if n := i.count(`encryption_keys WHERE kek_ref = '` + i.FileKekRef + `'`); n != 2 {
		t.Errorf("%d keys under the file", n)
	}
	// The file is read once: it can sit on a disk that is emptied after the start.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	i.beat(k)
}

func TestCreatesKeysOnce(t *testing.T) {
	i := newInstall(t)
	var wg sync.WaitGroup
	for range 4 {
		k := i.process()
		i.refresh(k)
		wg.Go(func() {
			if err := k.ensure(context.Background()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if i.count(`encryption_keys`) != 2 || i.count(`encryption_keys WHERE kid = 'pepper' AND purpose = 'pepper' AND state = 'active' AND activated_at = created_at`) != 1 ||
		i.count(`encryption_keys WHERE purpose = 'dek' AND state = 'pending' AND activated_at IS NULL AND abs(extract(epoch FROM created_at - now() AT TIME ZONE 'UTC')) < 60`) != 1 {
		t.Error("not one pepper and one waiting data key")
	}

	k := i.process()
	i.refresh(k)
	if k.Pepper() != i.AppSecret || len(k.kids) != 1 || k.active != "" {
		t.Errorf("holds %v, active %q", k.kids, k.active)
	}
	i.beat(k) // the only process uses its key at once
	if i.count(`encryption_keys`) != 2 || k.active == "" {
		t.Error("made another key, or does not use the active one")
	}
}

func TestHeartbeat(t *testing.T) {
	i := newInstall(t)
	i.exec(`INSERT INTO encryption_key_holders (process_id, role, node, kids, seen_at) VALUES
		('frontend:gone:boot', 'frontend', 'gone', '{}', now() AT TIME ZONE 'UTC' - interval '25 hours'),
		('frontend:late:boot', 'frontend', 'late', '{}', now() AT TIME ZONE 'UTC' - interval '23 hours')`)
	k := i.process()
	i.refresh(k)
	read := func() (kids, refs []string, writes bool, age float64) {
		t.Helper()
		err := i.db.QueryRow(context.Background(), `SELECT kids, kek_refs, writes_v2, extract(epoch FROM now() AT TIME ZONE 'UTC' - seen_at)::float8
			FROM encryption_key_holders WHERE process_id = $1 AND role = 'go'`, k.process).Scan(&kids, &refs, &writes, &age)
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := k.heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if kids, refs, writes, _ := read(); kids == nil || len(kids) != 0 || !slices.Equal(refs, []string{i.AppsecretKekRef}) || writes {
		t.Errorf("without a key: %v %v %v", kids, refs, writes)
	}
	i.addKeys()
	i.beat(k)
	if kids, _, writes, age := read(); !slices.Equal(kids, []string{i.Kid}) || !writes || age < -60 || age > 60 {
		t.Errorf("with a key: %v %v, %v seconds old", kids, writes, age)
	}
	if i.count(`encryption_key_holders`) != 2 || i.count(`encryption_key_holders WHERE node = 'gone'`) != 0 {
		t.Error("the process gone for a day is not the one forgotten")
	}
	if other := i.process(); other.process == k.process {
		t.Error("two processes share an identity")
	}
}

func TestRunRefreshesOnUnknownKey(t *testing.T) {
	i := newInstall(t)
	k := i.process()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { k.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	eventually(t, func() bool { return k.Err() == nil })
	eventually(t, func() bool { return i.count(`encryption_keys`) == 2 })
	i.add(i.Kid, "dek", i.WrappedDek, i.AppsecretKekRef, "retiring")
	var unknown *secret.UnknownKeyError
	if _, err := k.Decrypt(i.V2Ciphertext); !errors.As(err, &unknown) || err.Error() != "unknown key "+i.Kid {
		t.Fatalf("an unknown key: %v", err)
	}
	eventually(t, func() bool { got, err := k.Keyring().Decrypt(i.V2Ciphertext); return err == nil && got == i.Plaintext })
}

func eventually(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("it did not happen in time")
}

func TestConcurrentUse(t *testing.T) {
	i := newInstall(t)
	i.addKeys()
	k := i.process()
	i.refresh(k)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				sealed, err := k.Encrypt(k.Pepper())
				if err != nil {
					t.Error(err)
				}
				if got, err := k.Decrypt(sealed); err != nil || got != i.Pepper {
					t.Errorf("%q, %v", got, err)
				}
			}
		})
	}
	for range 10 {
		i.refresh(k)
	}
	wg.Wait()
}

func TestSettingsCard(t *testing.T) {
	i := newInstall(t)
	i.exec(`INSERT INTO encryption_kek_settings (id, sealed) VALUES ('kek', $1)`, i.KekToKMS)
	i.addKeys()
	k := i.process()
	i.refresh(k) // the keys have not moved: the previous key-encrypting key opens them
	i.opens(k, i.V2Ciphertext)
	if refs := k.kek.refs(); !slices.Equal(refs, []string{"ovh:okms-1/key-1", i.AppsecretKekRef}) {
		t.Errorf("to a key service: %v", refs)
	}
	before := k.kek
	i.refresh(k)
	if k.kek != before {
		t.Error("the same settings made new providers")
	}
	i.exec(`UPDATE encryption_kek_settings SET sealed = $1`, i.KekFromKMS)
	i.refresh(k)
	if refs := k.kek.refs(); !slices.Equal(refs, []string{i.AppsecretKekRef, "ovh:okms-1/key-1"}) {
		t.Errorf("back from a key service: %v", refs)
	}
	i.exec(`DELETE FROM encryption_kek_settings`)
	i.refresh(k)
	if refs := k.kek.refs(); !slices.Equal(refs, []string{i.AppsecretKekRef}) {
		t.Errorf("without a record: %v", refs)
	}
}

// unescrow opens what escrow sealed, as Node's recovery does.
func unescrow(t *testing.T, privateHex, sealed string) string {
	t.Helper()
	private, err := hex.DecodeString(privateHex)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.SplitN(sealed, ".", 3)
	if len(parts) != 3 {
		t.Fatalf("%d parts", len(parts))
	}
	ephemeral, _ := base64.StdEncoding.DecodeString(parts[0])
	ciphertext, _ := base64.StdEncoding.DecodeString(parts[1])
	x, err := ecdh.X25519().NewPrivateKey(private[:32])
	if err != nil {
		t.Fatal(err)
	}
	public, err := ecdh.X25519().NewPublicKey(ephemeral)
	if err != nil {
		t.Fatal(err)
	}
	xShared, err := x.ECDH(public)
	if err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.NewDecapsulationKey1024(private[32:])
	if err != nil {
		t.Fatal(err)
	}
	kemShared, err := kem.Decapsulate(ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	key, err := escrowKey(xShared, kemShared)
	if err != nil {
		t.Fatal(err)
	}
	clear, err := secret.Unwrap(key, parts[2])
	if err != nil {
		t.Fatal(err)
	}
	return string(clear)
}

func TestEscrow(t *testing.T) {
	v := load(t)
	if got := unescrow(t, v.RecoveryPrivateHex, v.Escrowed); got != "escrowed by node" {
		t.Errorf("Node's escrow opens as %q", got)
	}
	sealed, err := escrow(v.RecoveryPublic, []byte("escrowed by go"))
	if err != nil || unescrow(t, v.RecoveryPrivateHex, sealed) != "escrowed by go" {
		t.Errorf("Go's escrow: %v", err)
	}
	if path := os.Getenv("ESCROW_OUT"); path != "" { // to open it with make.mjs
		_ = os.WriteFile(path, []byte(sealed), 0o600)
	}
	for _, public := range []string{"", "?", "AAAA", base64.StdEncoding.EncodeToString(make([]byte, 32+mlkem.EncapsulationKeySize1024-1))} {
		if _, err := escrow(public, []byte("x")); err == nil {
			t.Errorf("sealed under %q", public)
		}
	}
}

func TestNewKeysAreEscrowed(t *testing.T) {
	i := newInstall(t)
	i.add("recovery-public", "recovery-public", i.RecoveryPublic, recoveryRef, "escrow")
	i.beat(i.process())
	k := i.process()
	i.refresh(k)
	for kid, key := range k.held {
		var sealed string
		err := i.db.QueryRow(context.Background(), `SELECT wrapped FROM encryption_keys WHERE kid = $1 AND purpose = 'recovery' AND kek_ref = 'recovery:v1' AND state = 'escrow'`, "rec-"+kid).Scan(&sealed)
		if err != nil {
			t.Fatalf("%s: %v", kid, err)
		}
		if unescrow(t, i.RecoveryPrivateHex, sealed) != string(key.clear) {
			t.Errorf("the copy of %s is another key", kid)
		}
	}
	if len(k.held) != 2 {
		t.Errorf("%d keys", len(k.held))
	}
}

func TestNewNeedsAppSecret(t *testing.T) {
	if _, err := New(nil, slog.New(slog.DiscardHandler), func(string) string { return "" }); err == nil || !strings.Contains(err.Error(), "APP_SECRET is missing") {
		t.Errorf("got %v", err)
	}
}

// A process that holds the lock and hangs must not stop the beat, or Node
// would soon count this process as gone.
func TestStuckLock(t *testing.T) {
	i := newInstall(t)
	k := i.process()
	i.refresh(k)
	tx, err := i.db.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(context.Background(), `SELECT pg_advisory_xact_lock(hashtext('pxc-keyring'))`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := k.beat(ctx); err == nil || ctx.Err() != nil {
		t.Errorf("waited for the lock: %v", err)
	}
	if k.Err() != nil {
		t.Errorf("the keys are unavailable: %v", k.Err())
	}
}

func done[T any](context.Context, pgx.Tx, T) error { return nil }

func created(context.Context, pgx.Tx) error { return nil }

func TestRotate(t *testing.T) {
	i := newInstall(t)
	i.addKeys()
	k := i.process()
	failed := errors.New("no audit row")
	if _, err := k.Rotate(t.Context(), "u", func(context.Context, pgx.Tx, string) error { return failed }); !errors.Is(err, failed) || i.count("encryption_keys") != 2 {
		t.Errorf("without an audit row: %v", err)
	}
	kid, err := k.Rotate(t.Context(), "u", done[string])
	if err != nil || i.count(`encryption_keys WHERE purpose = 'dek' AND state = 'pending' AND created_by = 'u' AND kid = '`+kid+`'`) != 1 {
		t.Fatalf("%s: %v", kid, err)
	}
	if _, err := k.Rotate(t.Context(), "u", done[string]); !errors.Is(err, ErrRotating) {
		t.Errorf("a second one: %v", err)
	}
}

func TestRecover(t *testing.T) {
	i := newInstall(t)
	i.addKeys()
	k := i.process()
	i.refresh(k)
	if _, err := k.Recover(t.Context(), strings.Repeat("A", 154), "", done[Recovery]); !errors.Is(err, ErrBadRecoveryKey) {
		t.Errorf("without a recovery key: %v", err)
	}
	old, err := k.CreateRecoveryKey(t.Context(), "u", false, created)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.CreateRecoveryKey(t.Context(), "u", false, created); !errors.Is(err, ErrRecoveryKeyExists) {
		t.Errorf("a second one: %v", err)
	}
	key, err := k.CreateRecoveryKey(t.Context(), "u", true, created)
	if err != nil {
		t.Fatal(err)
	}

	// The keys are lost, and a new process starts.
	i.exec(`UPDATE encryption_keys SET wrapped = $1 WHERE purpose IN ('dek', 'pepper')`, unopenable)
	k = i.process()
	if k.Refresh(t.Context()) == nil {
		t.Fatal("the keys are not lost")
	}
	for _, wrong := range []string{"", old, key[:len(key)-6], strings.Replace(key, key[:4], "AAAA", 1)} {
		if _, err := k.Recover(t.Context(), wrong, "", done[Recovery]); !errors.Is(err, ErrBadRecoveryKey) {
			t.Errorf("a wrong key: %v", err)
		}
	}
	got, err := k.Recover(t.Context(), " "+strings.ToLower(strings.ReplaceAll(key, "-", " ")), "", done[Recovery])
	if err != nil || got != (Recovery{Moved: 2, To: i.AppsecretKekRef}) || k.Err() != nil {
		t.Fatalf("%+v, %v, %v", got, err, k.Err())
	}
	i.opens(k, i.V2Ciphertext)
}

// Node's private half opens Node's copy here, and the test for escrow shows the
// other direction.
func TestRecoveryKeyOfNode(t *testing.T) {
	v := load(t)
	private, err := hex.DecodeString(v.RecoveryPrivateHex)
	if err != nil {
		t.Fatal(err)
	}
	private, err = parseRecoveryKey(showRecoveryKey(private))
	if err != nil {
		t.Fatal(err)
	}
	if clear, err := openEscrow(private, v.Escrowed); err != nil || string(clear) != "escrowed by node" {
		t.Errorf("got %q, %v", clear, err)
	}
	for _, sealed := range []string{"", "a.b.c", v.Escrowed[1:], v.Escrowed[:len(v.Escrowed)-8]} {
		if _, err := openEscrow(private, sealed); err == nil {
			t.Errorf("opened %.10q", sealed)
		}
	}
}

func TestSetKEK(t *testing.T) {
	i := newInstall(t)
	i.addKeys()
	k := i.process()
	vault, _, _ := fakeVault(t)
	input := func(more ...string) map[string]any {
		out := map[string]any{"PROXCENTER_KEK_VAULT_SECRET_ID": "secret-1", "PROXCENTER_KEK_VAULT_SECRET_ID_FILE": "/etc/passwd"}
		for name, value := range vault {
			if name != "PROXCENTER_KEK_VAULT_SECRET_ID_FILE" {
				out[name] = value
			}
		}
		for n := 0; n < len(more); n += 2 {
			out[more[n]] = more[n+1]
		}
		return out
	}
	set := func(kind string, input map[string]any) (Change, error) {
		return k.SetKEK(t.Context(), kind, input, "u", done[Change])
	}
	if _, err := set("vault", input()); !errors.Is(err, ErrNoRecoveryKey) {
		t.Errorf("without a recovery key: %v", err)
	}
	if _, err := k.CreateRecoveryKey(t.Context(), "u", false, created); err != nil {
		t.Fatal(err)
	}
	const ref = "vault:transit/pxc-kek"
	if got, err := set("vault", input()); err != nil || got != (Change{i.AppsecretKekRef, ref, "settings"}) {
		t.Fatalf("%+v, %v", got, err)
	}
	if _, err := set(Configured, nil); !errors.Is(err, ErrChanging) {
		t.Errorf("while the keys move: %v", err)
	}

	// Node has moved the keys.
	for _, row := range []struct{ kid, clear string }{{i.Kid, string(k.held[i.Kid].clear)}, {"pepper", string(k.held["pepper"].clear)}} {
		wrapped, err := k.kek.current.wrap(t.Context(), []byte(row.clear))
		if err != nil {
			t.Fatal(err)
		}
		i.exec(`UPDATE encryption_keys SET wrapped = $2, kek_ref = $3 WHERE kid = $1`, row.kid, wrapped, ref)
	}
	// The credential may stay out, and then the stored one is used.
	if got, err := set("vault", input("PROXCENTER_KEK_VAULT_SECRET_ID", "", "PROXCENTER_KEK_VAULT_NAMESPACE", "a")); err != nil || got.To != ref {
		t.Errorf("the same service: %+v, %v", got, err)
	}
	s, err := k.Status(t.Context())
	if err != nil || s.Form == nil || s.Form.Fields["PROXCENTER_KEK_VAULT_NAMESPACE"] != "a" || !slices.Equal(s.Form.Secrets, []string{"PROXCENTER_KEK_VAULT_SECRET_ID"}) || s.Change != nil {
		t.Errorf("%+v, %v", s, err)
	}
	if raw, _ := json.Marshal(s); strings.Contains(string(raw), "secret-1") {
		t.Error("the state has the credential")
	}
	if got, err := set(Configured, nil); err != nil || got != (Change{ref, i.AppsecretKekRef, "config"}) {
		t.Errorf("back to the configuration: %+v, %v", got, err)
	}
	// The keys are still under Vault, and this process can use both.
	i.refresh(k)
	i.opens(k, i.V2Ciphertext)
	if !slices.Equal(k.kek.refs(), []string{i.AppsecretKekRef, ref}) {
		t.Errorf("can use %v", k.kek.refs())
	}
	if s, err = k.Status(t.Context()); err != nil || s.Change == nil || s.Change.Pending != 2 {
		t.Errorf("%+v, %v", s, err)
	}
}

// The stored credential goes to no other address, and another Vault with a key of
// the same name cannot take the place of the one that wrapped the keys.
func TestSetKEKElsewhere(t *testing.T) {
	i := newInstall(t)
	i.addKeys()
	k := i.process()
	if _, err := k.CreateRecoveryKey(t.Context(), "u", false, created); err != nil {
		t.Fatal(err)
	}
	vault, _, _ := fakeVault(t)
	other, seen, _ := fakeVault(t)
	set := func(address, credential string) error {
		_, err := k.SetKEK(t.Context(), "vault", map[string]any{"PROXCENTER_KEK_VAULT_ADDR": address, "PROXCENTER_KEK_VAULT_KEY": "pxc-kek", "PROXCENTER_KEK_VAULT_ROLE_ID": "role-1", "PROXCENTER_KEK_VAULT_SECRET_ID": credential}, "u", done[Change])
		return err
	}
	if err := set(vault["PROXCENTER_KEK_VAULT_ADDR"], "secret-1"); err != nil {
		t.Fatal(err)
	}
	// The keys have moved, and are wrapped by the first one.
	i.exec(`UPDATE encryption_keys SET wrapped = 'vault:v1:wrapped-by-the-first', kek_ref = 'vault:transit/pxc-kek' WHERE purpose IN ('dek', 'pepper')`)
	var refused *SettingsError
	if err := set(other["PROXCENTER_KEK_VAULT_ADDR"], ""); !errors.As(err, &refused) || len(*seen) != 0 {
		t.Errorf("the stored credential for another address: %v, %d calls", err, len(*seen))
	}
	var failed *TestError
	if err := set(other["PROXCENTER_KEK_VAULT_ADDR"], "secret-1"); !errors.As(err, &failed) {
		t.Errorf("another key of the same name: %v", err)
	}
	// It opens the data key, and another text comes out of the pepper.
	wrap := func(clear []byte) string { return "vault:v1:" + reversed(base64.StdEncoding.EncodeToString(clear)) }
	i.exec(`UPDATE encryption_keys SET wrapped = $1 WHERE kid = $2`, wrap(k.held[i.Kid].clear), i.Kid)
	i.exec(`UPDATE encryption_keys SET wrapped = $1 WHERE kid = 'pepper'`, wrap([]byte("another")))
	if err := set(other["PROXCENTER_KEK_VAULT_ADDR"], "secret-1"); !errors.As(err, &failed) {
		t.Errorf("one key does not open: %v", err)
	}
	i.exec(`UPDATE encryption_keys SET wrapped = $1 WHERE kid = 'pepper'`, wrap(k.held["pepper"].clear))
	if err := set(other["PROXCENTER_KEK_VAULT_ADDR"], "secret-1"); err != nil {
		t.Errorf("the same keys at another address: %v", err)
	}
}

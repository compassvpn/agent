package run

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/compassvpn/agent/front"
	"github.com/compassvpn/agent/tester"
)

func TestLines(t *testing.T) {
	var out bytes.Buffer
	l := &lines{prefix: "tool=x ", w: &out}
	l.Write([]byte("a\nb"))
	l.Write([]byte("c\n\nd"))
	l.flush()
	l.flush()
	if want := "tool=x a\ntool=x bc\ntool=x \ntool=x d\n"; out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
}

func TestOutcome(t *testing.T) {
	r := func(name string, delay int) tester.Result { return tester.Result{Name: name, Delay: delay} }
	for _, c := range []struct {
		results []tester.Result
		want    string
	}{
		{nil, "Link tests gave no results []"},
		{[]tester.Result{r("a", 120), r("b", 80)}, "All configs passing [passed 2/2]"},
		{[]tester.Result{r("a", 120), r("b", -1), r("c", -1)}, "Some configs failing [passed 1/3 failed b,c]"},
		{[]tester.Result{r("a", -1), r("b", -1)}, "All configs failing [passed 0/2 failed a,b]"},
	} {
		if _, msg, kv := outcome(c.results); fmt.Sprintf("%s %v", msg, kv) != c.want {
			t.Errorf("got %s %v, want %s", msg, kv, c.want)
		}
	}
}

func TestLast(t *testing.T) {
	// The push loop's keys: the first success, a repeat, one warning per new
	// error, the recovery, and the same error again after it.
	keys := []string{"pushed", "pushed", "503", "503", "timeout", "pushed", "pushed", "503"}
	want := []bool{true, false, true, false, true, true, false, true}
	var seen last
	var got []bool
	for _, k := range keys {
		got = append(got, seen.changed(k))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestRotate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xray_access.log")
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	os.WriteFile(path, []byte("short\n"), 0600)
	if err := rotate(path, 100, 2, now); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "short\n" {
		t.Fatalf("a small log changed: %q", b)
	}

	for i := range 3 {
		os.WriteFile(path, []byte(fmt.Sprintf("line %d, long enough to rotate\n", i)), 0600)
		if err := rotate(path, 10, 2, now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(path); err != nil || fi.Size() != 0 {
			t.Fatalf("rotation %d left the log at %v, %v", i, fi, err)
		}
	}
	old, _ := filepath.Glob(path + "-*.gz")
	want := []string{
		fmt.Sprintf("%s-20261130-%d.gz", path, now.Unix()+1),
		fmt.Sprintf("%s-20261130-%d.gz", path, now.Unix()+2),
	}
	if !slices.Equal(old, want) {
		t.Fatalf("kept %v, want %v", old, want)
	}
	f, err := os.Open(want[1])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(zr); string(b) != "line 2, long enough to rotate\n" {
		t.Fatalf("newest copy holds %q", b)
	}
}

func TestCertFiles(t *testing.T) {
	storage, domain := t.TempDir(), "n-1-direct.example.com"
	crt, key := front.CertFiles(storage, domain)
	// put stores a self-signed cert that expires at notAfter, like Caddy does.
	put := func(crt, key string, notAfter time.Time) {
		priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: notAfter.Add(-90 * 24 * time.Hour), NotAfter: notAfter}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatal(err)
		}
		os.MkdirAll(filepath.Dir(crt), 0700)
		os.WriteFile(key, []byte("key"), 0600)
		os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
	}
	expect := func(ok bool, what string) {
		t.Helper()
		if c, k, got := certFiles(storage, domain); c != crt || k != key || got != ok {
			t.Fatalf("got %q %q %v, want %s", c, k, got, what)
		}
	}

	expect(false, "no cert in empty storage")
	put(crt, key, time.Now().Add(-time.Hour))
	expect(false, "no cert, it's expired")
	put(crt, key, time.Now().Add(90*24*time.Hour))
	expect(true, "the cert once it's renewed")
}

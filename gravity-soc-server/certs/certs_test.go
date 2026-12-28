package certs

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCreaUnaVezYSirve(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	uno, err := Load(Config{Dir: dir, Names: []string{"pi5.invalid", " 192.0.2.5 "}})
	if err != nil {
		t.Fatal(err)
	}
	dos, err := Load(Config{Dir: dir})
	if err != nil || Fingerprint(uno.Leaf) != Fingerprint(dos.Leaf) {
		t.Errorf("la huella cambia al reiniciar (error %v)", err)
	}
	for _, n := range []string{"localhost", "127.0.0.1", "pi5.invalid", "192.0.2.5"} {
		if err := uno.Leaf.VerifyHostname(n); err != nil {
			t.Error(err)
		}
	}
	if fi, err := os.Stat(filepath.Join(dir, "clave.pem")); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("permisos de la clave: %v, error %v", fi, err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{uno}}
	srv.StartTLS()
	defer srv.Close()
	c, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if Fingerprint(c.ConnectionState().PeerCertificates[0]) != Fingerprint(uno.Leaf) {
		t.Error("el servidor no presenta el certificado creado")
	}
}

func TestNoCambiaDeCertificadoASolas(t *testing.T) {
	for _, falta := range []string{"cert.pem", "clave.pem"} {
		dir := t.TempDir()
		if _, err := Load(Config{Dir: dir}); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, falta)); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(Config{Dir: dir}); err == nil {
			t.Errorf("sin %s deberia parar, no crear otro", falta)
		}
	}
	if _, err := Load(Config{Cert: "x"}); err == nil {
		t.Error("acepta un certificado sin su clave")
	}
}

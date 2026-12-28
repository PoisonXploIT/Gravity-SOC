// Package certs prepara el certificado TLS del servidor. Sin configurar nada
// crea uno propio, que los agentes reconocen por la huella de su clave publica.
package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Config dice de donde sale el certificado
type Config struct {
	Cert, Key string   // ficheros propios (de una CA o de "tailscale cert")
	Dir       string   // donde se guarda el que crea Gravity
	Names     []string // nombres e IP de mas para el que crea Gravity
}

// Load carga el certificado y, si no hay, lo crea
func Load(c Config) (tls.Certificate, error) {
	if (c.Cert == "") != (c.Key == "") {
		return tls.Certificate{}, errors.New("hay que indicar GRAVITY_TLS_CERT y GRAVITY_TLS_KEY, los dos")
	}
	if c.Cert != "" {
		return cargar(c.Cert, c.Key)
	}
	cert, key := filepath.Join(c.Dir, "cert.pem"), filepath.Join(c.Dir, "clave.pem")
	_, errCert := os.Stat(cert)
	_, errKey := os.Stat(key)
	switch {
	case errCert == nil && errKey == nil:
	case errors.Is(errCert, fs.ErrNotExist) && errors.Is(errKey, fs.ErrNotExist):
		if err := crear(c.Dir, cert, key, c.Names); err != nil {
			return tls.Certificate{}, fmt.Errorf("creando el certificado: %w", err)
		}
	default:
		// Crear otro cambiaria la huella y dejaria fuera a todos los agentes
		return tls.Certificate{}, fmt.Errorf("en %s falta cert.pem o clave.pem: recupera el que falta, o quita el otro para empezar de cero", c.Dir)
	}
	return cargar(cert, key)
}

func cargar(cert, key string) (tls.Certificate, error) {
	t, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return t, err
	}
	if t.Leaf == nil {
		t.Leaf, err = x509.ParseCertificate(t.Certificate[0])
	}
	return t, err
}

// Fingerprint es la huella SHA-256 de la clave publica del certificado
func Fingerprint(c *x509.Certificate) string {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(h[:])
}

func crear(dir, rutaCert, rutaKey string, nombres []string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serie, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	p := &x509.Certificate{
		SerialNumber:          serie,
		Subject:               pkix.Name{CommonName: "Gravity SOC " + host},
		NotBefore:             time.Now().Add(-24 * time.Hour), // una Pi sin reloj puede ir atrasada
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, n := range append([]string{"localhost", "127.0.0.1", "::1", host}, nombres...) {
		if n = strings.TrimSpace(n); n == "" {
			continue
		}
		if ip := net.ParseIP(n); ip != nil {
			p.IPAddresses = append(p.IPAddresses, ip)
		} else {
			p.DNSNames = append(p.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, p, p, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := escribir(rutaKey, "PRIVATE KEY", keyDER, 0o600); err != nil {
		return err
	}
	return escribir(rutaCert, "CERTIFICATE", der, 0o644)
}

func escribir(ruta, tipo string, der []byte, permisos os.FileMode) error {
	f, err := os.OpenFile(ruta, os.O_CREATE|os.O_EXCL|os.O_WRONLY, permisos)
	if err != nil {
		return err
	}
	return errors.Join(pem.Encode(f, &pem.Block{Type: tipo, Bytes: der}), f.Close())
}

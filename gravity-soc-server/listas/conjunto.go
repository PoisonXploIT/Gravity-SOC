// Package listas dice si un dominio es malicioso segun varias listas publicas,
// que se descargan y se mantienen al dia. Nunca se envia a nadie que dominios
// se consultan: la comprobacion se hace aqui.
package listas

import (
	"bufio"
	"bytes"
	"hash/maphash"
	"net/netip"
	"slices"
	"strings"
)

// conjunto guarda dominios como huellas de 64 bits ordenadas: 300.000 ocupan
// 2,4 MB en vez de unos 30. La semilla cambia en cada arranque, asi que nadie
// puede preparar un dominio que choque con otro.
type conjunto []uint64

var semilla = maphash.MakeSeed()

func huella(d string) uint64 { return maphash.String(semilla, d) }

func (c conjunto) tiene(d string) bool {
	_, si := slices.BinarySearch(c, huella(d))
	return si
}

// buscar mira el dominio y los que tiene por encima: si malo.com esta en la
// lista, a.b.malo.com tambien cuenta. Devuelve el que esta en la lista.
func (c conjunto) buscar(d string) string {
	for strings.Contains(d, ".") {
		if c.tiene(d) {
			return d
		}
		_, d, _ = strings.Cut(d, ".")
	}
	return ""
}

// leer entiende un dominio por linea, formato hosts ("0.0.0.0 malo.com"),
// comodin ("*.malo.com") y adblock ("||malo.com^").
func leer(datos []byte) conjunto {
	var c conjunto
	s := bufio.NewScanner(bytes.NewReader(datos))
	s.Buffer(make([]byte, 64<<10), 1<<20)
	for s.Scan() {
		if d := dominio(s.Text()); d != "" {
			c = append(c, huella(d))
		}
	}
	slices.Sort(c)
	return slices.Clip(slices.Compact(c))
}

func dominio(linea string) string {
	linea = strings.TrimSpace(linea)
	if linea == "" || strings.ContainsRune("#!;[", rune(linea[0])) || strings.HasPrefix(linea, "@@") {
		return ""
	}
	campos := strings.Fields(linea)
	d := campos[0]
	if len(campos) > 1 {
		if _, err := netip.ParseAddr(d); err == nil {
			d = campos[1]
		}
	}
	d = strings.TrimPrefix(strings.TrimPrefix(d, "||"), "*.")
	return Normalizar(strings.TrimSuffix(d, "^"))
}

// Normalizar deja un dominio en su forma canonica, o devuelve "" si no lo es.
// Un nombre sin punto ("com") no vale: marcaria medio internet.
func Normalizar(d string) string {
	d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
	if len(d) > 253 || !strings.Contains(d, ".") {
		return ""
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return ""
	}
	for _, e := range strings.Split(d, ".") {
		if e == "" || len(e) > 63 {
			return ""
		}
		for _, r := range e {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return ""
			}
		}
	}
	return d
}

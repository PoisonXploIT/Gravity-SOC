package servicio

import (
	"os"
	"sync"
)

// Registro es un fichero de registro con tamano limitado: al llenarse pasa a
// .1 y se empieza otro, asi que nunca ocupa mas del doble de Max.
type Registro struct {
	Ruta string
	Max  int64

	mu     sync.Mutex
	f      *os.File
	tamano int64
}

func (r *Registro) Write(b []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f != nil && r.tamano+int64(len(b)) > r.Max {
		r.f.Close()
		r.f = nil
		os.Rename(r.Ruta, r.Ruta+".1") // si falla, se sigue en el mismo
	}
	if r.f == nil {
		f, err := os.OpenFile(r.Ruta, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return 0, err
		}
		r.f, r.tamano = f, 0
		if i, err := f.Stat(); err == nil {
			r.tamano = i.Size()
		}
	}
	n, err := r.f.Write(b)
	r.tamano += int64(n)
	return n, err
}

// Close cierra el fichero
func (r *Registro) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	f := r.f
	r.f = nil
	return f.Close()
}

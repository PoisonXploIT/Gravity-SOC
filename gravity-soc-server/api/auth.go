package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"gravity-soc-server/db"
)

type claveContexto struct{}

// quien devuelve la clave con la que se ha autenticado la peticion
func quien(r *http.Request) db.Key {
	k, _ := r.Context().Value(claveContexto{}).(db.Key)
	return k
}

func esMaestra(clave string) bool {
	maestra := os.Getenv("GRAVITY_API_KEY")
	if maestra == "" {
		return false
	}
	a, b := sha256.Sum256([]byte(clave)), sha256.Sum256([]byte(maestra))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func identificar(clave string) (db.Key, error) {
	if clave == "" {
		return db.Key{}, db.ErrNoKey
	}
	if esMaestra(clave) {
		return db.Key{Name: "GRAVITY_API_KEY", Role: db.RoleMaster}, nil
	}
	return db.FindKey(clave)
}

// exige deja pasar solo a las claves del tipo indicado y a la maestra
func (f *fallos) exige(rol db.Role, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		k, err := identificar(r.Header.Get("X-API-Key"))
		// Quien ha entrado en la interfaz puede consultar lo mismo que un lector
		if errors.Is(err, db.ErrNoKey) && rol == db.RoleReader && r.Header.Get("X-API-Key") == "" {
			if u, errSesion := usuarioDeSesion(r); errSesion != nil {
				err = errSesion
			} else if u != "" {
				k, err = db.Key{Name: u, Role: db.RoleReader}, nil
			}
		}
		switch {
		case errors.Is(err, db.ErrNoKey):
			if f.apuntar(origen(r)) {
				responde(w, http.StatusTooManyRequests, `{"error":"too many failed attempts"}`)
				return
			}
			responde(w, http.StatusUnauthorized, `{"error":"invalid api key"}`)
		case err != nil:
			// No es culpa del agente: que lo reintente
			log.Printf("[API] No se pudo comprobar una clave: %v", err)
			responde(w, http.StatusServiceUnavailable, `{"error":"cannot check api key, retry"}`)
		case k.Role != rol && k.Role != db.RoleMaster:
			log.Printf("[API] La clave de %q (%s) no puede usar %s %s", k.Name, k.Role, r.Method, r.URL.Path)
			responde(w, http.StatusForbidden, `{"error":"this api key cannot do that"}`)
		default:
			h(w, r.WithContext(context.WithValue(r.Context(), claveContexto{}, k)))
		}
	}
}

func origen(r *http.Request) string {
	if ip, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return ip
	}
	return r.RemoteAddr
}

const (
	ventanaFallos = time.Minute
	maxFallos     = 20
	maxOrigenes   = 10000
)

// fallos cuenta los intentos con clave mala por direccion. Una clave buena
// pasa siempre, aunque desde la misma direccion haya otro equipo fallando.
type fallos struct {
	mu     sync.Mutex
	inicio time.Time
	cuenta map[string]int
	ahora  func() time.Time
}

// pasado dice si la direccion ya ha superado el limite, sin sumar nada
func (f *fallos) pasado(ip string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ahora().Sub(f.inicio) < ventanaFallos && f.cuenta[ip] >= maxFallos
}

// apuntar suma un fallo y dice si la direccion ha pasado el limite
func (f *fallos) apuntar(ip string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ahora := f.ahora(); ahora.Sub(f.inicio) >= ventanaFallos {
		f.inicio, f.cuenta = ahora, make(map[string]int)
	}
	if _, hay := f.cuenta[ip]; !hay && len(f.cuenta) >= maxOrigenes {
		return true
	}
	f.cuenta[ip]++
	switch f.cuenta[ip] {
	case 1:
		log.Printf("[API] Clave mala o ausente desde %s", ip)
	case maxFallos + 1:
		log.Printf("[API] ALERTA: mas de %d intentos con clave mala en un minuto desde %s", maxFallos, ip)
	}
	return f.cuenta[ip] > maxFallos
}

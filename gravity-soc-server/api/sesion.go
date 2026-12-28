package api

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"time"

	"gravity-soc-server/db"
)

const cookieSesion = "gravity_sesion"

// calculando limita cuantas contrasenas se comprueban a la vez: cada una
// ocupa un nucleo unas decimas de segundo, y en una Pi hay pocos.
var calculando = make(chan struct{}, 2)

var nombreUsuario = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func (s *servidor) cookie(valor string, dura time.Duration) *http.Cookie {
	return &http.Cookie{Name: cookieSesion, Value: valor, Path: "/", MaxAge: int(dura.Seconds()),
		HttpOnly: true, Secure: s.o.Secure, SameSite: http.SameSiteStrictMode}
}

func usuarioDeSesion(r *http.Request) (string, error) {
	c, err := r.Cookie(cookieSesion)
	if err != nil || c.Value == "" {
		return "", nil
	}
	return db.SessionUser(c.Value)
}

// conSesion deja pasar solo a quien ha entrado en la interfaz
func conSesion(h func(w http.ResponseWriter, r *http.Request, usuario string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, err := usuarioDeSesion(r)
		switch {
		case err != nil:
			falla(w, err)
		case u == "":
			responde(w, http.StatusUnauthorized, `{"error":"Inicia sesión para continuar."}`)
		case r.Method != http.MethodGet && !deLaInterfaz(r):
			responde(w, http.StatusForbidden, `{"error":"Petición no permitida."}`)
		default:
			h(w, r, u)
		}
	}
}

// deLaInterfaz comprueba una cabecera que otra web no puede poner sin permiso
// CORS, y aqui no se da ninguno. Se suma a SameSite=Strict.
func deLaInterfaz(r *http.Request) bool { return r.Header.Get("X-Gravity") == "1" }

func falla(w http.ResponseWriter, err error) {
	log.Printf("[UI] Error: %v", err)
	responde(w, http.StatusInternalServerError, `{"error":"El servidor no ha podido completar la operación. Mira su registro."}`)
}

func mensaje(w http.ResponseWriter, codigo int, texto string) {
	b, _ := json.Marshal(map[string]string{"error": texto})
	responde(w, codigo, string(b))
}

func enviaJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("[UI] Respuesta cortada: %v", err)
	}
}

func leeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(v); err != nil {
		mensaje(w, http.StatusBadRequest, "La petición no se entiende.")
		return false
	}
	return true
}

func comprobar(usuario, contrasena string) error {
	calculando <- struct{}{}
	defer func() { <-calculando }()
	return db.CheckPassword(usuario, contrasena)
}

func (s *servidor) entrar(w http.ResponseWriter, r *http.Request) {
	if !deLaInterfaz(r) {
		mensaje(w, http.StatusForbidden, "Petición no permitida.")
		return
	}
	var p struct{ Usuario, Contrasena string }
	if !leeJSON(w, r, &p) {
		return
	}
	ip := origen(r)
	if s.entradas.pasado(ip) {
		mensaje(w, http.StatusTooManyRequests, "Demasiados intentos. Espera un minuto y vuelve a probar.")
		return
	}
	err := db.ErrLogin
	if nombreUsuario.MatchString(p.Usuario) && len(p.Contrasena) <= 1024 {
		err = comprobar(p.Usuario, p.Contrasena)
	}
	if errors.Is(err, db.ErrLogin) {
		s.entradas.apuntar(ip)
		mensaje(w, http.StatusUnauthorized, "Usuario o contraseña incorrectos.")
		return
	}
	if err != nil {
		falla(w, err)
		return
	}
	s.abre(w, r, p.Usuario)
}

func (s *servidor) abre(w http.ResponseWriter, r *http.Request, usuario string) {
	t, err := db.StartSession(usuario)
	if err == nil {
		err = db.Audit(usuario, "entrar", origen(r))
	}
	if err != nil {
		falla(w, err)
		return
	}
	http.SetCookie(w, s.cookie(t, db.SessionTime))
	enviaJSON(w, map[string]string{"usuario": usuario})
}

func (s *servidor) salir(w http.ResponseWriter, r *http.Request, _ string) {
	if c, err := r.Cookie(cookieSesion); err == nil {
		if err := db.EndSession(c.Value); err != nil {
			falla(w, err)
			return
		}
	}
	http.SetCookie(w, s.cookie("", -time.Second))
	w.WriteHeader(http.StatusNoContent)
}

func (s *servidor) cambiaContrasena(w http.ResponseWriter, r *http.Request, usuario string) {
	var p struct{ Actual, Nueva string }
	if !leeJSON(w, r, &p) {
		return
	}
	ip := origen(r)
	if s.entradas.pasado(ip) {
		mensaje(w, http.StatusTooManyRequests, "Demasiados intentos. Espera un minuto y vuelve a probar.")
		return
	}
	if err := comprobar(usuario, p.Actual); errors.Is(err, db.ErrLogin) {
		s.entradas.apuntar(ip)
		mensaje(w, http.StatusForbidden, "La contraseña actual no es correcta.")
		return
	} else if err != nil {
		falla(w, err)
		return
	}
	if err := db.SetPassword(usuario, p.Nueva); err != nil {
		mensaje(w, http.StatusBadRequest, "La contraseña nueva necesita al menos 12 caracteres.")
		return
	}
	if err := db.Audit(usuario, "cambiar contraseña", ""); err != nil {
		log.Printf("[UI] No se pudo guardar en la auditoria: %v", err)
	}
	s.abre(w, r, usuario) // las demas sesiones quedan cerradas; esta sigue
}

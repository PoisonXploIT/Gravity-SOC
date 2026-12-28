package db

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"
)

const (
	iteraciones   = 600_000 // recomendacion de OWASP para PBKDF2-SHA256
	minContrasena = 12
	// SessionTime es lo que dura una sesion abierta
	SessionTime = 12 * time.Hour
)

// ErrLogin indica usuario o contrasena incorrectos, sin decir cual
var ErrLogin = errors.New("usuario o contraseña incorrectos")

func aleatorio(n int) string {
	b := make([]byte, n)
	rand.Read(b) // nunca falla: Go aborta si el sistema no da azar
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashContrasena(contrasena string) (string, error) {
	sal := aleatorio(16)
	h, err := pbkdf2.Key(sha256.New, contrasena, []byte(sal), iteraciones, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", iteraciones, sal, base64.RawURLEncoding.EncodeToString(h)), err
}

// CreateUser da de alta un usuario con una contrasena al azar y la devuelve
func CreateUser(nombre string) (string, error) {
	if !nombreValido.MatchString(nombre) {
		return "", fmt.Errorf("nombre no valido %q: usa letras sin acento, numeros, punto, guion o _", nombre)
	}
	return guardarUsuario(nombre, `INSERT INTO users (password, created_at, name) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`,
		fmt.Errorf("el usuario %q ya existe", nombre), fecha(time.Now()), nombre)
}

// ResetUser pone una contrasena nueva al azar y cierra sus sesiones
func ResetUser(nombre string) (string, error) {
	c, err := guardarUsuario(nombre, `UPDATE users SET password = ? WHERE name = ?`,
		fmt.Errorf("el usuario %q no existe", nombre), nombre)
	if err != nil {
		return "", err
	}
	return c, EndSessions(nombre)
}

func guardarUsuario(nombre, consulta string, siNinguno error, args ...any) (string, error) {
	c := aleatorio(15)
	h, err := hashContrasena(c)
	if err != nil {
		return "", err
	}
	r, err := DB.Exec(consulta, append([]any{h}, args...)...)
	if err != nil {
		return "", err
	}
	if n, err := r.RowsAffected(); err != nil {
		return "", err
	} else if n == 0 {
		return "", siNinguno
	}
	return c, nil
}

// CheckPassword comprueba una contrasena. Con un usuario que no existe tarda
// lo mismo, para no revelar que nombres hay.
func CheckPassword(nombre, contrasena string) error {
	var guardada string
	err := DB.QueryRow(`SELECT password FROM users WHERE name = ?`, nombre).Scan(&guardada)
	existe := err == nil
	if errors.Is(err, sql.ErrNoRows) {
		guardada = fmt.Sprintf("pbkdf2-sha256$%d$sal$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", iteraciones)
	} else if err != nil {
		return err
	}
	var n int
	var resto string
	if _, err := fmt.Sscanf(guardada, "pbkdf2-sha256$%d$%s", &n, &resto); err != nil {
		return err
	}
	i := len(resto) - 43 // la sal y, tras un $, 32 bytes en base64
	if i < 1 {
		return errors.New("contraseña guardada con un formato desconocido")
	}
	h, err := pbkdf2.Key(sha256.New, contrasena, []byte(resto[:i-1]), n, 32)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(h)), []byte(resto[i:])) != 1 || !existe {
		return ErrLogin
	}
	return nil
}

// SetPassword cambia la contrasena y cierra todas las sesiones del usuario
func SetPassword(nombre, nueva string) error {
	if utf8.RuneCountInString(nueva) < minContrasena || len(nueva) > 1024 {
		return fmt.Errorf("la contraseña necesita al menos %d caracteres", minContrasena)
	}
	h, err := hashContrasena(nueva)
	if err != nil {
		return err
	}
	if _, err := DB.Exec(`UPDATE users SET password = ? WHERE name = ?`, h, nombre); err != nil {
		return err
	}
	return EndSessions(nombre)
}

// DeleteUser borra un usuario y sus sesiones
func DeleteUser(nombre string) error {
	r, err := DB.Exec(`DELETE FROM users WHERE name = ?`, nombre)
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, fmt.Errorf("el usuario %q no existe", nombre))
	}
	return EndSessions(nombre)
}

// ListUsers devuelve los nombres de los usuarios
func ListUsers() ([]string, error) {
	rows, err := DB.Query(`SELECT name FROM users ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var l []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		l = append(l, n)
	}
	return l, rows.Err()
}

// StartSession abre una sesion y devuelve su testigo, que no se guarda
func StartSession(usuario string) (string, error) {
	t := aleatorio(32)
	_, err := DB.Exec(`INSERT INTO sessions (hash, user, expires_at) VALUES (?, ?, ?)`, hashClave(t), usuario, fecha(time.Now().Add(SessionTime)))
	return t, err
}

// SessionUser devuelve de quien es una sesion, o "" si no vale
func SessionUser(testigo string) (string, error) {
	var u string
	err := DB.QueryRow(`SELECT user FROM sessions WHERE hash = ? AND expires_at > ?`, hashClave(testigo), fecha(time.Now())).Scan(&u)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return u, err
}

// EndSession cierra una sesion
func EndSession(testigo string) error {
	_, err := DB.Exec(`DELETE FROM sessions WHERE hash = ?`, hashClave(testigo))
	return err
}

// EndSessions cierra todas las sesiones de un usuario
func EndSessions(usuario string) error {
	_, err := DB.Exec(`DELETE FROM sessions WHERE user = ?`, usuario)
	return err
}

// Audit deja constancia de quien hizo que
func Audit(usuario, accion, detalle string) error {
	_, err := DB.Exec(`INSERT INTO audit (timestamp, user, action, detail) VALUES (?, ?, ?, ?)`, fecha(time.Now()), usuario, accion, detalle)
	return err
}

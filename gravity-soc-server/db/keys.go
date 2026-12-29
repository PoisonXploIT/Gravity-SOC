package db

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// Role es lo que puede hacer una clave
type Role string

const (
	RoleAgent  Role = "agente"  // solo enviar eventos, y solo en su nombre
	RoleReader Role = "lectura" // solo consultar
	RoleNotify Role = "avisos"  // solo saber si hay alertas sin revisar
	RoleMaster Role = "maestra" // GRAVITY_API_KEY: todo lo anterior
)

// Key es una clave dada de alta. La clave en si no se guarda.
type Key struct {
	ID        int64
	Name      string
	Role      Role
	CreatedAt string
	LastUsed  string
	RevokedAt string
}

// InvalidKey es un alta que no se puede hacer, explicada para quien la pide
type InvalidKey string

func (e InvalidKey) Error() string { return string(e) }

// ErrNoKey indica que la clave no existe o esta anulada
var ErrNoKey = errors.New("clave desconocida o anulada")

var nombreValido = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// hashClave usa SHA-256 sin sal: la clave son 256 bits al azar, asi que no se
// puede adivinar por diccionario como una contrasena.
func hashClave(clave string) string {
	h := sha256.Sum256([]byte(clave))
	return hex.EncodeToString(h[:])
}

// CreateKey da de alta una clave y la devuelve. Es la unica vez que se ve.
func CreateKey(nombre string, rol Role) (string, error) {
	if !nombreValido.MatchString(nombre) {
		return "", InvalidKey("Ese nombre no vale: usa letras sin acento, números, punto, guion o _, sin espacios y 64 como mucho.")
	}
	if rol != RoleAgent && rol != RoleReader && rol != RoleNotify {
		return "", InvalidKey("El tipo de clave tiene que ser agente, lectura o avisos.")
	}
	var n int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM api_keys WHERE name = ? AND revoked_at = ''`, nombre).Scan(&n); err != nil {
		return "", err
	}
	if n > 0 {
		return "", InvalidKey("Ya hay una clave activa con ese nombre. Anúlala antes o usa otro.")
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	clave := "gsoc_" + base64.RawURLEncoding.EncodeToString(b)
	_, err := DB.Exec(`INSERT INTO api_keys (name, role, hash, created_at) VALUES (?, ?, ?, ?)`,
		nombre, rol, hashClave(clave), fecha(time.Now()))
	if err != nil {
		return "", err
	}
	return clave, nil
}

// RevokeKey anula la clave activa de un nombre
func RevokeKey(nombre string) error {
	r, err := DB.Exec(`UPDATE api_keys SET revoked_at = ? WHERE name = ? AND revoked_at = ''`, fecha(time.Now()), nombre)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err == nil && n == 0 {
		return fmt.Errorf("no hay ninguna clave activa para %q", nombre)
	}
	return err
}

// FindKey busca una clave activa. Se consulta en cada peticion para que
// anularla tenga efecto al momento.
func FindKey(clave string) (Key, error) {
	var k Key
	err := DB.QueryRow(`SELECT id, name, role, created_at, last_used FROM api_keys WHERE hash = ? AND revoked_at = ''`,
		hashClave(clave)).Scan(&k.ID, &k.Name, &k.Role, &k.CreatedAt, &k.LastUsed)
	if errors.Is(err, sql.ErrNoRows) {
		return Key{}, ErrNoKey
	}
	if err != nil {
		return Key{}, err
	}
	// Apuntar el uso como mucho una vez por minuto
	ahora := time.Now()
	if k.LastUsed < fecha(ahora.Add(-time.Minute)) {
		if _, err := DB.Exec(`UPDATE api_keys SET last_used = ? WHERE id = ?`, fecha(ahora), k.ID); err != nil {
			return Key{}, err
		}
	}
	return k, nil
}

// ListKeys devuelve todas las claves, tambien las anuladas
func ListKeys() ([]Key, error) {
	rows, err := DB.Query(`SELECT id, name, role, created_at, last_used, revoked_at FROM api_keys ORDER BY revoked_at <> '', name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var lista []Key
	for rows.Next() {
		var k Key
		if err := rows.Scan(&k.ID, &k.Name, &k.Role, &k.CreatedAt, &k.LastUsed, &k.RevokedAt); err != nil {
			return nil, err
		}
		lista = append(lista, k)
	}
	return lista, rows.Err()
}

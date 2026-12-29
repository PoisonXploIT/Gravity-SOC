package db

import (
	"database/sql"
	"fmt"
)

// migraciones se aplican en orden, una sola vez. PRAGMA user_version guarda
// cuantas se han aplicado. Nunca se edita una ya publicada: se anade otra.
var migraciones = []string{
	// 1: esquema de la version 2.0
	`CREATE TABLE IF NOT EXISTS events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME,
		agent_id TEXT,
		os TEXT,
		event_type TEXT,
		severity TEXT,
		source_ip TEXT,
		destination_ip TEXT,
		domain TEXT,
		process_name TEXT,
		process_guid TEXT,
		raw_message TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_domain ON events(domain);
	CREATE INDEX IF NOT EXISTS idx_time ON events(timestamp);
	CREATE INDEX IF NOT EXISTS idx_agent ON events(agent_id);
	CREATE TABLE IF NOT EXISTS correlations (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME,
		domain TEXT,
		endpoint_host TEXT,
		endpoint_ip TEXT,
		process_name TEXT,
		process_guid TEXT,
		agent_id TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_corr_domain ON correlations(domain);
	CREATE INDEX IF NOT EXISTS idx_corr_time ON correlations(timestamp);`,

	// 2: campos que se perdian, amenazas agrupadas y sensores conocidos
	`ALTER TABLE events ADD COLUMN source_host TEXT NOT NULL DEFAULT '';
	ALTER TABLE events ADD COLUMN source_user TEXT NOT NULL DEFAULT '';
	ALTER TABLE events ADD COLUMN destination_port INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE events ADD COLUMN process_id INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE events ADD COLUMN command_line TEXT NOT NULL DEFAULT '';
	ALTER TABLE events ADD COLUMN hash_sha256 TEXT NOT NULL DEFAULT '';
	ALTER TABLE events ADD COLUMN parent_image TEXT NOT NULL DEFAULT '';
	ALTER TABLE events ADD COLUMN dns_query_type TEXT NOT NULL DEFAULT '';
	ALTER TABLE events ADD COLUMN sysmon_event_id INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE correlations ADD COLUMN last_seen TEXT NOT NULL DEFAULT '';
	ALTER TABLE correlations ADD COLUMN hits INTEGER NOT NULL DEFAULT 1;
	UPDATE correlations SET last_seen = strftime('%Y-%m-%dT%H:%M:%SZ', timestamp) WHERE timestamp IS NOT NULL;
	CREATE INDEX idx_corr_last ON correlations(last_seen);
	CREATE TABLE agents (
		agent_id TEXT PRIMARY KEY,
		os TEXT NOT NULL,
		hostname TEXT NOT NULL,
		first_seen TEXT NOT NULL,
		last_seen TEXT NOT NULL
	);`,

	// 3: una clave por agente o lector. Solo se guarda su SHA-256.
	`CREATE TABLE api_keys (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		role TEXT NOT NULL CHECK (role IN ('agente', 'lectura')),
		hash TEXT NOT NULL UNIQUE,
		created_at TEXT NOT NULL,
		last_used TEXT NOT NULL DEFAULT '',
		revoked_at TEXT NOT NULL DEFAULT ''
	);
	CREATE UNIQUE INDEX idx_key_activa ON api_keys(name) WHERE revoked_at = '';`,

	// 4: interfaz web. agent_signal apunta en que tramos de 10 minutos hubo
	// senal de cada sensor, para poder ver los huecos.
	`ALTER TABLE correlations ADD COLUMN status TEXT NOT NULL DEFAULT 'nueva';
	CREATE INDEX idx_corr_status ON correlations(status, last_seen);
	CREATE INDEX idx_event_process ON events(process_guid);
	CREATE TABLE alert_notes (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		alert_id INTEGER NOT NULL,
		timestamp TEXT NOT NULL,
		user TEXT NOT NULL,
		status TEXT NOT NULL,
		note TEXT NOT NULL
	);
	CREATE INDEX idx_note_alert ON alert_notes(alert_id);
	CREATE TABLE agent_signal (
		agent_id TEXT NOT NULL,
		slot INTEGER NOT NULL,
		PRIMARY KEY (agent_id, slot)
	) WITHOUT ROWID;
	CREATE TABLE users (
		name TEXT PRIMARY KEY,
		password TEXT NOT NULL,
		created_at TEXT NOT NULL
	);
	CREATE TABLE sessions (
		hash TEXT PRIMARY KEY,
		user TEXT NOT NULL,
		expires_at TEXT NOT NULL
	);
	CREATE TABLE audit (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp TEXT NOT NULL,
		user TEXT NOT NULL,
		action TEXT NOT NULL,
		detail TEXT NOT NULL
	);`,

	// 5: deteccion con listas. sources dice por que salto la alerta; past, si
	// se encontro al revisar eventos anteriores.
	`ALTER TABLE correlations ADD COLUMN sources TEXT NOT NULL DEFAULT '[]';
	ALTER TABLE correlations ADD COLUMN past INTEGER NOT NULL DEFAULT 0;
	CREATE TABLE domains (
		domain TEXT PRIMARY KEY,
		kind TEXT NOT NULL CHECK (kind IN ('permitido', 'vigilado')),
		note TEXT NOT NULL,
		user TEXT NOT NULL,
		created_at TEXT NOT NULL
	);`,

	// 6: ocupar poco. hits y last_seen cuentan los eventos identicos; keep
	// aparta las pruebas de una alerta; process_refs dice en que linea quedo
	// cada proceso agrupado; activity y activity_slots guardan los recuentos,
	// que siguen sirviendo cuando se borra el detalle. El dia de lo anterior a
	// esta version se toma en UTC.
	`ALTER TABLE events ADD COLUMN hits INTEGER NOT NULL DEFAULT 1;
	ALTER TABLE events ADD COLUMN last_seen TEXT NOT NULL DEFAULT '';
	ALTER TABLE events ADD COLUMN keep INTEGER NOT NULL DEFAULT 0;
	DROP INDEX idx_agent;
	DROP INDEX idx_domain;
	DROP INDEX idx_event_process;
	CREATE INDEX idx_domain ON events(domain) WHERE domain <> '';
	CREATE INDEX idx_event_process ON events(process_guid) WHERE process_guid <> '';
	CREATE TABLE process_refs (
		process BLOB NOT NULL,
		event_id INTEGER NOT NULL,
		process_id INTEGER NOT NULL,
		seen INTEGER NOT NULL,
		PRIMARY KEY (process, event_id)
	) WITHOUT ROWID;
	CREATE TABLE activity (
		day TEXT NOT NULL,
		agent_id TEXT NOT NULL,
		event_type TEXT NOT NULL,
		process_name TEXT NOT NULL,
		total INTEGER NOT NULL,
		severe INTEGER NOT NULL,
		PRIMARY KEY (day, agent_id, event_type, process_name)
	) WITHOUT ROWID;
	CREATE TABLE activity_slots (
		agent_id TEXT NOT NULL,
		slot INTEGER NOT NULL,
		total INTEGER NOT NULL,
		PRIMARY KEY (agent_id, slot)
	) WITHOUT ROWID;
	INSERT INTO activity SELECT substr(timestamp, 1, 10), COALESCE(agent_id, ''), COALESCE(event_type, ''), COALESCE(process_name, ''),
		COUNT(*), COALESCE(SUM(severity IN ('high', 'critical')), 0) FROM events WHERE timestamp IS NOT NULL GROUP BY 1, 2, 3, 4;
	INSERT INTO activity_slots SELECT COALESCE(agent_id, ''), strftime('%s', substr(timestamp, 1, 20)) / 600, COUNT(*) FROM events
		WHERE strftime('%s', substr(timestamp, 1, 20)) IS NOT NULL GROUP BY 1, 2;`,

	// 7: alertas por lo que hacen los programas. detail guarda el caso entero,
	// para que se entienda aunque sus eventos ya no esten.
	`ALTER TABLE correlations ADD COLUMN kind TEXT NOT NULL DEFAULT 'dominio';
	ALTER TABLE correlations ADD COLUMN title TEXT NOT NULL DEFAULT '';
	ALTER TABLE correlations ADD COLUMN severity TEXT NOT NULL DEFAULT 'alta';
	ALTER TABLE correlations ADD COLUMN signature TEXT NOT NULL DEFAULT '';
	ALTER TABLE correlations ADD COLUMN detail TEXT NOT NULL DEFAULT '';
	CREATE INDEX idx_corr_signature ON correlations(signature) WHERE signature <> '';
	CREATE TABLE exceptions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		signature TEXT NOT NULL,
		rules TEXT NOT NULL,
		program TEXT NOT NULL,
		title TEXT NOT NULL,
		note TEXT NOT NULL,
		user TEXT NOT NULL,
		created_at TEXT NOT NULL
	);`,

	// 8: los agentes marcaban como grave todo un tipo de evento, aunque fuera
	// lo normal. Lo grave lo deciden las reglas, que crean alertas. Y claves
	// nuevas que solo sirven para los avisos.
	`CREATE TABLE api_keys_2 (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		role TEXT NOT NULL CHECK (role IN ('agente', 'lectura', 'avisos')),
		hash TEXT NOT NULL UNIQUE,
		created_at TEXT NOT NULL,
		last_used TEXT NOT NULL DEFAULT '',
		revoked_at TEXT NOT NULL DEFAULT ''
	);
	INSERT INTO api_keys_2 SELECT id, name, role, hash, created_at, last_used, revoked_at FROM api_keys;
	DROP TABLE api_keys;
	ALTER TABLE api_keys_2 RENAME TO api_keys;
	CREATE UNIQUE INDEX idx_key_activa ON api_keys(name) WHERE revoked_at = '';
	UPDATE events SET severity = 'medium' WHERE severity = 'high' AND event_type IN ('create_remote_thread', 'driver_load', 'process_access', 'process_tampering', 'wmi_persistence');
	UPDATE activity SET severe = 0 WHERE severe > 0 AND event_type IN ('create_remote_thread', 'driver_load', 'process_access', 'process_tampering', 'wmi_persistence');`,
}

// migrar lleva la base de datos a la ultima version sin perder datos. Cada
// paso va en una transaccion: o se aplica entero o no se aplica.
func migrar(d *sql.DB) error {
	var version int
	if err := d.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version > len(migraciones) {
		return fmt.Errorf("la base de datos es de una version mas nueva (%d) que este programa (%d)", version, len(migraciones))
	}
	for i := version; i < len(migraciones); i++ {
		tx, err := d.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migraciones[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migracion %d: %w", i+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, i+1)); err != nil {
			tx.Rollback()
			return fmt.Errorf("migracion %d: %w", i+1, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migracion %d: %w", i+1, err)
		}
	}
	return nil
}

package main

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

// openSQLiteWritable открывает/создаёт SQLite-файл для записи (используется только в тестах
// для генерации синтетических профилей; в рабочем режиме записи на диск нет).
func openSQLiteWritable(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA journal_mode=DELETE`); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// openSQLite открывает shadow-копию SQLite-базы только для чтения (без блокировок и без записи).
// На Windows путь в SQLite URI должен быть вида `file:C:/path/to/db?mode=ro&immutable=1`.
func openSQLite(path string) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	slash := filepath.ToSlash(abs)
	dsn := "file:" + slash + "?mode=ro&immutable=1"
	if !strings.HasPrefix(slash, "/") {
		// Windows: file:C:/... трактуется modernc/sqlite корректно.
		dsn = "file:" + slash + "?mode=ro&immutable=1"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite open: %w", err)
	}
	return db, nil
}

package main

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
)

// shadowCopy создаёт приватный временный каталог (0700), копирует туда БД
// (без блокировки оригинала) и возвращает путь к копии, размер и функцию очистки,
// которая затирает файл нулями (3 прохода) и удаляет каталог.
//
// ВАЖНО: оригинальная БД не изменяется и не блокируется; копия существует минимально
// возможное время в памяти ОС/на диске и гарантированно затирается.
func shadowCopy(src string) (dst string, cleanup func(), err error) {
	if !fileExists(src) {
		return "", nil, os.ErrNotExist
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	dir, err := os.MkdirTemp("", "vc-pull-"+hex.EncodeToString(rnd[:])+"-")
	if err != nil {
		return "", nil, err
	}
	_ = os.Chmod(dir, 0o700)
	dst = filepath.Join(dir, "db.sqlite")
	in, err := os.Open(src)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = wipeFile(dst)
		_ = os.RemoveAll(dir)
		return "", nil, err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = wipeFile(dst)
		_ = os.RemoveAll(dir)
		return "", nil, err
	}
	_ = out.Close()
	cleanup = func() {
		_ = wipeFile(dst)
		// Удаляем также возможные WAL/SHM-файлы, появившиеся при чтении SQLite.
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			_ = wipeFile(dst + suffix)
		}
		_ = os.RemoveAll(dir)
	}
	return dst, cleanup, nil
}

// wipeFile перезаписывает файл нулями (3 прохода) и удаляет его.
func wipeFile(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	st, err := f.Stat()
	if err == nil && st.Size() > 0 {
		buf := make([]byte, 64*1024)
		for pass := 0; pass < 3; pass++ {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				break
			}
			remaining := st.Size()
			for remaining > 0 {
				n := int64(len(buf))
				if remaining < n {
					n = remaining
				}
				if _, err := f.Write(buf[:n]); err != nil {
					break
				}
				remaining -= n
			}
			_ = f.Sync()
		}
	}
	_ = f.Close()
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

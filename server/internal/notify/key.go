package notify

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	keySize      = 32   // AES-256
	sealedFormat = 0x01 // first byte of a sealed URL
)

var (
	errKeyMissing = errors.New("the key file notify.key is missing")
	errKeyDamaged = errors.New("the key file notify.key is damaged")
	errUnseal     = errors.New("the stored URL does not match the key file notify.key")
)

func readKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errKeyMissing
	}
	if err != nil {
		return nil, errors.New("the key file notify.key cannot be read")
	}
	if len(b) != keySize {
		return nil, errKeyDamaged
	}
	return b, nil
}

// createKey writes a new key. The file appears complete or not at all.
func createKey(path string) ([]byte, error) {
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".notify.key-*") // mode 0600
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(key)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return nil, err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return nil, err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return key, dir.Sync()
}

func aead(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// sealContext ties a sealed URL to its channel: copied to another row it does
// not open.
func sealContext(id int64) []byte { return fmt.Appendf(nil, "labwarden notify channel url v1:%d", id) }

func seal(key []byte, id int64, plain string) ([]byte, error) {
	a, err := aead(key)
	if err != nil {
		return nil, err
	}
	return a.Seal([]byte{sealedFormat}, nil, []byte(plain), sealContext(id)), nil
}

func unseal(key []byte, id int64, sealed []byte) (string, error) {
	a, err := aead(key)
	if err != nil {
		return "", err
	}
	if len(sealed) == 0 || sealed[0] != sealedFormat {
		return "", errUnseal
	}
	plain, err := a.Open(nil, nil, sealed[1:], sealContext(id))
	if err != nil {
		return "", errUnseal
	}
	return string(plain), nil
}

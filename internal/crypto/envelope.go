// Copyright 2026 Tassok Imam Wasi

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

//     http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/argon2"
)

const (
	// DEKSize is the size in bytes of the data encryption key.
	DEKSize = 32
	// SaltSize is the size in bytes of the Argon2id salt.
	SaltSize = 16

	envelopeVersion = 1
	envelopeKDF     = "argon2id"
)

// Argon2Params describes the Argon2id key derivation parameters stored alongside
// a wrapped data encryption key.
type Argon2Params struct {
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory"`
	Threads uint8  `json:"threads"`
	KeyLen  uint32 `json:"key_len"`
}

// DefaultArgon2Params are the parameters used when wrapping a DEK.
var DefaultArgon2Params = Argon2Params{
	Time:    3,
	Memory:  64 * 1024, // 64 MiB
	Threads: 4,
	KeyLen:  DEKSize,
}

// wrappedDEK is the on-disk envelope stored in the settings table. It stores
// only the Argon2id salt/parameters and the encrypted DEK, never the password
// or a password hash.
type wrappedDEK struct {
	Version    int    `json:"version"`
	KDF        string `json:"kdf"`
	Time       uint32 `json:"time"`
	Memory     uint32 `json:"memory"`
	Threads    uint8  `json:"threads"`
	KeyLen     uint32 `json:"key_len"`
	Salt       string `json:"salt"`
	Ciphertext string `json:"ciphertext"`
}

func dekAAD() []byte {
	return []byte("pkit-dek-v1")
}

var (
	activeKeyMu sync.RWMutex
	activeKey   []byte
)

// GenerateDEK generates a random 32-byte data encryption key.
func GenerateDEK() ([]byte, error) {
	dek := make([]byte, DEKSize)
	if _, err := rand.Read(dek); err != nil {
		return nil, fmt.Errorf("failed to generate data encryption key: %w", err)
	}
	return dek, nil
}

// DeriveKEK derives a key encryption key from a password and salt using
// Argon2id. It returns a copy of the derived key.
func DeriveKEK(password string, salt []byte, params Argon2Params) ([]byte, error) {
	if password == "" {
		return nil, errors.New("password cannot be empty")
	}
	if len(salt) < SaltSize {
		return nil, fmt.Errorf("salt must be at least %d bytes", SaltSize)
	}
	if params.Time == 0 || params.Memory == 0 || params.Threads == 0 || params.KeyLen == 0 {
		return nil, errors.New("invalid argon2id parameters")
	}
	if params.KeyLen != DEKSize {
		return nil, fmt.Errorf("argon2id key length must be %d bytes", DEKSize)
	}
	return argon2.IDKey([]byte(password), salt, params.Time, params.Memory, params.Threads, params.KeyLen), nil
}

// WrapDEK encrypts a DEK with a KEK derived from password using Argon2id and
// AES-256-GCM. The returned envelope is safe to persist; it contains a random
// salt and the KDF parameters, but no password or password hash.
func WrapDEK(dek []byte, password string) (string, error) {
	if len(dek) != DEKSize {
		return "", fmt.Errorf("data encryption key must be %d bytes", DEKSize)
	}
	if password == "" {
		return "", errors.New("password cannot be empty")
	}

	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("failed to generate salt: %w", err)
	}

	kek, err := DeriveKEK(password, salt, DefaultArgon2Params)
	if err != nil {
		return "", err
	}
	defer clear(kek)

	ciphertext, err := Encrypt(dek, kek, dekAAD())
	if err != nil {
		return "", fmt.Errorf("failed to encrypt data encryption key: %w", err)
	}

	envelope := wrappedDEK{
		Version:    envelopeVersion,
		KDF:        envelopeKDF,
		Time:       DefaultArgon2Params.Time,
		Memory:     DefaultArgon2Params.Memory,
		Threads:    DefaultArgon2Params.Threads,
		KeyLen:     DefaultArgon2Params.KeyLen,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return "", fmt.Errorf("failed to encode wrapped data encryption key: %w", err)
	}
	return string(encoded), nil
}

// UnwrapDEK decrypts a wrapped DEK envelope using a KEK derived from password.
func UnwrapDEK(wrapped string, password string) ([]byte, error) {
	if password == "" {
		return nil, errors.New("password cannot be empty")
	}

	var envelope wrappedDEK
	if err := json.Unmarshal([]byte(wrapped), &envelope); err != nil {
		return nil, fmt.Errorf("failed to decode wrapped data encryption key: %w", err)
	}
	if envelope.Version != envelopeVersion {
		return nil, fmt.Errorf("unsupported wrapped data encryption key version %d", envelope.Version)
	}
	if envelope.KDF != envelopeKDF {
		return nil, fmt.Errorf("unsupported key derivation function %q", envelope.KDF)
	}
	if envelope.KeyLen != DEKSize {
		return nil, fmt.Errorf("unsupported key length %d", envelope.KeyLen)
	}
	// Bound attacker-controlled parameters before allocating Argon2id memory.
	if envelope.Time == 0 || envelope.Time > 10 ||
		envelope.Memory < 8*1024 || envelope.Memory > 1024*1024 ||
		envelope.Threads == 0 || envelope.Threads > 16 {
		return nil, errors.New("invalid argon2id parameters in wrapped data encryption key")
	}

	salt, err := base64.StdEncoding.DecodeString(envelope.Salt)
	if err != nil {
		return nil, fmt.Errorf("invalid wrapped data encryption key salt: %w", err)
	}
	if len(salt) < SaltSize {
		return nil, errors.New("wrapped data encryption key salt is too short")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(envelope.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("invalid wrapped data encryption key ciphertext: %w", err)
	}

	kek, err := DeriveKEK(password, salt, Argon2Params{
		Time:    envelope.Time,
		Memory:  envelope.Memory,
		Threads: envelope.Threads,
		KeyLen:  envelope.KeyLen,
	})
	if err != nil {
		return nil, err
	}
	defer clear(kek)

	dek, err := Decrypt(ciphertext, kek, dekAAD())
	if err != nil {
		return nil, errors.New("failed to unwrap data encryption key: invalid password or corrupted key material")
	}
	if len(dek) != DEKSize {
		return nil, errors.New("unwrapped data encryption key has an invalid length")
	}
	return dek, nil
}

// RewrapDEK unwraps a DEK with oldPassword and wraps the same DEK with
// newPassword. The DEK itself is unchanged.
func RewrapDEK(wrapped string, oldPassword string, newPassword string) (string, error) {
	if newPassword == "" {
		return "", errors.New("new password cannot be empty")
	}
	dek, err := UnwrapDEK(wrapped, oldPassword)
	if err != nil {
		return "", err
	}
	defer clear(dek)
	return WrapDEK(dek, newPassword)
}

// SetActiveDEK stores the DEK used for the lifetime of the running process.
func SetActiveDEK(dek []byte) error {
	if len(dek) != DEKSize {
		return fmt.Errorf("data encryption key must be %d bytes", DEKSize)
	}
	activeKeyMu.Lock()
	defer activeKeyMu.Unlock()
	if len(activeKey) > 0 {
		clear(activeKey)
	}
	activeKey = append([]byte(nil), dek...)
	return nil
}

// GetActiveDEK returns a copy of the active DEK or an error when locked.
func GetActiveDEK() ([]byte, error) {
	activeKeyMu.RLock()
	defer activeKeyMu.RUnlock()
	if len(activeKey) == 0 {
		return nil, errors.New("keystore is locked; unlock with your password first")
	}
	return append([]byte(nil), activeKey...), nil
}

// ClearActiveDEK removes the active DEK from process memory.
func ClearActiveDEK() {
	activeKeyMu.Lock()
	defer activeKeyMu.Unlock()
	if len(activeKey) > 0 {
		clear(activeKey)
	}
	activeKey = nil
}

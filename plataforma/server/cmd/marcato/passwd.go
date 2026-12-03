package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"sync"
)

// Contraseñas con PBKDF2-HMAC-SHA256 (biblioteca estándar de Go 1.24; no añade dependencias).
// Formato guardado: pbkdf2-sha256$<iteraciones>$<sal base64>$<clave base64>. Las iteraciones
// viajan en el propio valor, así que subirlas más adelante no invalida los hashes existentes.
const (
	hashScheme     = "pbkdf2-sha256"
	pbkdf2KeyLen   = 32
	pbkdf2SaltLen  = 16
	pbkdf2MaxIter  = 5_000_000 // tope al leer: un valor manipulado en la base no debe colgar el servidor
	minPasswordLen = 8
	maxPasswordLen = 128
)

// pbkdf2Iterations sigue la recomendación de OWASP (2023) para PBKDF2-HMAC-SHA256.
// Las pruebas lo bajan para no tardar.
var pbkdf2Iterations = 600_000

var b64 = base64.RawStdEncoding

func validatePassword(pw string) error {
	if len(pw) < minPasswordLen || len(pw) > maxPasswordLen {
		return fmt.Errorf("la clave debe tener entre %d y %d caracteres", minPasswordLen, maxPasswordLen)
	}
	return nil
}

func hashPassword(pw string) (string, error) {
	salt := make([]byte, pbkdf2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iterations, pbkdf2KeyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s$%d$%s$%s", hashScheme, pbkdf2Iterations, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// verifyPassword compara en tiempo constante. Un formato desconocido o dañado nunca valida.
func verifyPassword(stored, pw string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != hashScheme {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 || iter > pbkdf2MaxIter {
		return false
	}
	salt, err1 := b64.DecodeString(parts[2])
	want, err2 := b64.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(salt) == 0 || len(want) != pbkdf2KeyLen {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, pbkdf2KeyLen)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

var (
	dummyOnce sync.Once
	dummyHash string
)

// verifyDummy gasta el mismo tiempo que una verificación real, para que responder a un
// usuario inexistente no se distinga por la demora de responder a uno existente.
func verifyDummy(pw string) {
	dummyOnce.Do(func() { dummyHash, _ = hashPassword("usuario-inexistente") })
	_ = verifyPassword(dummyHash, pw)
}

// newUUID devuelve un UUID versión 4 (identificador de sesión de agente).
func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("sin fuente de aleatoriedad: " + err.Error())
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

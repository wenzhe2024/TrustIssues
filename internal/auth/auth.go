package auth

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/sys/unix"

	"trustissues/internal/audit"
)

const (
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024
	argonThreads uint8  = 4
	argonKeyLen  uint32 = 32
	saltLen             = 16
	passBytes           = 24
)

func GeneratePass() ([]byte, error) {
	raw := make([]byte, passBytes)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, err
	}
	pass := make([]byte, base64.RawURLEncoding.EncodedLen(len(raw)))
	base64.RawURLEncoding.Encode(pass, raw)
	clear(raw)
	return pass, nil
}

func HashPass(pass []byte) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	key := argon2.IDKey(pass, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	encoded := fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemory,
		argonTime,
		argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	)
	clear(salt)
	clear(key)
	return encoded, nil
}

func StoreHash(path string, encoded string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(encoded+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func VerifyHash(encoded string, pass []byte) (bool, error) {
	parts := strings.Split(strings.TrimSpace(encoded), "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("invalid argon2id hash format")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, errors.New("unsupported argon2 version")
	}
	var mem, iter uint32
	var par uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &iter, &par); err != nil {
		return false, errors.New("invalid argon2 parameters")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		clear(salt)
		return false, err
	}
	got := argon2.IDKey(pass, salt, iter, mem, par, uint32(len(want)))
	ok := subtle.ConstantTimeCompare(got, want) == 1
	clear(salt)
	clear(want)
	clear(got)
	return ok, nil
}

func ReadPassNoEcho(prompt string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/tty: %w", err)
	}
	defer tty.Close()

	fd := int(tty.Fd())
	orig, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, fmt.Errorf("get termios: %w", err)
	}
	noEcho := *orig
	noEcho.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &noEcho); err != nil {
		return nil, fmt.Errorf("disable echo: %w", err)
	}
	defer func() {
		_ = unix.IoctlSetTermios(fd, unix.TCSETS, orig)
	}()

	if _, err := fmt.Fprint(tty, prompt); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(tty)
	line, err := reader.ReadBytes('\n')
	_, _ = fmt.Fprintln(tty)
	if err != nil && !errors.Is(err, io.EOF) {
		clear(line)
		return nil, err
	}
	for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
		line = line[:len(line)-1]
	}
	return line, nil
}

func PromptAndVerify(hashPath string, auditLog *audit.Logger) error {
	pass, err := PromptAndVerifyKeep(hashPath, auditLog)
	clear(pass)
	return err
}

func PromptAndVerifyKeep(hashPath string, auditLog *audit.Logger) ([]byte, error) {
	rawHash, err := os.ReadFile(hashPath)
	if err != nil {
		return nil, fmt.Errorf("access pass hash missing (reinstall required): %w", err)
	}
	pass, err := ReadPassNoEcho("Access Pass: ")
	if err != nil {
		return nil, err
	}
	ok, err := VerifyHash(string(rawHash), pass)
	if err != nil {
		clear(pass)
		return nil, err
	}
	if !ok {
		clear(pass)
		count := incrementFailCount(hashPath + ".fails")
		if auditLog != nil {
			_ = auditLog.Log("AUTH_FAIL", fmt.Sprintf("invalid access pass attempt count=%d", count))
		}
		return nil, errors.New("invalid access pass")
	}
	_ = os.Remove(hashPath + ".fails")
	return pass, nil
}

func incrementFailCount(path string) int {
	n := 0
	if b, err := os.ReadFile(path); err == nil {
		if v, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			n = v
		}
	}
	n++
	_ = os.WriteFile(path, []byte(strconv.Itoa(n)+"\n"), 0o600)
	return n
}

package evasion

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestShellcodeAES256CBCKnownVectorAndRoundTrip(t *testing.T) {
	key := mustHex(t, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
	iv := mustHex(t, "000102030405060708090a0b0c0d0e0f")
	plain := mustHex(t, "6bc1bee22e409f96e93d7e117393172a")
	ciphertext, err := EncryptCBCPadded(plain, key, iv)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	wantFirstBlock := mustHex(t, "f58c4c04d6e5f1ba779eabfb5f7bfbd6")
	if !bytes.Equal(ciphertext[:aesBlockSize], wantFirstBlock) {
		t.Fatalf("first ciphertext block = %x, want %x", ciphertext[:aesBlockSize], wantFirstBlock)
	}
	if len(ciphertext) != 2*aesBlockSize {
		t.Fatalf("padded ciphertext length = %d, want 32", len(ciphertext))
	}
	decrypted, err := DecryptCBCPadded(ciphertext, key, iv)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(decrypted, plain) {
		t.Fatalf("round trip = %x, want %x", decrypted, plain)
	}
}

func TestShellcodePKCS7Boundaries(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, 32)
	iv := bytes.Repeat([]byte{0x22}, 16)
	for _, test := range []struct {
		plainLen int
		wantLen  int
	}{
		{0, 16}, {1, 16}, {15, 16}, {16, 32}, {17, 32}, {31, 32}, {32, 48},
	} {
		ciphertext, err := EncryptCBCPadded(bytes.Repeat([]byte{0x41}, test.plainLen), key, iv)
		if err != nil {
			t.Fatalf("length %d: %v", test.plainLen, err)
		}
		if len(ciphertext) != test.wantLen {
			t.Errorf("length %d produced %d ciphertext bytes, want %d", test.plainLen, len(ciphertext), test.wantLen)
		}
	}
	if _, err := DecryptCBCPadded(nil, key, iv); err == nil {
		t.Fatal("empty ciphertext was accepted")
	}
	invalid := bytes.Repeat([]byte{0}, 16)
	if _, err := DecryptCBCPadded(invalid, key, iv); err == nil {
		t.Fatal("invalid padding was accepted")
	}
}

func parseNimBytes(t *testing.T, values string) []byte {
	t.Helper()
	parts := strings.Split(values, ",")
	result := make([]byte, len(parts))
	for i, part := range parts {
		part = strings.TrimSpace(part)
		part = strings.TrimSuffix(strings.TrimPrefix(part, "0x"), "'u8")
		value, err := strconv.ParseUint(part, 16, 8)
		if err != nil {
			t.Fatalf("invalid Nim byte %q: %v", part, err)
		}
		result[i] = byte(value)
	}
	return result
}

func TestShellcodeEncryptionUsesFreshKeysAndWritesInteroperableNim(t *testing.T) {
	first, err := EncryptShellcode([]byte("first shellcode"), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	second, err := EncryptShellcode([]byte("first shellcode"), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first.Key, second.Key) || bytes.Equal(first.IV, second.IV) {
		t.Fatal("separate encryption builds reused key material")
	}
	if len(first.Key) != 32 || len(first.IV) != 16 {
		t.Fatalf("key/IV lengths = %d/%d", len(first.Key), len(first.IV))
	}
	plain, err := DecryptCBCPadded(first.Ciphertext, first.Key, first.IV)
	if err != nil || string(plain) != "first shellcode" {
		t.Fatalf("artifact round trip = %q, %v", plain, err)
	}
	keyMatches := regexp.MustCompile(`AESKey\*: array\[32, byte\] = \[([^]]+)\]`).FindStringSubmatch(first.NimModule)
	ivMatches := regexp.MustCompile(`AESIV\*: array\[16, byte\] = \[([^]]+)\]`).FindStringSubmatch(first.NimModule)
	if len(keyMatches) != 2 || len(ivMatches) != 2 {
		t.Fatalf("generated Nim does not expose key and IV:\n%s", first.NimModule)
	}
	if key := parseNimBytes(t, keyMatches[1]); !bytes.Equal(key, first.Key) {
		t.Fatalf("Nim key = %x, Go key = %x", key, first.Key)
	}
	if iv := parseNimBytes(t, ivMatches[1]); !bytes.Equal(iv, first.IV) {
		t.Fatalf("Nim IV = %x, Go IV = %x", iv, first.IV)
	}
	for _, required := range []string{"proc decryptPayload*", "invMixColumns", "removePKCS7Padding", "AESKey", "AESIV"} {
		if !strings.Contains(first.NimModule, required) {
			t.Errorf("Nim key module lacks %q", required)
		}
	}
	if !strings.Contains(first.KeysReference, hex.EncodeToString(first.Key)) || !strings.Contains(first.KeysReference, hex.EncodeToString(first.IV)) {
		t.Fatal("keys_reference does not contain the exact key and IV")
	}
}

func TestShellcodeEncryptionRandomSourceFailure(t *testing.T) {
	_, err := EncryptShellcode([]byte{1}, io.LimitReader(bytes.NewReader(nil), 0))
	if err == nil {
		t.Fatal("short random source was accepted")
	}
}

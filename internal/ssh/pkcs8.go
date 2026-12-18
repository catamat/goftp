package ssh

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"hash"
)

var errEncrypted = errors.New("goftp: invalid passphrase or unsupported encrypted PKCS#8 parameters")

// Support PBES2 with PBKDF2-HMAC-SHA2 and AES-CBC, as produced by OpenSSL.
func decryptPKCS8(der, password []byte) ([]byte, error) {
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}
	var params struct{ KDF, Cipher pkix.AlgorithmIdentifier }
	var kdf struct {
		Salt       []byte
		Iterations int
		Size       int `asn1:"optional"`
		PRF        pkix.AlgorithmIdentifier
	}
	var iv []byte
	decode := func(b []byte, x any) bool { rest, err := asn1.Unmarshal(b, x); return err == nil && len(rest) == 0 }
	if !decode(der, &info) || info.Algorithm.Algorithm.String() != "1.2.840.113549.1.5.13" || !decode(info.Algorithm.Parameters.FullBytes, &params) ||
		params.KDF.Algorithm.String() != "1.2.840.113549.1.5.12" || !decode(params.KDF.Parameters.FullBytes, &kdf) || kdf.Iterations < 1 || kdf.Iterations > 10000000 ||
		!decode(params.Cipher.Parameters.FullBytes, &iv) || len(iv) != 16 || len(info.Data) == 0 || len(info.Data)%16 != 0 {
		return nil, errEncrypted
	}
	size := map[string]int{"2.16.840.1.101.3.4.1.2": 16, "2.16.840.1.101.3.4.1.22": 24, "2.16.840.1.101.3.4.1.42": 32}[params.Cipher.Algorithm.String()]
	h := map[string]func() hash.Hash{"1.2.840.113549.2.9": sha256.New, "1.2.840.113549.2.10": sha512.New384, "1.2.840.113549.2.11": sha512.New}[kdf.PRF.Algorithm.String()]
	if h == nil || size == 0 || kdf.Size != 0 && kdf.Size != size {
		return nil, errEncrypted
	}
	key, err := pbkdf2.Key(h, string(password), kdf.Salt, kdf.Iterations, size)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(info.Data, info.Data)
	n := int(info.Data[len(info.Data)-1])
	if n == 0 || n > 16 {
		return nil, errEncrypted
	}
	for _, b := range info.Data[len(info.Data)-n:] {
		if int(b) != n {
			return nil, errEncrypted
		}
	}
	return info.Data[:len(info.Data)-n], nil
}

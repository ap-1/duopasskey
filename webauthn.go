package duopasskey

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
)

const flags = 0x1d

type assertion struct {
	ClientDataJSON    []byte
	AuthenticatorData []byte
	Signature         []byte
}

func sign(rpID, origin, challenge string, keyPEM []byte) (*assertion, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("private key is not valid PEM")
	}

	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8 key: %w", err)
	}

	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is not ECDSA (got %T)", parsed)
	}

	clientData := []byte(`{"type":"webauthn.get","challenge":"` + challenge +
		`","origin":"` + origin + `","crossOrigin":false}`)

	rpHash := sha256.Sum256([]byte(rpID))
	authData := append([]byte{}, rpHash[:]...)
	authData = append(authData, flags)
	authData = append(authData, 0, 0, 0, 0)

	cdHash := sha256.Sum256(clientData)
	signed := sha256.Sum256(append(append([]byte{}, authData...), cdHash[:]...))

	sig, err := ecdsa.SignASN1(rand.Reader, key, signed[:])
	if err != nil {
		return nil, fmt.Errorf("ecdsa sign: %w", err)
	}

	return &assertion{ClientDataJSON: clientData, AuthenticatorData: authData, Signature: sig}, nil
}

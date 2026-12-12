package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
)

func main() {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to generate Ed25519 keypair: %v\n", err)
		os.Exit(1)
	}

	sum := sha256.Sum256(pub)
	keyID := hex.EncodeToString(sum[:8])

	fmt.Printf("KEY_ID=%s\n", keyID)
	fmt.Printf("KANIMA_SIGNING_PRIVATE_KEY=%s\n", base64.StdEncoding.EncodeToString(priv))
	fmt.Printf("KANIMA_SIGNING_PUBLIC_KEY=%s\n", base64.StdEncoding.EncodeToString(pub))
}

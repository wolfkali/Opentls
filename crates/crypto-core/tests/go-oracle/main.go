// Differential oracle independent of OpenSSL: Go standard library (its own
// implementations, without OpenSSL or BoringSSL). Test tooling, never
// shipped; driven by tests/go_oracles.rs.
//
// Protocol: one request per line, "op arg…", arguments in hex ("-" = empty);
// one response per line: hex results separated by spaces, or "err" if the
// oracle refuses the input.
package main

import (
	"bufio"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/pbkdf2"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"os"
	"strconv"
	"strings"
)

func unhex(s string) []byte {
	if s == "-" {
		return []byte{}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func h(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

func hashFn(name string) func() hash.Hash {
	switch name {
	case "sha256":
		return sha256.New
	case "sha384":
		return sha512.New384
	case "sha512":
		return sha512.New
	case "sha3-256":
		return func() hash.Hash { return sha3.New256() }
	case "sha3-384":
		return func() hash.Hash { return sha3.New384() }
	case "sha3-512":
		return func() hash.Hash { return sha3.New512() }
	}
	panic("hachage inconnu " + name)
}

func mldsaParams(p string) mldsa.Parameters {
	switch p {
	case "44":
		return mldsa.MLDSA44()
	case "65":
		return mldsa.MLDSA65()
	case "87":
		return mldsa.MLDSA87()
	}
	panic("ML-DSA inconnu " + p)
}

func curve(name string) (ecdh.Curve, elliptic.Curve) {
	switch name {
	case "p256":
		return ecdh.P256(), elliptic.P256()
	case "p384":
		return ecdh.P384(), elliptic.P384()
	}
	panic("unknown curve " + name)
}

var errRefused = errors.New("refused")

func run(f []string) (string, error) {
	a := func(i int) []byte { return unhex(f[i]) }
	switch f[0] {
	case "mlkem-keygen":
		if f[1] == "768" {
			dk, err := mlkem.NewDecapsulationKey768(a(2))
			if err != nil {
				return "", err
			}
			return h(dk.EncapsulationKey().Bytes()), nil
		}
		dk, err := mlkem.NewDecapsulationKey1024(a(2))
		if err != nil {
			return "", err
		}
		return h(dk.EncapsulationKey().Bytes()), nil
	case "mlkem-encaps":
		if f[1] == "768" {
			ek, err := mlkem.NewEncapsulationKey768(a(2))
			if err != nil {
				return "", err
			}
			ss, ct, err := mlkemtest.Encapsulate768(ek, a(3))
			return h(ct) + " " + h(ss), err
		}
		ek, err := mlkem.NewEncapsulationKey1024(a(2))
		if err != nil {
			return "", err
		}
		ss, ct, err := mlkemtest.Encapsulate1024(ek, a(3))
		return h(ct) + " " + h(ss), err
	case "mlkem-decaps":
		if f[1] == "768" {
			dk, err := mlkem.NewDecapsulationKey768(a(2))
			if err != nil {
				return "", err
			}
			ss, err := dk.Decapsulate(a(3))
			return h(ss), err
		}
		dk, err := mlkem.NewDecapsulationKey1024(a(2))
		if err != nil {
			return "", err
		}
		ss, err := dk.Decapsulate(a(3))
		return h(ss), err
	case "mldsa-keygen":
		sk, err := mldsa.NewPrivateKey(mldsaParams(f[1]), a(2))
		if err != nil {
			return "", err
		}
		return h(sk.PublicKey().Bytes()), nil
	case "mldsa-sign":
		sk, err := mldsa.NewPrivateKey(mldsaParams(f[1]), a(2))
		if err != nil {
			return "", err
		}
		sig, err := sk.SignDeterministic(a(3), &mldsa.Options{Context: string(a(4))})
		return h(sig), err
	case "mldsa-verify":
		pk, err := mldsa.NewPublicKey(mldsaParams(f[1]), a(2))
		if err != nil {
			return "", err
		}
		return "ok", mldsa.Verify(pk, a(3), a(5), &mldsa.Options{Context: string(a(4))})
	case "ed25519-sign":
		sk := ed25519.NewKeyFromSeed(a(1))
		return h(sk.Public().(ed25519.PublicKey)) + " " + h(ed25519.Sign(sk, a(2))), nil
	case "ed25519-verify":
		pk := a(1)
		if len(pk) != ed25519.PublicKeySize || !ed25519.Verify(pk, a(2), a(3)) {
			return "", errRefused
		}
		return "ok", nil
	case "x25519":
		sk, err := ecdh.X25519().NewPrivateKey(a(1))
		if err != nil {
			return "", err
		}
		pk, err := ecdh.X25519().NewPublicKey(a(2))
		if err != nil {
			return "", err
		}
		ss, err := sk.ECDH(pk)
		return h(ss), err
	case "ecdh":
		c, _ := curve(f[1])
		sk, err := c.NewPrivateKey(a(2))
		if err != nil {
			return "", err
		}
		pk, err := c.NewPublicKey(a(3))
		if err != nil {
			return "", err
		}
		ss, err := sk.ECDH(pk)
		return h(sk.PublicKey().Bytes()) + " " + h(ss), err
	case "ecdsa-verify":
		_, c := curve(f[1])
		pk, err := ecdsa.ParseUncompressedPublicKey(c, a(2))
		if err != nil {
			return "", err
		}
		r := new(big.Int).SetBytes(a(4))
		s := new(big.Int).SetBytes(a(5))
		if !ecdsa.Verify(pk, a(3), r, s) {
			return "", errRefused
		}
		return "ok", nil
	case "aes-gcm-seal", "aes-gcm-open":
		blk, err := aes.NewCipher(a(1))
		if err != nil {
			return "", err
		}
		g, err := cipher.NewGCM(blk)
		if err != nil {
			return "", err
		}
		if f[0] == "aes-gcm-seal" {
			return h(g.Seal(nil, a(2), a(3), a(4))), nil
		}
		pt, err := g.Open(nil, a(2), a(3), a(4))
		return h(pt), err
	case "hkdf":
		n, _ := strconv.Atoi(f[5])
		okm, err := hkdf.Key(hashFn(f[1]), a(2), a(3), string(a(4)), n)
		return h(okm), err
	case "pbkdf2":
		it, _ := strconv.Atoi(f[4])
		n, _ := strconv.Atoi(f[5])
		dk, err := pbkdf2.Key(hashFn(f[1]), string(a(2)), a(3), it, n)
		return h(dk), err
	case "hmac":
		m := hmac.New(hashFn(f[1]), a(2))
		m.Write(a(3))
		return h(m.Sum(nil)), nil
	case "hash":
		m := hashFn(f[1])()
		m.Write(a(2))
		return h(m.Sum(nil)), nil
	case "shake":
		n, _ := strconv.Atoi(f[3])
		if f[1] == "128" {
			return h(sha3.SumSHAKE128(a(2), n)), nil
		}
		return h(sha3.SumSHAKE256(a(2), n)), nil
	case "rsa-pss-verify":
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(a(2)), E: int(new(big.Int).SetBytes(a(3)).Int64())}
		hs := map[string]int{"sha256": 5, "sha384": 6, "sha512": 7}
		err := rsa.VerifyPSS(pub, crypto.Hash(hs[f[1]]), a(4), a(5), &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto})
		return "ok", err
	case "rsa-oaep-decrypt":
		// n e d p q label ct
		n, e := new(big.Int).SetBytes(a(2)), int(new(big.Int).SetBytes(a(3)).Int64())
		priv := &rsa.PrivateKey{
			PublicKey: rsa.PublicKey{N: n, E: e},
			D:         new(big.Int).SetBytes(a(4)),
			Primes:    []*big.Int{new(big.Int).SetBytes(a(5)), new(big.Int).SetBytes(a(6))},
		}
		if err := priv.Validate(); err != nil {
			return "", err
		}
		priv.Precompute()
		pt, err := rsa.DecryptOAEP(hashFn(f[1])(), nil, priv, a(8), a(7))
		return h(pt), err
	}
	return "", fmt.Errorf("unknown operation %q", f[0])
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<24)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for in.Scan() {
		line := strings.TrimSpace(in.Text())
		if line == "" {
			continue
		}
		res, err := run(strings.Fields(line))
		if err != nil {
			fmt.Fprintln(out, "err")
		} else {
			fmt.Fprintln(out, res)
		}
	}
}

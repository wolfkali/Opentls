#!/usr/bin/env bash
# `opentls` CLI against `openssl` (dgst, genpkey, pkey, pkcs8, req, x509, pkcs12):
# identical output, cross-reading of keys and signatures, policy rejections;
# `paseto` (no openssl equivalent): round trips and refusals.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q -p cli
B="$PWD/target/debug/opentls"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cd "$T"
fail=0
ok=0
same() { # label, opentls command, openssl command
    local a b
    a=$(eval "$B $2" 2>&1) || true
    b=$(eval "openssl $3" 2>&1) || true
    if [[ "$a" == "$b" ]]; then ok=$((ok + 1)); else echo "MISMATCH $1"; echo " opentls: $a"; echo " openssl: $b"; fail=1; fi
}
must() { # label, command (must succeed)
    if eval "$2" > /dev/null 2>&1; then ok=$((ok + 1)); else echo "FAILED $1"; fail=1; fi
}
refuse() { # label, opentls arguments (must fail: policy)
    if "$B" $2 > /dev/null 2>&1; then echo "WRONGLY ACCEPTED $1"; fail=1; else ok=$((ok + 1)); fi
}
printf abc > abc.txt
head -c 100000 /dev/urandom > big.bin
for md in sha256 sha384 sha512 sha3-256 sha3-384 sha3-512; do
    for f in abc.txt big.bin; do
        same "dgst -$md $f" "dgst -$md $f" "dgst -$md $f"
        same "dgst -$md -r $f" "dgst -$md -r $f" "dgst -$md -r $f"
        same "dgst -$md -hmac $f" "dgst -$md -hmac clé $f" "dgst -$md -hmac clé $f"
    done
    same "dgst -$md -binary" "dgst -$md -binary abc.txt | od -An -tx1" "dgst -$md -binary abc.txt | od -An -tx1"
done
same "dgst stdin" "dgst -sha256 < abc.txt" "dgst -sha256 < abc.txt"
same "dgst 2 files" "dgst -sha512 abc.txt big.bin" "dgst -sha512 abc.txt big.bin"
same "shake128" "dgst -shake128 -xoflen 40 abc.txt" "dgst -shake128 -xoflen 40 abc.txt"
same "shake256" "dgst -shake256 -xoflen 64 big.bin" "dgst -shake256 -xoflen 64 big.bin"
same "dgst -c" "dgst -sha256 -c abc.txt" "dgst -sha256 -c abc.txt"
same "dgst default digest" "dgst abc.txt" "dgst abc.txt"
same "dgst default HMAC" "dgst -hmac k abc.txt" "dgst -hmac k abc.txt"
for f in "-c -r" "-r -c" "-binary -hex" "-hex -binary -c" "-r -hex"; do
    same "dgst $f" "dgst -sha384 $f abc.txt | od -An -tx1" "dgst -sha384 $f abc.txt | od -An -tx1"
done
for md in md5 sha1 md4 ripemd160 sm3; do refuse "dgst -$md" "dgst -$md abc.txt"; done

algs=("RSA -pkeyopt rsa_keygen_bits:2048" "RSA-PSS" "EC -pkeyopt ec_paramgen_curve:P-256"
      "EC -pkeyopt ec_paramgen_curve:P-384" X25519 X448 ED25519 ED448 ML-KEM-768 ML-DSA-44
      ML-DSA-87 SLH-DSA-SHA2-128f)
for alg in "${algs[@]}"; do
    "$B" genpkey -algorithm $alg -out k.pem
    must "mode 0600 $alg" "[[ \$(stat -c %a k.pem) == 600 ]]"
    must "openssl reads $alg" "openssl pkey -in k.pem -noout"
    same "pkey -pubout $alg" "pkey -in k.pem -pubout" "pkey -in k.pem -pubout"
    same "pkey -text $alg" "pkey -in k.pem -text -noout" "pkey -in k.pem -text -noout"
    same "pkey PEM $alg" "pkey -in k.pem" "pkey -in k.pem"
    same "pkey DER $alg" "pkey -in k.pem -outform DER | od -An -tx1" "pkey -in k.pem -outform DER | od -An -tx1"
    openssl pkey -in k.pem -pubout -out pub.pem
    same "pkey -pubin -text_pub $alg" "pkey -pubin -in pub.pem -text_pub -noout" "pkey -pubin -in pub.pem -text_pub -noout"
    openssl genpkey -algorithm $alg -out o.pem 2> /dev/null
    same "pkey openssl key $alg" "pkey -in o.pem -text -noout" "pkey -in o.pem -text -noout"
done
# Private output: an existing 0644 file becomes 0600; a symbolic link is
# replaced without writing the target file.
echo ancien > w.pem; chmod 644 w.pem
"$B" genpkey -algorithm ED25519 -out w.pem
must "0644 file replaced as 0600" "[[ \$(stat -c %a w.pem) == 600 ]]"
echo intact > victime; ln -s victime lien.pem
"$B" genpkey -algorithm ED25519 -out lien.pem
must "link not followed" "[[ \$(cat victime) == intact && ! -L lien.pem ]]"
# Encrypted keys (PBES2) in both directions.
"$B" genpkey -algorithm ED25519 -aes256 -pass pass:secret -out e.pem
must "openssl reads encrypted key" "openssl pkey -in e.pem -passin pass:secret -noout"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes256 -pass pass:x -out oe.pem 2> /dev/null
same "pkey -passin" "pkey -in oe.pem -passin pass:x -pubout" "pkey -in oe.pem -passin pass:x -pubout"
must "pkey -passin env:" "PW=x $B pkey -in oe.pem -passin env:PW -noout"
refuse "wrong password" "pkey -in oe.pem -passin pass:faux -noout"
printf 'x\n' > pw.txt
same "pkey -passin file:" "pkey -in oe.pem -passin file:pw.txt -pubout" "pkey -in oe.pem -passin file:pw.txt -pubout"
same "pkey -passin stdin" "pkey -in oe.pem -passin stdin -pubout < pw.txt" "pkey -in oe.pem -passin stdin -pubout < pw.txt"
same "pkey -passin fd:" "pkey -in oe.pem -passin fd:3 -pubout 3< pw.txt" "pkey -in oe.pem -passin fd:3 -pubout 3< pw.txt"
printf 'x\nnouveau\n' > pw2.txt
"$B" pkey -in oe.pem -passin file:pw2.txt -aes256 -passout file:pw2.txt -out pair.pem
must "same file for -passin/-passout: lines 1 and 2" "openssl pkey -in pair.pem -passin pass:nouveau -noout"
refuse "unknown password source" "pkey -in oe.pem -passin bogus:x -noout"
"$B" pkey -in oe.pem -passin pass:x -aes128 -passout pass:y -out re.pem
must "openssl reads re-encrypted key" "openssl pkey -in re.pem -passin pass:y -noout"
# Cross signatures.
for alg in "RSA -pkeyopt rsa_keygen_bits:2048" RSA-PSS "EC -pkeyopt ec_paramgen_curve:P-384" ED448 ML-DSA-65 \
           SLH-DSA-SHA2-128f; do
    "$B" genpkey -algorithm $alg -out s.pem
    openssl pkey -in s.pem -pubout -out spub.pem
    md=-sha384
    [[ $alg == ED448 || $alg == ML-DSA-65 || $alg == SLH-DSA* ]] && md=""
    "$B" dgst $md -sign s.pem -out sig big.bin
    must "openssl verifies $alg" "openssl dgst $md -verify spub.pem -signature sig big.bin"
    openssl dgst $md -sign s.pem -out sig2 big.bin
    same "verify $alg" "dgst $md -verify spub.pem -signature sig2 big.bin" "dgst $md -verify spub.pem -signature sig2 big.bin"
    same "dgst -sign -hex label $alg" "dgst $md -sign s.pem -hex big.bin | cut -d= -f1" "dgst $md -sign s.pem -hex big.bin | cut -d= -f1"
    [[ $alg == RSA\ * || $alg == ED448 ]] && same "dgst -sign -hex $alg" "dgst $md -sign s.pem -hex abc.txt" "dgst $md -sign s.pem -hex abc.txt"
    refuse "tampered signature $alg" "dgst $md -verify spub.pem -signature sig2 abc.txt"
    refuse "verification of two files $alg" "dgst $md -verify spub.pem -signature sig2 big.bin abc.txt"
done
refuse "dgst -hmac with -sign" "dgst -hmac k -sign w.pem abc.txt"
refuse "dgst -sign with -verify" "dgst -sign w.pem -verify spub.pem -signature sig abc.txt"
refuse "dgst unknown option" "dgst -foo abc.txt"
refuse "dgst unknown option with value" "dgst -sigopt x abc.txt"
refuse "genpkey foreign -pkeyopt" "genpkey -algorithm ED25519 -pkeyopt rsa_keygen_bits:2048"
refuse "genpkey RSA with a curve" "genpkey -algorithm RSA -pkeyopt ec_paramgen_curve:P-256"
refuse "explicit digest with Ed25519" "dgst -sha256 -sign w.pem abc.txt"
for a in DSA DH SM2 "RSA -pkeyopt rsa_keygen_bits:1024" "EC -pkeyopt ec_paramgen_curve:P-521" "EC -pkeyopt ec_paramgen_curve:secp256k1"; do
    refuse "genpkey $a" "genpkey -algorithm $a"
done
# req: CSRs and self-signed certificates, read and verified by openssl;
# openssl CSRs read back by opentls.
for alg in "rsa:2048" "RSA-PSS" "ec -pkeyopt ec_paramgen_curve:P-256" ED25519 ML-DSA-44; do
    "$B" req -new -newkey $alg -noenc -keyout rk.pem -subj "/C=FR/O=Ex+OU=a\\/b/CN=n" -out r.pem
    must "mode 0600 req -keyout $alg" "[[ \$(stat -c %a rk.pem) == 600 ]]"
    must "openssl verifies CSR $alg" "openssl req -in r.pem -verify -noout"
    same "req -text $alg" "req -in r.pem -text -noout" "req -in r.pem -text -noout"
    same "req -subject -verify $alg" "req -in r.pem -verify -subject -noout" "req -in r.pem -verify -subject -noout"
    same "req -pubkey $alg" "req -in r.pem -pubkey -noout" "req -in r.pem -pubkey -noout"
    "$B" req -new -x509 -key rk.pem -subj /CN=ca -days 3 -addext "subjectAltName=DNS:a.example" -out c.pem
    must "openssl verifies self-signed $alg" "openssl verify -CAfile c.pem c.pem"
done
openssl req -new -key rk.pem -subj "/CN=o" -addext "subjectAltName=DNS:o.example" -out or.pem 2> /dev/null
same "req CSR openssl" "req -in or.pem -text -noout" "req -in or.pem -text -noout"
"$B" req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -passout pass:s -keyout ek.pem -subj /CN=e -out er.pem
must "openssl reads encrypted req -keyout" "openssl pkey -in ek.pem -passin pass:s -noout"
"$B" req -x509 -in or.pem -key rk.pem -copy_extensions copy -out cc.pem 2> /dev/null
must "SAN copied by -copy_extensions copy" "openssl x509 -in cc.pem -noout -ext subjectAltName | grep -q DNS:o.example"
refuse "req -copy_extensions copyall" "req -x509 -in or.pem -key rk.pem -copy_extensions copyall"
refuse "req -addext without -x509" "req -new -key rk.pem -subj /CN=x -addext keyUsage=digitalSignature"
refuse "req -keyout without -newkey" "req -new -key rk.pem -subj /CN=x -keyout kk.pem"
same "req -days without -x509 (warning)" "req -new -key rk.pem -subj /CN=x -days 3 -not_after 20300101000000Z 2>&1 > /dev/null" "req -new -key rk.pem -subj /CN=x -days 3 -not_after 20300101000000Z 2>&1 > /dev/null"
refuse "req -md5" "req -new -key ek.pem -passin pass:s -subj /CN=x -md5"
refuse "req -newkey rsa:1024" "req -new -newkey rsa:1024 -noenc -keyout w1.pem -subj /CN=x"
"$B" req -new -newkey ED25519 -noenc -keyout orphelin.pem -subj /CN=x -x509 -not_after faux 2> /dev/null || true
must "no orphan -keyout after failure" "[[ ! -e orphelin.pem ]]"
"$B" req -new -newkey ED25519 -noenc -keyout orphelin.pem -subj /CN=x -out absent/r.pem 2> /dev/null || true
must "no orphan -keyout when -out fails" "[[ ! -e orphelin.pem ]]"
"$B" req -new -newkey ED25519 -noenc -keyout absent/k.pem -subj /CN=x -out sanscle.pem 2> /dev/null || true
must "no -out left when -keyout fails" "[[ ! -e sanscle.pem ]]"
refuse "req -keyout same as -out" "req -new -newkey ED25519 -noenc -keyout same.pem -subj /CN=x -out same.pem"
# -nameopt: comma-separated flag lists, accumulated over repeated options.
openssl req -new -key rk.pem -subj "/C=FR/O=Ex é+OU=a\\/b/CN=n,1" -out nm.csr 2> /dev/null
for nm in utf8 RFC2253 oneline multiline compat "utf8,sep_comma_plus" "esc_2253,sep_comma_plus,dn_rev" \
          "RFC2253,-esc_msb" "oneline,-space_eq" "multiline,oid" "sep_multiline,lname" "oneline, dn_rev" \
          "show_type,sep_comma_plus" "dump_all,sep_comma_plus" dn_rev esc_msb "esc_2254,sep_comma_plus"; do
    same "req -nameopt $nm" "req -in nm.csr -noout -subject -nameopt '$nm'" "req -in nm.csr -noout -subject -nameopt '$nm'"
    same "req -text -nameopt $nm" "req -in nm.csr -noout -text -nameopt '$nm'" "req -in nm.csr -noout -text -nameopt '$nm'"
done
same "req -nameopt repeated" "req -in nm.csr -noout -subject -nameopt oneline -nameopt dn_rev" "req -in nm.csr -noout -subject -nameopt oneline -nameopt dn_rev"
refuse "req -nameopt unknown" "req -in nm.csr -noout -subject -nameopt oneline,bogus"
# x509: identical printing, on openssl and opentls certificates; issuance
# by a CA (openssl and opentls), self-signed, -new, -x509toreq.
openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -noenc -keyout ca.key -subj "/C=FR/O=AC/CN=AC" -days 30 -out ca.pem 2> /dev/null
for alg in "rsa:2048" "ec -pkeyopt ec_paramgen_curve:P-256" ED448 ML-DSA-65; do
    openssl req -new -newkey $alg -noenc -keyout xk.pem -subj "/CN=x/O=Ex" -addext "subjectAltName=DNS:x.example,IP:192.0.2.1" -addext "extendedKeyUsage=serverAuth" -out x.csr 2> /dev/null
    "$B" x509 -req -in x.csr -CA ca.pem -CAkey ca.key -copy_extensions copy -days 5 -out xo.pem 2> /dev/null
    must "openssl verifies opentls-issued $alg" "openssl verify -CAfile ca.pem xo.pem"
    openssl x509 -req -in x.csr -CA ca.pem -CAkey ca.key -copy_extensions copy -out xs.pem 2> /dev/null
    for c in xo.pem xs.pem; do
        for opts in "-text" "-subject -issuer -serial -dates -hash -issuer_hash" "-fingerprint -sha256" \
                    "-fingerprint -sha1" "-fingerprint -sha3-512" "-pubkey" "-ext subjectAltName,extendedKeyUsage" \
                    "-ext authorityKeyIdentifier" "-ext nameConstraints" "-nameopt RFC2253 -subject" "-nameopt oneline -subject -issuer" \
                    "-nameopt multiline -subject" "-nameopt compat -issuer" "-checkend 3600" \
                    "-checkend 99999999"; do
            same "x509 $opts $alg $c" "x509 -in $c -noout $opts" "x509 -in $c -noout $opts"
        done
        same "x509 PEM $alg $c" "x509 -in $c" "x509 -in $c"
        same "x509 DER $alg $c" "x509 -in $c -outform DER | od -An -tx1" "x509 -in $c -outform DER | od -An -tx1"
    done
    "$B" x509 -in xs.pem -outform DER -out xs.der
    same "x509 -inform DER $alg" "x509 -in xs.der -inform DER -noout -subject" "x509 -in xs.der -inform DER -noout -subject"
    same "x509 DER detected $alg" "x509 -in xs.der -noout -serial" "x509 -in xs.der -noout -serial"
    "$B" x509 -req -in x.csr -key xk.pem -out xa.pem 2> /dev/null
    must "self-signed x509 -req -key $alg" "openssl verify -CAfile xa.pem xa.pem"
    "$B" x509 -in xs.pem -x509toreq -key xk.pem -out xr.csr
    must "x509toreq verified by openssl $alg" "openssl req -in xr.csr -verify -noout"
done
rm -f ca.srl
"$B" x509 -req -in x.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out s1.pem 2> /dev/null
"$B" x509 -req -in x.csr -CA ca.pem -CAkey ca.key -CAserial ca.srl -out s2.pem 2> /dev/null
openssl x509 -req -in x.csr -CA ca.pem -CAkey ca.key -CAserial ca.srl -out s3.pem 2> /dev/null
must "consecutive serial numbers (opentls, opentls, openssl)" "[[ \$(openssl x509 -in s3.pem -noout -serial) == serial=\$(cat ca.srl) ]] && python3 -c 'import sys; a,b,c=(int(x.split(\"=\")[1],16) for x in sys.argv[1:]); sys.exit(not (b==a+1 and c==b+1))' \$(openssl x509 -in s1.pem -noout -serial) \$(openssl x509 -in s2.pem -noout -serial) \$(openssl x509 -in s3.pem -noout -serial)"
"$B" x509 -new -key xk.pem -subj /CN=neuf -days 2 -out n.pem
must "x509 -new verified by openssl" "openssl verify -CAfile n.pem n.pem"
openssl req -new -key xk.pem -subj /CN=y -out y.csr 2> /dev/null
refuse "x509 -x509toreq foreign -key" "x509 -in ca.pem -x509toreq -key xk.pem"
refuse "x509 -clrext -copy_extensions copy" "x509 -req -in y.csr -CA ca.pem -CAkey ca.key -clrext -copy_extensions copy"
refuse "x509 -copy_extensions copy -clrext" "x509 -req -in y.csr -CA ca.pem -CAkey ca.key -copy_extensions copy -clrext"
must "x509 -clrext keeps default extensions" "$B x509 -req -in y.csr -CA ca.pem -CAkey ca.key -clrext 2> /dev/null | openssl x509 -noout -ext subjectKeyIdentifier,authorityKeyIdentifier | grep -q 'Authority Key'"
refuse "x509 foreign -CAkey" "x509 -req -in y.csr -CA ca.pem -CAkey xk.pem"
refuse "x509 -sha1 for signing" "x509 -req -in y.csr -CA ca.pem -CAkey ca.key -sha1"
refuse "x509 -subject_hash_old (MD5)" "x509 -in ca.pem -noout -subject_hash_old"
refuse "x509 re-signature" "x509 -in ca.pem -key ca.key"
refuse "x509 -checkend negative" "x509 -in n.pem -noout -checkend -5"
refuse "x509 -checkend expired" "x509 -in n.pem -noout -checkend 99999999"
refuse "x509 -copy_extensions copyall" "x509 -req -in y.csr -CA ca.pem -CAkey ca.key -copy_extensions copyall"
# pkcs12: openssl PFX files (PBMAC1) read back identically; opentls PFX
# files read by openssl; classic MAC, prohibited PBEs and -legacy refused.
# (-iter 2048: the default 600 000 iterations are slow in debug.)
"$B" x509 -req -in x.csr -CA ca.pem -CAkey ca.key -copy_extensions copy -out p.pem 2> /dev/null
openssl pkcs12 -export -pbmac1_pbkdf2 -in p.pem -inkey xk.pem -certfile ca.pem -name "nom é" -passout pass:pw -out o.p12
for opts in "-noenc" "-nokeys" "-nocerts -noenc" "-clcerts -nokeys" "-cacerts -nokeys" "-clcerts -noenc" \
            "-cacerts -noenc" "-noout"; do
    same "pkcs12 $opts" "pkcs12 -in o.p12 -passin pass:pw $opts" "pkcs12 -in o.p12 -passin pass:pw $opts"
done
"$B" pkcs12 -export -in p.pem -inkey xk.pem -certfile ca.pem -name "nom é" -passout pass:pw -iter 2048 -out m.p12
must "mode 0600 pkcs12 -export" "[[ \$(stat -c %a m.p12) == 600 ]]"
same "pkcs12 opentls read back" "pkcs12 -in m.p12 -passin pass:pw -nokeys" "pkcs12 -in m.p12 -passin pass:pw -nokeys"
same "pkcs12 opentls key" "pkcs12 -in m.p12 -passin pass:pw -nocerts -noenc" "pkcs12 -in m.p12 -passin pass:pw -nocerts -noenc"
must "openssl: PBMAC1 SHA-512, AES-128, plaintext certificates" "$B pkcs12 -export -in p.pem -inkey xk.pem -passout pass:pw -iter 2048 -macalg sha512 -keypbe AES-128-CBC -certpbe NONE -out m2.p12 && openssl pkcs12 -in m2.p12 -passin pass:pw -info -noout 2>&1 | grep -q 'PRF: hmacWithSHA512'"
cat p.pem xk.pem ca.pem > tout.pem
"$B" pkcs12 -export -in tout.pem -passout pass:pw -iter 2048 -out t.p12
same "pkcs12 key taken from -in" "pkcs12 -in t.p12 -passin pass:pw -clcerts -nokeys" "pkcs12 -in t.p12 -passin pass:pw -clcerts -nokeys"
"$B" pkcs12 -in o.p12 -passin pass:pw -nocerts -passout pass:k -out pk.pem
must "pkcs12 re-encrypted key read by openssl" "openssl pkey -in pk.pem -passin pass:k -noout && [[ \$(stat -c %a pk.pem) == 600 ]]"
openssl pkcs12 -export -in p.pem -inkey xk.pem -passout pass:pw -out classique.p12
same "pkcs12 -password (read)" "pkcs12 -in o.p12 -password pass:pw -nokeys" "pkcs12 -in o.p12 -password pass:pw -nokeys"
"$B" pkcs12 -export -in p.pem -inkey xk.pem -password pass:pw2 -iter 2048 -out pw.p12
must "pkcs12 -export -password read by openssl" "openssl pkcs12 -in pw.p12 -passin pass:pw2 -noout"
refuse "pkcs12 classic MAC" "pkcs12 -in classique.p12 -passin pass:pw -noout"
refuse "pkcs12 wrong password" "pkcs12 -in o.p12 -passin pass:faux -noout"
refuse "pkcs12 -legacy" "pkcs12 -export -legacy -in p.pem -inkey xk.pem -passout pass:pw"
refuse "pkcs12 -nomac" "pkcs12 -export -nomac -in p.pem -inkey xk.pem -passout pass:pw"
refuse "pkcs12 -keypbe PBE-SHA1-3DES" "pkcs12 -export -keypbe PBE-SHA1-3DES -in p.pem -inkey xk.pem -passout pass:pw"
refuse "pkcs12 -macalg sha1" "pkcs12 -export -macalg sha1 -in p.pem -inkey xk.pem -passout pass:pw"
refuse "pkcs12 key without certificate" "pkcs12 -export -in ca.pem -inkey xk.pem -passout pass:pw"
# Additional coverage: dgst, genpkey, pkey, req, x509, pkcs12 options.
openssl genpkey -algorithm ED25519 -out ed.pem 2> /dev/null
openssl pkey -in ed.pem -pubout -out edpub.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes256 -pass pass:k -out ece.pem 2> /dev/null
openssl pkey -in ece.pem -passin pass:k -pubout -out ecpub.pem
"$B" dgst -sign ed.pem -out ed.sig abc.txt
same "dgst -prverify" "dgst -prverify ed.pem -signature ed.sig abc.txt" "dgst -prverify ed.pem -signature ed.sig abc.txt"
same "dgst -sign -out (Ed25519, deterministic)" "dgst -sign ed.pem -out o1.sig abc.txt && od -An -tx1 o1.sig" "dgst -sign ed.pem -out o2.sig abc.txt && od -An -tx1 o2.sig"
"$B" dgst -sha384 -sign ece.pem -passin pass:k -out ece.sig abc.txt
must "dgst -sign -passin verified by openssl" "openssl dgst -sha384 -verify ecpub.pem -signature ece.sig abc.txt"
same "dgst -out" "dgst -sha256 -out d.txt abc.txt && cat d.txt" "dgst -sha256 -out d.txt abc.txt && cat d.txt"
# genpkey
"$B" genpkey -algorithm ED25519 -outform DER -out g.der
must "genpkey -outform DER read by openssl" "openssl pkey -in g.der -inform DER -noout"
"$B" genpkey -algorithm ED25519 -text -out gtx.pem
must "genpkey -text identical to openssl's text" "diff <(sed -n '/END PRIVATE KEY/,\$p' gtx.pem | tail -n +2) <(openssl pkey -in gtx.pem -noout -text)"
"$B" genpkey -algorithm X25519 -text -out gt.pem
must "genpkey -text output" "grep -q 'BEGIN PRIVATE KEY' gt.pem && grep -q 'X25519 Private-Key' gt.pem"
"$B" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -aes128 -pass pass:a -out g128.pem
must "genpkey -aes128 read by openssl" "openssl pkey -in g128.pem -passin pass:a -noout"
for a in ML-KEM-512 ML-KEM-1024; do
    "$B" genpkey -algorithm $a -out mk.pem
    same "pkey -text $a" "pkey -in mk.pem -noout -text" "pkey -in mk.pem -noout -text"
done
# pkey
refuse "pkey -traditional Ed25519 (no traditional form)" "pkey -in ed.pem -traditional"
openssl genpkey -algorithm RSA -out rsa.pem 2> /dev/null
same "pkey -traditional RSA" "pkey -in rsa.pem -traditional" "pkey -in rsa.pem -traditional"
refuse "pkey encrypted -traditional" "pkey -in rsa.pem -traditional -aes256 -passout pass:x"
openssl pkey -in rsa.pem -outform DER -out rsa.der
same "pkey -inform DER" "pkey -in rsa.der -inform DER" "pkey -in rsa.der -inform DER"
openssl pkey -in rsa.pem -pubout -outform DER -out rsapub.der
same "pkey -pubin -inform DER" "pkey -pubin -in rsapub.der -inform DER" "pkey -pubin -in rsapub.der -inform DER"
"$B" pkey -in ed.pem -aes256 -passout pass:z -outform DER -out ede.der
must "pkey encrypted -outform DER read by openssl" "openssl pkey -in ede.der -inform DER -passin pass:z -noout"
same "pkey encrypted DER read back" "pkey -in ede.der -inform DER -passin pass:z" "pkey -in ede.der -inform DER -passin pass:z"
# req
"$B" req -new -key ed.pem -subj /CN=d -outform DER -out rq.der
same "req -inform DER" "req -in rq.der -inform DER -noout -text" "req -in rq.der -inform DER -noout -text"
same "req -outform DER (Ed25519)" "req -in rq.der -inform DER -outform DER | od -An -tx1" "req -in rq.der -inform DER -outform DER | od -An -tx1"
x509opts="-set_serial 0x1234 -not_before 20260101000000Z -not_after 20270101000000Z"
"$B" req -new -x509 -key ed.pem -subj /CN=d $x509opts -out rx.pem
openssl req -new -x509 -key ed.pem -subj /CN=d $x509opts -out rxo.pem 2> /dev/null
same "req -x509 -text vs openssl (key identifier and signature aside)" "x509 -in rx.pem -noout -text | sed '/Key Identifier/,+1d; /Signature Value/,\$d'" "x509 -in rxo.pem -noout -text | sed '/Key Identifier/,+1d; /Signature Value/,\$d'"
same "req -x509 -set_serial/-not_before/-not_after" "x509 -in rx.pem -noout -serial -dates" "x509 -in rxo.pem -noout -serial -dates"
"$B" req -new -x509 -key ece.pem -passin pass:k -subj /CN=s -sha384 -out r384.pem
must "req -x509 -sha384" "openssl x509 -in r384.pem -noout -text | grep -q ecdsa-with-SHA384"
"$B" req -new -key ece.pem -passin pass:k -subj /CN=s -sha384 -out r384.csr
must "req -sha384 CSR" "openssl req -in r384.csr -noout -text | grep -q ecdsa-with-SHA384 && openssl req -in r384.csr -verify -noout"
openssl req -in rq.der -inform DER -outform DER -out bad.der
python3 -c 'import sys; d=bytearray(open(sys.argv[1],"rb").read()); d[-1]^=1; open(sys.argv[1],"wb").write(d)' bad.der
refuse "req -x509 -in CSR with bad signature" "req -x509 -in bad.der -inform DER -key ed.pem"
refuse "req -verify CSR with bad signature" "req -in bad.der -inform DER -verify -noout"
# x509
openssl req -new -key ed.pem -subj /CN=e -out e.csr 2> /dev/null
"$B" x509 -req -in e.csr -CA ca.pem -CAkey ca.key -addext "keyUsage=critical,digitalSignature" -addext "subjectAltName=DNS:e.example" -out xa1.pem 2> /dev/null
must "x509 -addext" "openssl x509 -in xa1.pem -noout -ext keyUsage,subjectAltName | grep -q DNS:e.example && openssl verify -CAfile ca.pem xa1.pem"
"$B" x509 -req -in e.csr -CA ca.pem -CAkey ca.key -subj /CN=autre $x509opts -out xa2.pem 2> /dev/null
openssl x509 -req -in e.csr -CA ca.pem -CAkey ca.key -subj /CN=autre $x509opts -out xa2o.pem 2> /dev/null
same "x509 -req -subj/-set_serial/-not_before/-not_after" "x509 -in xa2.pem -noout -subject -serial -dates" "x509 -in xa2o.pem -noout -subject -serial -dates"
cat ca.pem ca.key > cakk.pem
"$B" x509 -req -in e.csr -CA cakk.pem -out xa3.pem 2> /dev/null
must "x509 -CA without -CAkey (key in the -CA file)" "openssl verify -CAfile ca.pem xa3.pem"
openssl pkey -in ca.key -aes256 -passout pass:ca -out cae.key
"$B" x509 -req -in e.csr -CA ca.pem -CAkey cae.key -passin pass:ca -out xa4.pem 2> /dev/null
must "x509 encrypted CA key -passin" "openssl verify -CAfile ca.pem xa4.pem"
"$B" x509 -req -in e.csr -signkey ed.pem -out xa5.pem 2> /dev/null
must "x509 -signkey" "openssl verify -CAfile xa5.pem xa5.pem"
openssl pkey -in ca.key -outform DER -out ca.der
"$B" x509 -req -in e.csr -CA ca.pem -CAkey ca.der -CAkeyform DER -out xa6.pem 2> /dev/null
must "x509 -CAkeyform DER" "openssl verify -CAfile ca.pem xa6.pem"
openssl pkey -in ed.pem -outform DER -out ed.der
"$B" x509 -new -key ed.der -keyform DER -subj /CN=k -out xa7.pem
must "x509 -keyform DER" "openssl verify -CAfile xa7.pem xa7.pem"
openssl req -in e.csr -outform DER -out ebad.der
python3 -c 'import sys; d=bytearray(open(sys.argv[1],"rb").read()); d[-1]^=1; open(sys.argv[1],"wb").write(d)' ebad.der
refuse "x509 -req tampered CSR" "x509 -req -in ebad.der -inform DER -CA ca.pem -CAkey ca.key"
# pkcs12
"$B" pkcs12 -export -in p.pem -inkey xk.pem -passout pass:pw -iter 2048 -certpbe AES-192-CBC -out c192.p12
must "pkcs12 -certpbe AES-192-CBC" "openssl pkcs12 -in c192.p12 -passin pass:pw -info -noout 2>&1 | grep -q 'Encrypted data: PBES2, PBKDF2, AES-192-CBC'"
refuse "pkcs12 -export -noenc" "pkcs12 -export -noenc -in p.pem -inkey xk.pem -passout pass:pw"
# pkcs8 (decisions.md §1.26): identical conversions; encrypted PKCS#8 in
# both directions (-iter 2048: 600 000 is slow in debug, checked once).
for alg in "RSA -pkeyopt rsa_keygen_bits:2048" RSA-PSS "EC -pkeyopt ec_paramgen_curve:P-384" ED25519 X448 ML-DSA-65 ML-KEM-768; do
    openssl genpkey -algorithm $alg -out p8.pem 2> /dev/null
    same "pkcs8 -nocrypt $alg" "pkcs8 -in p8.pem -nocrypt" "pkcs8 -in p8.pem -nocrypt"
    same "pkcs8 -nocrypt DER $alg" "pkcs8 -in p8.pem -nocrypt -outform DER | od -An -tx1" "pkcs8 -in p8.pem -nocrypt -outform DER | od -An -tx1"
    same "pkcs8 -topk8 -nocrypt DER $alg" "pkcs8 -topk8 -nocrypt -in p8.pem -outform DER | od -An -tx1" "pkcs8 -topk8 -nocrypt -in p8.pem -outform DER | od -An -tx1"
    openssl pkcs8 -topk8 -in p8.pem -passout pass:pw -out p8o.pem
    same "pkcs8 -passin (openssl file) $alg" "pkcs8 -in p8o.pem -passin pass:pw" "pkcs8 -in p8o.pem -passin pass:pw"
    "$B" pkcs8 -topk8 -in p8.pem -passout pass:pw -iter 2048 -out p8t.pem
    must "mode 0600 pkcs8 $alg" "[[ \$(stat -c %a p8t.pem) == 600 ]]"
    same "pkcs8 -passin (opentls file) $alg" "pkcs8 -in p8t.pem -passin pass:pw" "pkcs8 -in p8t.pem -passin pass:pw"
done
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p8ec.pem 2> /dev/null
same "pkcs8 -traditional EC" "pkcs8 -in p8ec.pem -nocrypt -traditional" "pkcs8 -in p8ec.pem -nocrypt -traditional"
openssl pkcs8 -in p8ec.pem -nocrypt -traditional -out p8trad.pem
same "pkcs8 -topk8 traditional input" "pkcs8 -topk8 -nocrypt -in p8trad.pem" "pkcs8 -topk8 -nocrypt -in p8trad.pem"
refuse "pkcs8 traditional input without -topk8" "pkcs8 -in p8trad.pem -nocrypt"
refuse "pkcs8 plaintext input without -nocrypt" "pkcs8 -in p8ec.pem -passin pass:pw"
refuse "pkcs8 wrong password" "pkcs8 -in p8o.pem -passin pass:bad"
"$B" pkcs8 -topk8 -in p8ec.pem -passout pass:pw -out p8d.pem
must "pkcs8 default 600 000 iterations" "openssl asn1parse -in p8d.pem | grep -q ':0927C0'"
must "openssl reads opentls default pkcs8" "openssl pkey -in p8d.pem -passin pass:pw -noout"
"$B" pkcs8 -topk8 -in p8ec.pem -passout pass:pw -v2 aes-128-cbc -v2prf hmacWithSHA512 -iter 3 -saltlen 8 -outform DER -out p8p.der
must "pkcs8 -v2 -v2prf -saltlen" "openssl asn1parse -inform DER -in p8p.der | grep -q hmacWithSHA512 && openssl asn1parse -inform DER -in p8p.der | grep -q aes-128-cbc"
same "pkcs8 DER encrypted" "pkcs8 -in p8p.der -inform DER -passin pass:pw" "pkcs8 -in p8p.der -inform DER -passin pass:pw"
refuse "pkcs8 -v1" "pkcs8 -topk8 -in p8ec.pem -passout pass:pw -v1 PBE-SHA1-3DES"
refuse "pkcs8 -scrypt" "pkcs8 -topk8 -in p8ec.pem -passout pass:pw -scrypt"
refuse "pkcs8 -v2 des3" "pkcs8 -topk8 -in p8ec.pem -passout pass:pw -v2 des3"
refuse "pkcs8 -v2prf hmacWithSHA1" "pkcs8 -topk8 -in p8ec.pem -passout pass:pw -v2prf hmacWithSHA1"
refuse "pkcs8 -topk8 without -passout" "pkcs8 -topk8 -in p8ec.pem"
refuse "enc" "enc -aes-256-cbc -in abc.txt -pass pass:x"
# paseto (decisions.md §1.24, §1.26): v5.local, v5.public (ML-DSA-87),
# v6.public (ML-DSA-44), keys from genpkey (opentls and openssl).
printf '{"sub":"alice"}' > claims.json
"$B" paseto -genkey -out lk.bin
must "paseto -genkey 32 bytes 0600" "[[ \$(stat -c '%a %s' lk.bin) == '600 32' ]]"
"$B" paseto -encrypt -keyfile lk.bin -in claims.json -footer kid1 -implicit ctx -out tl.txt
must "paseto v5.local header" "grep -q '^v5\.local\.' tl.txt"
must "paseto -decrypt" "[[ \$($B paseto -decrypt -keyfile lk.bin -in tl.txt -footer kid1 -implicit ctx) == \$(cat claims.json) ]]"
refuse "paseto wrong footer" "paseto -decrypt -keyfile lk.bin -in tl.txt -footer kid2 -implicit ctx"
refuse "paseto wrong implicit" "paseto -decrypt -keyfile lk.bin -in tl.txt -footer kid1"
for v in "ML-DSA-87 v5" "ML-DSA-44 v6"; do
    set -- $v
    openssl genpkey -algorithm $1 -out ps.pem 2> /dev/null
    openssl pkey -in ps.pem -pubout -out pp.pem
    "$B" paseto -sign -inkey ps.pem -in claims.json -out tp.txt
    must "paseto $2.public header" "grep -q '^$2\.public\.' tp.txt"
    must "paseto -verify -pubin $2" "[[ \$($B paseto -verify -inkey pp.pem -pubin -in tp.txt) == \$(cat claims.json) ]]"
done
refuse "paseto v5 token with v6 key" "paseto -verify -inkey pp.pem -pubin -in tl.txt"
openssl genpkey -algorithm ML-DSA-65 -out p65.pem 2> /dev/null
refuse "paseto ML-DSA-65 key" "paseto -sign -inkey p65.pem -in claims.json"
refuse "paseto Ed25519 key" "paseto -sign -inkey ed.pem -in claims.json"
printf 'v4.local.AAAA\n' > v4.txt
refuse "paseto v4 token" "paseto -decrypt -keyfile lk.bin -in v4.txt"
# Composite ML-DSA (RFC 10073, decisions.md §1.35): OpenSSL 4.0 has no such
# algorithms, so opentls-only round trips (CA, CSR, issuance, dgst) plus
# OpenSSL's dotted-OID display of the certificate; retired variants refused.
"$B" genpkey -algorithm MLDSA87-ECDSA-P384-SHA512 -out cca.key
"$B" genpkey -algorithm id-MLDSA44-RSA2048-PSS-SHA256 -out cee.key
"$B" req -new -x509 -key cca.key -subj /CN=CompositeCA -days 30 -out cca.pem
"$B" req -new -key cee.key -subj /CN=composite.example -out cee.csr
must "composite req -verify" "$B req -in cee.csr -verify -noout"
"$B" x509 -req -in cee.csr -CA cca.pem -CAkey cca.key -days 10 -out cee.pem 2> /dev/null
same "composite x509 -noout -subject" "x509 -in cee.pem -noout -subject -issuer" "x509 -in cee.pem -noout -subject -issuer"
must "composite certificate OIDs" "openssl x509 -in cee.pem -noout -text | grep -q 'Public Key Algorithm: 1.3.6.1.5.5.7.6.37'"
"$B" pkey -in cee.key -pubout -out cee.pub
"$B" dgst -sign cee.key -out cee.sig abc.txt
must "composite dgst -verify" "$B dgst -verify cee.pub -signature cee.sig abc.txt"
refuse "composite dgst with explicit digest" "dgst -sha256 -sign cee.key abc.txt"
refuse "composite P-521" "genpkey -algorithm MLDSA87-ECDSA-P521-SHA512"
refuse "composite Brainpool" "genpkey -algorithm id-MLDSA65-ECDSA-brainpoolP256r1-SHA512"
echo "cli: $ok checks identical or compliant"
exit $fail

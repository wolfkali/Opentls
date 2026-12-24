"""Builds XMSS / XMSS^MT CA -> EC leaf test chains: OpenSSL makes EC-signed
templates, this script swaps in the stateful-HBS SubjectPublicKeyInfo and
signature algorithm and signs the TBS with the xmss-reference signer."""
import subprocess, sys, os
out, signer = sys.argv[1], sys.argv[2]
def tlv(tag, content):
    n = len(content)
    if n < 128: h = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, 'big'); h = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + h + content
def parse(d):
    tag = d[0]; l = d[1]; i = 2
    if l & 0x80:
        k = l & 0x7f; l = int.from_bytes(d[2:2 + k], 'big'); i = 2 + k
    return tag, d[i:i + l], d[i + l:]
def children(d):
    out = []
    while d:
        tag, c, rest = parse(d); out.append((tag, c)); d = rest
    return out
def enc(items): return b''.join(tlv(t, c) for t, c in items)
OIDS = {'xmss': bytes.fromhex('06082b06010505070622'), 'xmssmt': bytes.fromhex('06082b06010505070623')}
def run(*a, inp=None): return subprocess.run(a, check=True, capture_output=True, input=inp).stdout
def der(pem): return run('openssl', 'x509', '-in', pem, '-outform', 'DER')
for kind, oid_num in (('xmss', '0x01'), ('xmssmt', '0x02')):
    d = os.path.join(out, kind); os.makedirs(d, exist_ok=True)
    p = lambda n: os.path.join(d, n)
    run('openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', p('ca.key'))
    run('openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', p('leaf.key'))
    open(p('ca.ext'), 'w').write('basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n')
    open(p('leaf.ext'), 'w').write('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:leaf.example\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n')
    run('openssl', 'req', '-new', '-x509', '-key', p('ca.key'), '-subj', '/CN=OpenTLS test %s CA' % kind.upper(), '-set_serial', '1',
        '-not_before', '20260101000000Z', '-not_after', '20460101000000Z', '-config', '/dev/null', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-addext', 'subjectKeyIdentifier=hash', '-out', p('ca_ec.pem'))
    run('openssl', 'req', '-new', '-key', p('leaf.key'), '-subj', '/CN=leaf.example', '-config', '/dev/null', '-out', p('leaf.csr'))
    run('openssl', 'x509', '-req', '-in', p('leaf.csr'), '-CA', p('ca_ec.pem'), '-CAkey', p('ca.key'), '-set_serial', '2', '-not_before', '20260101000000Z', '-not_after', '20460101000000Z', '-extfile', p('leaf.ext'), '-out', p('leaf_ec.pem'))
    ca_tbs = children(children(children(der(p('ca_ec.pem')))[0][1])[0][1])
    leaf_tbs = children(children(children(der(p('leaf_ec.pem')))[0][1])[0][1])
    alg = OIDS[kind]
    alg_id = tlv(0x30, alg)
    # The signer prints the (deterministic) public key first.
    pk = run(signer, 'm' if kind == 'xmssmt' else 'x', oid_num).decode().split()[0]
    spki = tlv(0x30, alg_id + tlv(0x03, b'\x00' + bytes.fromhex(pk)))
    def swap(tbs, with_spki):
        items = []
        for i, (t, c) in enumerate(tbs):
            # Fields: [0] version, serial, signature, issuer, validity, subject, spki, [3] exts.
            if i == 2: items.append(alg_id)
            elif i == 6 and with_spki: items.append(spki)
            else: items.append(tlv(t, c))
        return tlv(0x30, b''.join(items))
    ca = swap(ca_tbs, True); leaf = swap(leaf_tbs, False)
    open(p('ca.tbs'), 'wb').write(ca); open(p('leaf.tbs'), 'wb').write(leaf)
    lines = run(signer, 'm' if kind == 'xmssmt' else 'x', oid_num, p('ca.tbs'), p('leaf.tbs')).decode().split()
    assert lines[0] == pk
    for name, tbs, sig in (('ca', ca, lines[1]), ('leaf', leaf, lines[2])):
        cert = tlv(0x30, tbs + alg_id + tlv(0x03, b'\x00' + bytes.fromhex(sig)))
        open(p(name + '.der'), 'wb').write(cert)
        pem = run('openssl', 'x509', '-inform', 'DER', '-in', p(name + '.der'))
        open(os.path.join(out, '%s-%s.pem' % (kind, name)), 'wb').write(pem)
print('ok')

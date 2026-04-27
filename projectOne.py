def int_to_bytes(n, length):
    """Convert an integer to a fixed-length byte sequence."""
    out = [0] * length
    for i in range(length - 1, -1, -1):
        out[i] = n & 0xFF
        n >>= 8
    return bytes(out)


def bytes_to_int(b):
    """Convert a byte sequence back into an integer."""
    n = 0
    for x in b:
        n = (n << 8) | x
    return n


def xor_bytes(a, b):
    """XOR two byte strings together element-wise."""
    return bytes([x ^ y for x, y in zip(a, b)])


def pkcs7_pad(data, block_size=16):
    """Pad data to a multiple of block_size using PKCS7."""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data, block_size=16):
    """Remove PKCS7 padding and return the original data."""
    if not data or len(data) % block_size != 0:
        raise ValueError('Invalid padded data length')
    pad_len = data[-1]
    if pad_len == 0 or pad_len > block_size:
        raise ValueError('Invalid padding')
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError('Invalid padding bytes')
    return data[:-pad_len]


def ascii_bytes(s):
    """Convert an ASCII string to bytes."""
    return bytes([ord(c) for c in s])


def to_hex(b):
    """Convert bytes to a lowercase hex string."""
    h = '0123456789abcdef'
    out = []
    for x in b:
        out.append(h[x >> 4])
        out.append(h[x & 15])
    return ''.join(out)

K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]


def ror(x, n):
    """Rotate right: move bits to the right, wrap around to the left."""
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def sha256(data):
    """Compute SHA-256 hash of the input data."""
    h = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]

    ml = len(data) * 8
    data = data + b'\x80'
    while (len(data) % 64) != 56:
        data += b'\x00'
    data += int_to_bytes(ml, 8)

    for chunk_start in range(0, len(data), 64):
        chunk = data[chunk_start:chunk_start + 64]
        w = [0] * 64
        for i in range(16):
            w[i] = bytes_to_int(chunk[i * 4:(i + 1) * 4])
        for i in range(16, 64):
            s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF

        a, b, c, d, e, f, g, hh = h
        for i in range(64):
            S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)
            ch = (e & f) ^ ((~e) & g)
            temp1 = (hh + S1 + ch + K256[i] + w[i]) & 0xFFFFFFFF
            S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & 0xFFFFFFFF

            hh = g
            g = f
            f = e
            e = (d + temp1) & 0xFFFFFFFF
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & 0xFFFFFFFF

        h = [
            (h[0] + a) & 0xFFFFFFFF,
            (h[1] + b) & 0xFFFFFFFF,
            (h[2] + c) & 0xFFFFFFFF,
            (h[3] + d) & 0xFFFFFFFF,
            (h[4] + e) & 0xFFFFFFFF,
            (h[5] + f) & 0xFFFFFFFF,
            (h[6] + g) & 0xFFFFFFFF,
            (h[7] + hh) & 0xFFFFFFFF,
        ]

    out = b''
    for x in h:
        out += int_to_bytes(x, 4)
    return out


SBOX = [
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
]

RCON = [0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36]


def xtime(x):
    """Multiply by 2 in GF(2^8) with irreducible polynomial x^8 + x^4 + x^3 + x + 1."""
    x <<= 1
    if x & 0x100:
        x ^= 0x11B
    return x & 0xFF


def mul(a, b):
    """Multiply two elements in GF(2^8)."""
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        a = xtime(a)
        b >>= 1
    return res


def sub_word(w):
    """Apply S-box substitution to each byte in a word."""
    return [SBOX[b] for b in w]


def rot_word(w):
    """Rotate a word left by one byte (for key schedule)."""
    return w[1:] + w[:1]


def key_expansion(key16):
    """Expand a 16-byte key into 11 round keys for AES-128."""
    key = list(key16)
    w = []
    for i in range(4):
        w.append(key[4*i:4*i+4])
    for i in range(4, 44):
        temp = w[i-1][:]
        if i % 4 == 0:
            temp = sub_word(rot_word(temp))
            temp[0] ^= RCON[i//4]
        w.append([w[i-4][j] ^ temp[j] for j in range(4)])
    round_keys = []
    for r in range(11):
        round_key = []
        for c in range(4):
            round_key += w[4*r + c]
        round_keys.append(round_key)
    return round_keys


def add_round_key(state, round_key):
    """XOR the state with the round key."""
    for i in range(16):
        state[i] ^= round_key[i]


def sub_bytes(state):
    """Substitute each byte using the S-box."""
    for i in range(16):
        state[i] = SBOX[state[i]]


def shift_rows(state):
    """Shift rows of the state matrix (Offset 1, 2, 3 for rows 1, 2, 3)."""
    # column-major state
    state[1], state[5], state[9], state[13] = state[5], state[9], state[13], state[1]
    state[2], state[6], state[10], state[14] = state[10], state[14], state[2], state[6]
    state[3], state[7], state[11], state[15] = state[15], state[3], state[7], state[11]


def mix_columns(state):
    """Mix columns using the AES mix columns transformation."""
    for c in range(4):
        i = 4*c
        a0, a1, a2, a3 = state[i:i+4]
        state[i+0] = mul(a0,2) ^ mul(a1,3) ^ a2 ^ a3
        state[i+1] = a0 ^ mul(a1,2) ^ mul(a2,3) ^ a3
        state[i+2] = a0 ^ a1 ^ mul(a2,2) ^ mul(a3,3)
        state[i+3] = mul(a0,3) ^ a1 ^ a2 ^ mul(a3,2)


def aes_encrypt_block(block16, key16):
    """Encrypt a single 16-byte block with AES-128."""
    state = list(block16)
    round_keys = key_expansion(key16)
    add_round_key(state, round_keys[0])
    for rnd in range(1, 10):
        sub_bytes(state)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, round_keys[rnd])
    sub_bytes(state)
    shift_rows(state)
    add_round_key(state, round_keys[10])
    return bytes(state)


def aes_ctr_crypt(data, key16, nonce16):
    """Encrypt/decrypt data using AES-CTR mode."""
    out = []
    counter = bytes_to_int(nonce16)
    for i in range(0, len(data), 16):
        block = data[i:i+16]
        keystream = aes_encrypt_block(int_to_bytes(counter, 16), key16)
        out.append(xor_bytes(block, keystream[:len(block)]))
        counter = (counter + 1) & ((1 << 128) - 1)
    return b''.join(out)

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A = 0
B = 7
Gx = 55066263022277343669578718895168534326250603453777594175500187360389116729240
Gy = 32670510020758816978083085130507043184471273380659243275938904335757337482424
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (Gx, Gy)
INF = None


def mod_inv(x, p):
    """Compute modular inverse using Fermat's little theorem."""
    return pow(x, p - 2, p)


def is_on_curve(Pt):
    """Check if a point lies on the secp256k1 curve."""
    if Pt is None:
        return True
    x, y = Pt
    return (y * y - (x * x * x + A * x + B)) % P == 0


def point_add(P1, P2):
    """Add two points on the elliptic curve."""
    if P1 is None:
        return P2
    if P2 is None:
        return P1
    x1, y1 = P1
    x2, y2 = P2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if P1 == P2:
        lam = ((3 * x1 * x1 + A) * mod_inv((2 * y1) % P, P)) % P
    else:
        lam = ((y2 - y1) * mod_inv((x2 - x1) % P, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mult(k, Pt):
    """Multiply a point by a scalar using double-and-add."""
    result = None
    addend = Pt
    while k > 0:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def compress_point(Pt):
    """Compress a point to compact representation (prefix + x coordinate)."""
    x, y = Pt
    prefix = 2 + (y & 1)
    return bytes([prefix]) + int_to_bytes(x, 32)


def kdf_from_shared_point(shared_point):
    """Derive a 16-byte AES key from an ECC shared point."""
    # Very simple KDF: SHA-256 of x||y, first 16 bytes for AES-128
    x, y = shared_point
    material = int_to_bytes(x, 32) + int_to_bytes(y, 32)
    return sha256(material)[:16]


def hybrid_encrypt(plaintext_bytes, receiver_pub, ephemeral_private, nonce16):
    """Encrypt data using ECDH key agreement + AES-CTR."""
    eph_pub = scalar_mult(ephemeral_private, G)
    shared = scalar_mult(ephemeral_private, receiver_pub)
    aes_key = kdf_from_shared_point(shared)
    ciphertext = aes_ctr_crypt(plaintext_bytes, aes_key, nonce16)
    return {
        'ephemeral_public': eph_pub,
        'nonce': nonce16,
        'aes_key': aes_key,
        'ciphertext': ciphertext,
    }


def hybrid_decrypt(ciphertext, receiver_private, eph_pub, nonce16):
    """Decrypt data using ECDH key agreement + AES-CTR."""
    shared = scalar_mult(receiver_private, eph_pub)
    aes_key = kdf_from_shared_point(shared)
    plaintext = aes_ctr_crypt(ciphertext, aes_key, nonce16)
    return plaintext, aes_key


def run_case(name, receiver_private, ephemeral_private, nonce16, message):
    """Run a test case and print results."""
    receiver_pub = scalar_mult(receiver_private, G)
    enc = hybrid_encrypt(message, receiver_pub, ephemeral_private, nonce16)
    dec, recovered_key = hybrid_decrypt(enc['ciphertext'], receiver_private, enc['ephemeral_public'], enc['nonce'])
    ok = dec == message and recovered_key == enc['aes_key']

    print('CASE:', name)
    print('receiver_private =', hex(receiver_private))
    print('receiver_public_compressed =', to_hex(compress_point(receiver_pub)))
    print('ephemeral_private =', hex(ephemeral_private))
    print('ephemeral_public_compressed =', to_hex(compress_point(enc['ephemeral_public'])))
    print('nonce =', to_hex(nonce16))
    print('derived_aes_128_key =', to_hex(enc['aes_key']))
    print('plaintext =', repr(message))
    print('ciphertext_hex =', to_hex(enc['ciphertext']))
    print('decrypted =', repr(dec))
    print('status =', 'PASS' if ok else 'FAIL')
    print('-' * 72)


def main():
    """Run demo test cases with predefined keys and messages."""
    assert is_on_curve(G)

    receiver_private = 0x1DCE8D2EC6184CCA1E6F8B8F4F6A2C5D44E4B71D4C7A4E4D915A05B3A1C9E21
    ephemeral_private_1 = 0xA5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5
    ephemeral_private_2 = 0x123456789ABCDEF123456789ABCDEF123456789ABCDEF123456789ABCDEF1234
    ephemeral_private_3 = 0xBEEF1234BEEF1234BEEF1234BEEF1234BEEF1234BEEF1234BEEF1234BEEF1234

    nonce1 = bytes([0x00] * 15 + [0x01])
    nonce2 = bytes([0x10,0x32,0x54,0x76,0x98,0xba,0xdc,0xfe,0x10,0x32,0x54,0x76,0x98,0xba,0xdc,0xfe])
    nonce3 = bytes([0xff] * 16)

    run_case('YASMIN', receiver_private, ephemeral_private_1, nonce1, ascii_bytes('ZUBAIR'))
    run_case('COMP 424 Project 1', receiver_private, ephemeral_private_2, nonce2, ascii_bytes('ComputerSecurity Systems'))
    run_case('CaliforniaStateUniversityNorthridge', receiver_private, ephemeral_private_3, nonce3, b'')

if __name__ == '__main__':
    main()

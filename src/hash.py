def right_rotate(x, n):
     return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def pad_message(message):
    message = message.encode('utf-8')

    length = len(message) * 8

    message += b'\x80'

    padding = (56 - (len(message) % 64)) % 64
    message += b'\x00' * padding

    message += length.to_bytes(8, byteorder='big')

    return message


H = [
    0x6a09e667,
    0xbb67ae85,
    0x3c6ef372,
    0xa54ff53a,
    0x510e527f,
    0x9b05688c,
    0x1f83d9ab,
    0x5be0cd19
]

def small_sigma0(x):
    return right_rotate(x, 7) ^ right_rotate(x, 18) ^ (x >> 3)

def small_sigma1(x):
    return right_rotate(x, 17) ^ right_rotate(x, 19) ^ (x >> 10)

def message_schedule(block):
    W = []

    for i in range(16):
        word = int.from_bytes(block[i * 4:(i + 1) * 4], byteorder='big')
        W.append(word)

    for i in range(16, 64):
        word = (
            small_sigma1(W[i - 2])
            + W[i - 7]
            + small_sigma0(W[i - 15])
            + W[i - 16]
        ) % (2 ** 32)

        W.append(word)

    return W

def choose(x, y, z):
    return ((x & y) ^ (~x & z)) & 0xFFFFFFFF


def majority(x, y, z):
    return ((x & y) ^ (x & z) ^ (y & z)) & 0xFFFFFFFF

def big_sigma0(x):
    return (right_rotate(x, 2) ^ right_rotate(x, 13) ^ right_rotate(x, 22)) & 0xFFFFFFFF


def big_sigma1(x):
    return (right_rotate(x, 6) ^ right_rotate(x, 11) ^ right_rotate(x, 25)) & 0xFFFFFFFF

K = [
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
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

def compress(H, block):
    W = message_schedule(block)

    a, b, c, d, e, f, g, h = H

    for i in range(64):
        T1 = (h + big_sigma1(e) + choose(e, f, g) + K[i] + W[i]) & 0xFFFFFFFF
        T2 = (big_sigma0(a) + majority(a, b, c)) & 0xFFFFFFFF

        h = g
        g = f
        f = e
        e = (d + T1) & 0xFFFFFFFF
        d = c
        c = b
        b = a
        a = (T1 + T2) & 0xFFFFFFFF

    H[0] = (H[0] + a) & 0xFFFFFFFF
    H[1] = (H[1] + b) & 0xFFFFFFFF
    H[2] = (H[2] + c) & 0xFFFFFFFF
    H[3] = (H[3] + d) & 0xFFFFFFFF
    H[4] = (H[4] + e) & 0xFFFFFFFF
    H[5] = (H[5] + f) & 0xFFFFFFFF
    H[6] = (H[6] + g) & 0xFFFFFFFF
    H[7] = (H[7] + h) & 0xFFFFFFFF

    return H

def sha256(message):
    padded_message = pad_message(message)

    hash_state = H.copy()

    for i in range(0, len(padded_message), 64):
        block = padded_message[i:i + 64]
        hash_state = compress(hash_state, block)

    return ''.join(format(value, '08x') for value in hash_state)


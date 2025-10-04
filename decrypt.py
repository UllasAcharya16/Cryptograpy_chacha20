import struct
import base64

# ------------------ ChaCha20 functions (same as encryption) ------------------
def rotl32(v, n):
    return ((v << n) & 0xffffffff) | (v >> (32 - n))

def quarter_round(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & 0xffffffff
    state[d] ^= state[a]
    state[d] = rotl32(state[d], 16)

    state[c] = (state[c] + state[d]) & 0xffffffff
    state[b] ^= state[c]
    state[b] = rotl32(state[b], 12)

    state[a] = (state[a] + state[b]) & 0xffffffff
    state[d] ^= state[a]
    state[d] = rotl32(state[d], 8)

    state[c] = (state[c] + state[d]) & 0xffffffff
    state[b] ^= state[c]
    state[b] = rotl32(state[b], 7)

def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    constants = b"expand 32-byte k"
    state = list(struct.unpack("<4I", constants)) + \
            list(struct.unpack("<8I", key)) + \
            [counter] + list(struct.unpack("<3I", nonce))
    working = state[:]
    for _ in range(10):
        # Column rounds
        quarter_round(working, 0, 4, 8, 12)
        quarter_round(working, 1, 5, 9, 13)
        quarter_round(working, 2, 6, 10, 14)
        quarter_round(working, 3, 7, 11, 15)
        # Diagonal rounds
        quarter_round(working, 0, 5, 10, 15)
        quarter_round(working, 1, 6, 11, 12)
        quarter_round(working, 2, 7, 8, 13)
        quarter_round(working, 3, 4, 9, 14)
    out_state = [(working[i] + state[i]) & 0xffffffff for i in range(16)]
    return b''.join(struct.pack("<I", w) for w in out_state)

def chacha20_keystream(key: bytes, nonce: bytes, initial_counter: int = 1):
    counter = initial_counter
    while True:
        yield chacha20_block(key, counter, nonce)
        counter = (counter + 1) & 0xffffffff

def chacha20_xor(key: bytes, nonce: bytes, data: bytes, initial_counter: int = 1) -> bytes:
    ks_iter = chacha20_keystream(key, nonce, initial_counter)
    out = bytearray(len(data))
    i = 0
    while i < len(data):
        block = next(ks_iter)
        take = min(64, len(data) - i)
        for j in range(take):
            out[i + j] = data[i + j] ^ block[j]
        i += take
    return bytes(out)

# ------------------ Decryption ------------------
if __name__ == "__main__":
    key = bytes.fromhex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')
    nonce = bytes.fromhex('000000000000000000000002')

    # Load raw ciphertext
    with open("ciphertext.bin", "rb") as f:
        ciphertext = f.read()

    plaintext = chacha20_xor(key, nonce, ciphertext)
    print("Decrypted plaintext:", plaintext.decode("utf-8"))

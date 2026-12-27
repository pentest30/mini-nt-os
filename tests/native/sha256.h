/* SHA-256 (FIPS 180-4), for the probes that check a download (http1.c,
   appbench.c), after app_probe.h. */
#ifndef MINO_SHA256_H
#define MINO_SHA256_H

static const DWORD K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
    0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
    0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
    0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
static const DWORD FIRST[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

static inline DWORD turn(DWORD word, int by)
{
    return word >> by | word << (32 - by);
}

static void hash_block(DWORD state[8], const unsigned char *block)
{
    DWORD w[64], s[8], first, second;
    int i;
    for (i = 0; i < 16; i++) w[i] = __builtin_bswap32(((const DWORD *)block)[i]);
    for (; i < 64; i++)
        w[i] = w[i - 16] + (turn(w[i - 15], 7) ^ turn(w[i - 15], 18) ^ w[i - 15] >> 3) + w[i - 7] +
               (turn(w[i - 2], 17) ^ turn(w[i - 2], 19) ^ w[i - 2] >> 10);
    for (i = 0; i < 8; i++) s[i] = state[i];
    for (i = 0; i < 64; i++) {
        first = s[7] + (turn(s[4], 6) ^ turn(s[4], 11) ^ turn(s[4], 25)) + ((s[4] & s[5]) ^ (~s[4] & s[6])) + K[i] + w[i];
        second = (turn(s[0], 2) ^ turn(s[0], 13) ^ turn(s[0], 22)) + ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
        s[7] = s[6], s[6] = s[5], s[5] = s[4], s[4] = s[3] + first;
        s[3] = s[2], s[2] = s[1], s[1] = s[0], s[0] = first + second;
    }
    for (i = 0; i < 8; i++) state[i] += s[i];
}

/* The hash of what was added so far, under 512 MiB. */
struct sha256 {
    DWORD state[8];
    DWORD length;
    unsigned char block[64];
};

static void sha256_start(struct sha256 *hash)
{
    int i;
    for (i = 0; i < 8; i++) hash->state[i] = FIRST[i];
    hash->length = 0;
}

static void sha256_add(struct sha256 *hash, const unsigned char *bytes, DWORD size)
{
    while (size) {
        DWORD at = hash->length % 64, taken = min(64 - at, size), i;
        if (taken == 64) {
            hash_block(hash->state, bytes);
        } else {
            for (i = 0; i < taken; i++) hash->block[at + i] = bytes[i];
            if (at + taken == 64) hash_block(hash->state, hash->block);
        }
        hash->length += taken;
        bytes += taken;
        size -= taken;
    }
}

/* Ends the hash, and writes it as text. */
static void sha256_end(struct sha256 *hash, char text[65])
{
    static const unsigned char padding[64] = {0x80};
    DWORD length = hash->length, bits[2] = {0, __builtin_bswap32(length << 3)};
    int i;
    sha256_add(hash, padding, 1 + (119 - length % 64) % 64);
    sha256_add(hash, (const unsigned char *)bits, 8);
    for (i = 0; i < 64; i++) text[i] = "0123456789abcdef"[hash->state[i / 8] >> (28 - i % 8 * 4) & 15];
    text[64] = 0;
}

/* Whether the code above gives the example of FIPS 180-4 (56 bytes, whose
   length goes to a second block). */
static BOOL sha256_works(void)
{
    static const char example[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    static const char known[] = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
    struct sha256 hash;
    char text[65];
    int i;
    sha256_start(&hash);
    sha256_add(&hash, (const unsigned char *)example, 56);
    sha256_end(&hash, text);
    for (i = 0; i < 64; i++)
        if (text[i] != known[i]) return FALSE;
    return TRUE;
}

#endif

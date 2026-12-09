// TEA1/TEA2/TEA3/TB5 self tests. The known-answer vectors were captured from this implementation after it
// was verified byte-for-byte against the reference ciphers (500 random cases each); they lock that in.
#include "../core/crypto.h"
#include <cstdio>
#include <cstring>
#include <random>

using namespace tetra;
static int fails = 0;
#define CHECK(c, m) do { if (!(c)) { printf("FAIL: %s\n", m); fails++; } else { printf("ok:   %s\n", m); } } while (0)

// SCK 0123456789ABCDEF0123, carrier 1521, LA 2, CC 1, tn2 fn7 mn13 hn1234
static const uint8_t KAT_TB5[10] = { 0x01, 0x2A, 0x39, 0x26, 0xD6, 0xBB, 0x9A, 0x2B, 0x14, 0xD2 };
static const uint8_t KAT_KS[2][16] = {
    { 0x82, 0xA8, 0xC4, 0xF4, 0x26, 0xC8, 0x21, 0x11, 0x0A, 0x07, 0x84, 0x47, 0xFB, 0xBF, 0x4A, 0xB1 },
    { 0x92, 0x1C, 0x31, 0x43, 0xCC, 0xBE, 0x3F, 0xE4, 0xB6, 0x7A, 0xF7, 0x04, 0x69, 0x02, 0x7D, 0x11 },
};
// TEA2 reference vectors from the published TETRA_crypto tests (Midnight Blue), IV 0x12345678
static const uint8_t KAT_TEA2_ZERO[10] = { 0xA7, 0x98, 0x39, 0xE4, 0xBA, 0x88, 0xEE, 0x54, 0xA0, 0x29 };
static const uint8_t KAT_TEA2_KEY[10]  = { 0x64, 0x70, 0x4E, 0xA9, 0xD7, 0xDC, 0x25, 0x60, 0x81, 0x39 };

int main() {
    uint8_t key[10] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23 };
    uint8_t eck[10];
    tb5(1521, 2, 1, key, eck);
    CHECK(memcmp(eck, KAT_TB5, 10) == 0, "TB5 known-answer");

    uint32_t iv = teaBuildIv(2, 7, 13, 1234, 0);
    CHECK(iv == teaBuildIv(2, 7, 13, 1234, 0), "IV deterministic");
    uint8_t ks[16];
    tea1(iv, eck, 16, ks);
    CHECK(memcmp(ks, KAT_KS[0], 16) == 0, "TEA1 known-answer");
    tea3(iv, eck, 16, ks);
    CHECK(memcmp(ks, KAT_KS[1], 16) == 0, "TEA3 known-answer");

    // TEA2 reference vectors (IV 0x12345678, as used by the published TETRA_crypto test suite)
    uint8_t zeroKey[10] = { 0 };
    uint8_t key2[10] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA };
    uint8_t ks2[10];
    tea2(0x12345678u, zeroKey, 10, ks2);
    CHECK(memcmp(ks2, KAT_TEA2_ZERO, 10) == 0, "TEA2 known-answer (zero key)");
    tea2(0x12345678u, key2, 10, ks2);
    CHECK(memcmp(ks2, KAT_TEA2_KEY, 10) == 0, "TEA2 known-answer (112233445566778899AA)");

    // Different slots give different keystreams (IV actually used)
    uint8_t ksA[8], ksB[8];
    tea1(teaBuildIv(1, 1, 1, 0, 0), eck, 8, ksA);
    tea1(teaBuildIv(2, 1, 1, 0, 0), eck, 8, ksB);
    CHECK(memcmp(ksA, ksB, 8) != 0, "keystream depends on the timeslot");

    // Key parsing
    Cipher c;
    CHECK(c.setKey(Ksg::TEA1, "0123456789ABCDEF0123") && c.active(), "SCK hex parse");
    CHECK(c.setKey(Ksg::TEA1, "01 23 45 67 89 ab cd ef 01 23"), "SCK hex parse with spaces");
    CHECK(!c.setKey(Ksg::TEA1, "0123"), "short key rejected");
    CHECK(!c.setKey(Ksg::TEA1, "0123456789ABCDEF012345"), "long key rejected");

    // Round trip (decrypt twice restores plaintext), control SDU and voice, all three algorithms
    std::mt19937 rng(3);
    const Ksg algs[3] = { Ksg::TEA1, Ksg::TEA2, Ksg::TEA3 };
    const char* algNames[3] = { "TEA1", "TEA2", "TEA3" };
    for (int alg = 0; alg < 3; alg++) {
        Cipher k;
        k.setKey(algs[alg], "DEADBEEF0102030405AA");
        uint8_t sdu[200], orig[200];
        for (int i = 0; i < 200; i++) { sdu[i] = orig[i] = rng() & 1; }
        k.decryptSdu(sdu, 200, 2, 7, 13, 1234, 1521, 2, 1, 216);
        bool changed = memcmp(sdu, orig, 200) != 0;
        k.decryptSdu(sdu, 200, 2, 7, 13, 1234, 1521, 2, 1, 216);
        char msg[64];
        snprintf(msg, sizeof(msg), "%s SDU round trip (2nd half slot)", algNames[alg]);
        CHECK(changed && memcmp(sdu, orig, 200) == 0, msg);

        uint8_t voice[274], vorig[274];
        for (int i = 0; i < 274; i++) { voice[i] = vorig[i] = rng() & 1; }
        k.decryptVoice(voice, 3, 1, 5, 99, 1521, 2, 1);
        bool vch = memcmp(voice, vorig, 274) != 0;
        k.decryptVoice(voice, 3, 1, 5, 99, 1521, 2, 1);
        snprintf(msg, sizeof(msg), "%s voice round trip", algNames[alg]);
        CHECK(vch && memcmp(voice, vorig, 274) == 0, msg);
    }

    printf("%s (%d failures)\n", fails ? "FAILED" : "ALL PASSED", fails);
    return fails ? 1 : 0;
}

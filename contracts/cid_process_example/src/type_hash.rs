//! Single-block CKB BLAKE2b-256 for packed 85-byte TYPE_ID candidates.
//!
//! The fixed length avoids the general hasher's initialization, buffering and
//! finalization on every indexed cell. Live authentication uses ckb-hash.

const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

// RFC 7693 parameter block: 32-byte output, no key, fanout and depth 1.
// The last two words hold CKB's 16-byte personalization.
const INITIAL: [u64; 8] = [
    IV[0] ^ 0x0101_0020,
    IV[1],
    IV[2],
    IV[3],
    IV[4],
    IV[5],
    IV[6] ^ u64::from_le_bytes(*b"ckb-defa"),
    IV[7] ^ u64::from_le_bytes(*b"ult-hash"),
];

pub fn candidate_hash(script: &[u8; 85]) -> [u8; 32] {
    let (words, tail) = script.as_chunks::<8>();
    let mut message = [0; 16];
    for (dst, src) in message.iter_mut().zip(words) {
        *dst = u64::from_le_bytes(*src);
    }
    message[10] = u64::from_le_bytes([tail[0], tail[1], tail[2], tail[3], tail[4], 0, 0, 0]);

    // The byte counter is 85 and the single block is final.
    let mut v = [
        INITIAL[0],
        INITIAL[1],
        INITIAL[2],
        INITIAL[3],
        INITIAL[4],
        INITIAL[5],
        INITIAL[6],
        INITIAL[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        IV[4] ^ 85,
        IV[5],
        !IV[6],
        IV[7],
    ];
    // RFC 7693 compression. Literal indices let the compiler eliminate
    // message schedule loads and keep the working state in registers.
    macro_rules! mix {
        ($a:literal, $b:literal, $c:literal, $d:literal, $x:literal, $y:literal) => {
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add(message[$x]);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(32);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(24);
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add(message[$y]);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(16);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(63);
        };
    }
    macro_rules! round {
        ($s0:literal, $s1:literal, $s2:literal, $s3:literal,
         $s4:literal, $s5:literal, $s6:literal, $s7:literal,
         $s8:literal, $s9:literal, $s10:literal, $s11:literal,
         $s12:literal, $s13:literal, $s14:literal, $s15:literal) => {
            mix!(0, 4, 8, 12, $s0, $s1);
            mix!(1, 5, 9, 13, $s2, $s3);
            mix!(2, 6, 10, 14, $s4, $s5);
            mix!(3, 7, 11, 15, $s6, $s7);
            mix!(0, 5, 10, 15, $s8, $s9);
            mix!(1, 6, 11, 12, $s10, $s11);
            mix!(2, 7, 8, 13, $s12, $s13);
            mix!(3, 4, 9, 14, $s14, $s15);
        };
    }
    round!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    round!(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3);
    round!(11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4);
    round!(7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8);
    round!(9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13);
    round!(2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9);
    round!(12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11);
    round!(13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10);
    round!(6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5);
    round!(10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0);
    round!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    round!(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3);

    let mut digest = [0; 32];
    for (i, dst) in digest.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        *dst = (INITIAL[i] ^ v[i] ^ v[i + 8]).to_le_bytes();
    }
    digest
}

//! Deterministic mutation fuzz test for the PE32/PE32+ header parser.
//! Ensures malformed, truncated, and corrupted binaries return structured errors
//! without panicking or integer-overflowing.

use std::path::Path;

use rill_bridge_wine::pe::parse_pe_bytes;

struct XorShift64(u64);
impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_usize(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next_u64() as usize) % max
        }
    }
}

fn seed_pe64() -> Vec<u8> {
    let mut buf = vec![0u8; 0x40 + 4 + 20 + 112];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    buf[0x40..0x44].copy_from_slice(b"PE\0\0");
    let coff = 0x44;
    buf[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    buf[coff + 16..coff + 18].copy_from_slice(&112u16.to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x0002u16.to_le_bytes());
    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes());
    buf
}

#[test]
fn fuzz_pe_parser_2048_mutated_inputs_no_panic() {
    let mut rng = XorShift64(0xdead_beef_1234_5678);
    let seed = seed_pe64();

    // Every prefix length truncation must fail gracefully without panicking.
    let fuzz_path = Path::new("fuzz.exe");
    for len in 0..seed.len() {
        let _ = parse_pe_bytes(&seed[..len], len as u64, fuzz_path);
    }

    // 2,048 mutated/corrupted buffers including extreme e_lfanew values.
    for i in 0..2048 {
        let mut buf = seed.clone();
        if i % 16 == 0 {
            buf[0x3c..0x40].copy_from_slice(&(u32::MAX - (i as u32)).to_le_bytes());
        } else {
            let flips = 1 + rng.next_usize(12);
            for _ in 0..flips {
                let idx = rng.next_usize(buf.len());
                buf[idx] = (rng.next_u64() & 0xff) as u8;
            }
        }
        let _ = parse_pe_bytes(&buf, buf.len() as u64, fuzz_path);
    }
}

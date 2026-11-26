use constant_time_eq::constant_time_eq;
pub mod ascon;

/// Fixed initial state for the toy hash. Any constant works.
const IV: u64 = 0x0123_4567_89ab_cdef;
const ROUNDS: usize = 32;

/// MD padding: 0x80, zeros, then the length in bits (big-endian u64).
fn pad(message_len_bytes: usize) -> Vec<u8> {
    let mut padding: Vec<u8> = Vec::new();
    
    // Add one byte after the message
    padding.push(0x80);

    // Add the remaining 0 bytes
    while (message_len_bytes + padding.len() + 8) % 16 != 0 {
        padding.push(0x00);
    }
    
    // Fill in the length as 8 bytes at the end
    let len_bytes = ((message_len_bytes as u64) * 8).to_be_bytes();
    padding.extend_from_slice(&len_bytes);


    padding
}

/// Toy 64-bit ARX block cipher, 32 rounds.
fn encrypt(key: &[u8; 16], mut state: u64, rounds: usize) -> u64 {
    let bytes_a: [u8; 8] = key[0..8].try_into().unwrap();
    let bytes_b: [u8; 8] = key[8..16].try_into().unwrap();

    let key_int_a = u64::from_be_bytes(bytes_a);
    let key_int_b = u64::from_be_bytes(bytes_b);
    let subkeys = [key_int_a, key_int_b];

    for round in 0..rounds {
        let k = subkeys[round % 2];

        // Mix in the round key; addition makes the cipher non-linear
        state = state.wrapping_add(k);
        // Spread each bit's influence to a bit 7 positions away
        state ^= state.rotate_left(7);
        // Round number makes every round different (prevents slide attacks)
        state ^= round as u64;
    }
    state
}


/// Davies–Meyer: E_M(H) ⊕ H.
fn compress(state: u64, block: &[u8; 16], rounds: usize) -> u64 {
    encrypt(block, state, rounds) ^ state
} 

/// Merkle–Damgård loop from any start state; `length` is used for padding.
fn hash_from(mut state: u64, data: &[u8], length: usize, rounds: usize) -> u64 {
    let mut padded_input = data.to_vec();
    padded_input.extend_from_slice(&pad(length));

    let blocks = padded_input.chunks_exact(16);
    for block in blocks {
        state = compress(state, block.try_into().unwrap(), rounds);
    }
    state
}


/// Naive MAC: H(K || M). Vulnerable to length extension.
pub fn mac(key: &[u8], msg: &[u8]) -> u64 {
    mac_with_rounds(key, msg, ROUNDS)
}

/// The same MAC with a chosen number of cipher rounds (for weaker targets)
pub fn mac_with_rounds(key: &[u8], msg: &[u8], rounds:usize) -> u64 {
    let mut data = key.to_vec();
    data.extend_from_slice(msg);
    hash_from(IV, &data, data.len(), rounds)
}

/// Constant-time tag check.
pub fn verify_mac(key: &[u8], msg: &[u8], tag: u64) -> bool {
    constant_time_eq(&mac(key, msg).to_be_bytes(), &tag.to_be_bytes())
}

/// Forges a tag for msg || glue || extra without the key.
pub fn forge(msg: &[u8], tag: u64, key_len: usize, extra: &[u8]) -> (Vec<u8>, u64) {
    let glue = pad(key_len + msg.len());
    let mut ext = msg.to_vec();
    ext.extend_from_slice(&glue);
    ext.extend_from_slice(extra);
    let forged_msg = ext;
    let forged_tag = hash_from(tag, extra, key_len + forged_msg.len(), ROUNDS);

    (forged_msg, forged_tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad_works() {
        let result = pad(5);
        assert_eq!(result, vec![0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x28]);    
    }

    #[test]
    fn padding_matches_worked_example() {
        assert_eq!(pad(25).len(), 23);
        assert_eq!(pad(56).len(), 24);
        assert_eq!(&pad(25)[15..], &200u64.to_be_bytes());
        assert_eq!(&pad(56)[16..], &448u64.to_be_bytes());
    }

    #[test]
    fn altered_message_or_tag_fails() {
        let key = b"thisisnosecretkey";
        let msg = b"helloworld";
        let tag = mac(key, msg);

        assert!(verify_mac(key, msg, tag));
        assert!(!verify_mac(key, b"helloworlD", tag));
        for bit in 0..64 {
            assert!(!verify_mac(key, msg, tag ^ (1 << bit)), "bit={bit}");
        }
    }


    #[test]
    fn forgery_works_for_all_short_lengths() {
        let extra = b"&admin=1";
        for key_len in 0..=40usize {
            for msg_len in 0..=40usize {
                let key: Vec<u8> = (0..key_len).map(|i| (i * 7 + 3) as u8).collect();
                let msg: Vec<u8> = (0..msg_len).map(|i| b'a' + (i % 26) as u8).collect();

                let tag = mac(&key, &msg);
                let (forged_msg, forged_tag) = forge(&msg, tag, key_len, extra);
                let ctx = format!("key_len={key_len}, msg_len={msg_len}");

                assert!(forged_msg.starts_with(&msg), "{ctx}");
                assert!(forged_msg.ends_with(extra), "{ctx}");
                assert_ne!(forged_msg, msg, "{ctx}");
                assert_eq!((key_len + forged_msg.len() - extra.len()) % 16, 0, "{ctx}");
                assert!(verify_mac(&key, &forged_msg, forged_tag), "{ctx}");
            }
        }
    }

    #[test]
    fn forgery_with_wrong_key_length_fails() {
        let key = [0x42u8; 16];
        let msg = b"amount=10";
        let tag = mac(&key, msg);

        for guess in [15, 17] {
            let (forged_msg, forged_tag) = forge(msg, tag, guess, b"&admin=1");
            assert!(!verify_mac(&key, &forged_msg, forged_tag), "guess={guess}");
        }
    }
}

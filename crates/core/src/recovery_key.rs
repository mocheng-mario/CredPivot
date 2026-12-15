use crate::crypto::{random_secret, VMK_LEN};
use crate::error::{CoreError, Result};
use zeroize::Zeroizing;

// Preserve the original encoder's first 32 symbols, including U. Z was never emitted.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTUVWXY";
const PAYLOAD_LEN: usize = (VMK_LEN * 8 + 4) / 5;

fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc = 0xFFFFu16;
    for b in data {
        crc ^= u16::from(*b) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn encode_base32(data: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity((data.len() * 8 + 4) / 5));
    let mut buffer = 0u32;
    let mut bits = 0;
    for byte in data {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1F) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

fn decode_base32(s: &str) -> Result<Zeroizing<[u8; VMK_LEN]>> {
    if s.len() != PAYLOAD_LEN {
        return Err(CoreError::format("recovery secret length"));
    }
    let mut out = Zeroizing::new([0u8; VMK_LEN]);
    let mut written = 0;
    let mut buffer = 0u32;
    let mut bits = 0;
    for ch in s.bytes() {
        let v = ALPHABET
            .iter()
            .position(|&c| c == ch)
            .ok_or_else(|| CoreError::format("invalid recovery key character"))?;
        buffer = (buffer << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[written] = (buffer >> bits) as u8;
            written += 1;
        }
    }
    if buffer & ((1 << bits) - 1) != 0 {
        return Err(CoreError::format("noncanonical recovery key padding"));
    }
    Ok(out)
}

/// 生成 256-bit 恢复秘密及人类可读串（带 CRC16 校验）。
pub fn generate() -> (Zeroizing<[u8; VMK_LEN]>, String) {
    let secret = random_secret();
    let display = format_display(secret.as_ref());
    (secret, display)
}

pub fn format_display(secret: &[u8]) -> String {
    let payload = encode_base32(secret);
    let crc = crc16_ccitt(payload.as_bytes());
    let mut display = String::with_capacity(payload.len() + (payload.len() + 4) / 5 + 5);
    for (index, ch) in payload.chars().enumerate() {
        if index > 0 && index % 5 == 0 {
            display.push('-');
        }
        display.push(ch);
    }
    display.push_str(&format!("-{:04X}", crc));
    display
}

pub fn parse_display(s: &str) -> Result<Zeroizing<[u8; VMK_LEN]>> {
    // Normalize before checking CRC; both payload and checksum may be pasted in lowercase.
    let normalized = Zeroizing::new(s.trim().to_ascii_uppercase());
    let (groups, check) = normalized
        .rsplit_once('-')
        .ok_or_else(|| CoreError::format("recovery key too short"))?;
    if check.len() != 4 {
        return Err(CoreError::format("bad recovery checksum"));
    }
    let payload = Zeroizing::new(groups.replace('-', ""));
    let expected = format!("{:04X}", crc16_ccitt(payload.as_bytes()));
    if expected != check {
        return Err(CoreError::format("recovery checksum mismatch"));
    }
    decode_base32(&payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_checksum(payload: &str) -> String {
        format!("{}-{:04X}", payload, crc16_ccitt(payload.as_bytes()))
    }

    #[test]
    fn legacy_alphabet_mapping_is_frozen() {
        let legacy = b"0123456789ABCDEFGHJKMNPQRSTUVWXYZ";
        assert_eq!(ALPHABET, &legacy[..32]);
        for index in 0..32u8 {
            assert_eq!(
                encode_base32(&[index << 3]).as_bytes()[0],
                legacy[index as usize]
            );
        }
        // Legacy index 31 is Y, not Crockford's Z; the loop above also pins U.
        let secret = [0xff; VMK_LEN];
        let display = format_display(&secret);
        assert_eq!(
            display,
            "YYYYY-YYYYY-YYYYY-YYYYY-YYYYY-YYYYY-YYYYY-YYYYY-YYYYY-YYYYY-YG-A6A5"
        );
        assert_eq!(*parse_display(&display).unwrap(), secret);
    }

    #[test]
    fn lowercase_mixed_case_and_outer_whitespace_are_accepted() {
        let (secret, display) = generate();
        assert_eq!(
            *parse_display(&display.to_ascii_lowercase()).unwrap(),
            *secret
        );
        let mixed: String = display
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c.to_ascii_lowercase()
                } else {
                    c
                }
            })
            .collect();
        assert_eq!(*parse_display(&format!(" \n{mixed}\t ")).unwrap(), *secret);
    }

    #[test]
    fn invalid_symbols_lengths_padding_and_checksum_are_rejected() {
        for symbol in ['Z', 'I', 'L', 'O', 'é'] {
            let payload = format!("{symbol}{}", "0".repeat(PAYLOAD_LEN - 1));
            assert!(parse_display(&with_checksum(&payload)).is_err());
        }
        for len in [0, 1, 51, 53, 54] {
            assert!(parse_display(&with_checksum(&"0".repeat(len))).is_err());
        }
        let noncanonical = format!("{}1", "0".repeat(PAYLOAD_LEN - 1));
        assert!(parse_display(&with_checksum(&noncanonical)).is_err());
        assert!(parse_display(&format!("{}-0000", "0".repeat(PAYLOAD_LEN))).is_err());
        assert!(parse_display("no-separator-or-valid-checksum").is_err());
    }
}

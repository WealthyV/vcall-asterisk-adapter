//! Taiwan phone-number normalization used by the AMI originate path.
//! VCall normally validates before calling the Adapter; this keeps the direct
//! Adapter API fail-closed when it is used by another client.

pub fn validated_number(number: &str) -> Result<String, ()> {
    let number: String = number
        .chars()
        .filter(|character| *character != '-' && !character.is_whitespace())
        .collect();
    let valid = match number.as_bytes() {
        [b'2'..=b'9', tail @ ..] => tail.len() == 7,
        [b'0', b'8', b'0', b'0', tail @ ..] if tail.len() == 6 => true,
        [b'0', b'2'..=b'9', tail @ ..] => matches!(tail.len(), 7 | 8),
        [b'1', tail @ ..] => (2..=4).contains(&tail.len()),
        _ => false,
    };
    if !valid || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    if matches!(number.as_str(), "110" | "112" | "113" | "119") {
        return Err(());
    }
    Ok(number)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_taiwan_numbers_and_rejects_emergency_numbers() {
        for number in ["0223456789", "0912345678", "0800123456", "1234"] {
            assert!(validated_number(number).is_ok(), "{number}");
        }
        for number in ["110", "119", "12", "123456", "0223456", "abc"] {
            assert!(validated_number(number).is_err(), "{number}");
        }
    }
}

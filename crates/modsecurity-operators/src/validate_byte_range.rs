//! The `@validateByteRange` operator: matches when the input holds a byte
//! outside the allowed values and ranges.

use crate::{Context, Operator, Param};

#[derive(Debug)]
pub struct ValidateByteRange {
    param: Param,
    /// Whether each byte value is accepted.
    accepted: [bool; 256],
}

impl ValidateByteRange {
    pub fn new(param: Param) -> Result<Self, String> {
        let mut accepted = [false; 256];
        // Comma separated list of ranges (empty pieces fail to convert).
        for range in param.literal.split(|&c| c == b',') {
            Self::add_range(&mut accepted, range)?;
        }
        Ok(ValidateByteRange { param, accepted })
    }

    /// Adds `N` or `N-M` to `accepted`.
    fn add_range(accepted: &mut [bool; 256], range_representation: &[u8]) -> Result<(), String> {
        // A number in decimal digits, with white space around it allowed
        // (`37-102, 127-255`); `byte` checks that it fits a byte.
        let number = |text: &[u8]| {
            let trimmed = std::str::from_utf8(text.trim_ascii()).ok();
            let digits = trimmed.filter(|t| !t.is_empty() && t.bytes().all(|c| c.is_ascii_digit()));
            digits
                .map(|t| t.parse::<u64>().unwrap_or(u64::MAX))
                .ok_or_else(|| format!("Not able to convert '{}' into a number", String::from_utf8_lossy(text)))
        };
        let byte = |n: u64, what: &str| u8::try_from(n).map_err(|_| format!("Invalid {what} value: {n}"));

        let Some(pos) = range_representation.iter().position(|&c| c == b'-') else {
            let value = byte(number(range_representation)?, "byte")?;
            accepted[usize::from(value)] = true;
            return Ok(());
        };
        let (start, end) = (number(&range_representation[..pos])?, number(&range_representation[pos + 1..])?);
        let (start, end) = (byte(start, "range start")?, byte(end, "range end")?);
        if start > end {
            return Err(format!("Invalid range: {}-{}", start, end));
        }
        accepted[usize::from(start)..=usize::from(end)].fill(true);
        Ok(())
    }
}

impl Operator for ValidateByteRange {
    fn name(&self) -> &'static str {
        "ValidateByteRange"
    }

    fn param(&self) -> Option<&Param> {
        Some(&self.param)
    }

    fn evaluate(&self, cx: &mut dyn Context, input: &[u8]) -> bool {
        let mut out_of_range = false;
        for (i, &x) in input.iter().enumerate() {
            if !self.accepted[usize::from(x)] {
                cx.offset(i, 1);
                out_of_range = true;
            }
        }
        out_of_range
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::eval;

    fn op(p: &str) -> Result<ValidateByteRange, String> {
        ValidateByteRange::new(Param::from_text(p))
    }

    #[test]
    fn ranges() {
        let o = op("10,13,32-126").unwrap();
        assert!(!eval(&o, b"Hello World\r\n"));
        assert!(eval(&o, b"\x01"));
        assert_eq!(op("1-300").unwrap_err(), "Invalid range end value: 300");
        assert_eq!(op("20-10").unwrap_err(), "Invalid range: 20-10");
        assert_eq!(op("x").unwrap_err(), "Not able to convert 'x' into a number");
        assert_eq!(op("256").unwrap_err(), "Invalid byte value: 256");
        assert_eq!(op("1,").unwrap_err(), "Not able to convert '' into a number");
    }
}

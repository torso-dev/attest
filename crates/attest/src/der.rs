//! A small DER reader: enough of ASN.1 to walk certificates and Android's key description.
//!
//! Lenient where real devices are known to be sloppy (a `BOOLEAN` true that isn't `0xFF`,
//! fractional seconds in a time), strict about lengths and bounds. Nothing here allocates.

use crate::error::{Error, Result};

/// The class bits of a tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    Universal,
    Application,
    Context,
    Private,
}

/// One tag-length-value element.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub class: Class,
    pub constructed: bool,
    pub tag: u32,
    /// The contents, without the tag and length.
    pub value: &'a [u8],
    /// The whole element, tag and length included.
    pub raw: &'a [u8],
}

pub(crate) const BOOLEAN: u32 = 1;
pub(crate) const INTEGER: u32 = 2;
pub(crate) const BIT_STRING: u32 = 3;
pub(crate) const OCTET_STRING: u32 = 4;
pub(crate) const OID: u32 = 6;
pub(crate) const ENUMERATED: u32 = 10;
pub(crate) const SEQUENCE: u32 = 16;
pub(crate) const SET: u32 = 17;
pub(crate) const UTC_TIME: u32 = 23;
pub(crate) const GENERALIZED_TIME: u32 = 24;

impl<'a> Tlv<'a> {
    /// Whether this is the universal type `tag`.
    pub fn is(&self, tag: u32) -> bool {
        self.class == Class::Universal && self.tag == tag
    }

    /// Fails unless this is the universal type `tag`.
    pub fn expect(self, tag: u32, what: &str) -> Result<Self> {
        if self.is(tag) {
            Ok(self)
        } else {
            Err(Error::malformed(format!("{what}: unexpected ASN.1 type")))
        }
    }

    /// A reader over a constructed element's contents.
    pub fn reader(&self) -> Reader<'a> {
        Reader::new(self.value)
    }

    /// A non-negative `INTEGER` or `ENUMERATED` that fits in a `u64`.
    pub fn uint(&self, what: &str) -> Result<u64> {
        if !(self.is(INTEGER) || self.is(ENUMERATED)) {
            return Err(Error::malformed(format!("{what}: not an integer")));
        }
        uint(self.value, what)
    }

    /// A `BOOLEAN`. Any non-zero byte is true: some devices encode true as `0x01`.
    pub fn boolean(&self, what: &str) -> Result<bool> {
        if !self.is(BOOLEAN) || self.value.len() != 1 {
            return Err(Error::malformed(format!("{what}: not a boolean")));
        }
        Ok(self.value[0] != 0)
    }

    /// An `OCTET STRING`'s bytes.
    pub fn octets(&self, what: &str) -> Result<&'a [u8]> {
        Ok(self.expect(OCTET_STRING, what)?.value)
    }

    /// A `BIT STRING`'s bytes. Only whole bytes (no unused bits) are accepted.
    pub fn bits(&self, what: &str) -> Result<&'a [u8]> {
        let v = self.expect(BIT_STRING, what)?.value;
        match v.split_first() {
            Some((0, rest)) => Ok(rest),
            _ => Err(Error::malformed(format!(
                "{what}: bit string with unused bits"
            ))),
        }
    }
}

/// A non-negative big-endian integer's content bytes as a `u64`.
pub(crate) fn uint(bytes: &[u8], what: &str) -> Result<u64> {
    if bytes.is_empty() || bytes[0] & 0x80 != 0 {
        return Err(Error::malformed(format!(
            "{what}: negative or empty integer"
        )));
    }
    let trimmed = strip_leading_zeros(bytes);
    if trimmed.len() > 8 {
        return Err(Error::malformed(format!("{what}: integer too large")));
    }
    Ok(trimmed
        .iter()
        .fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
}

/// `bytes` without leading zero bytes (an integer's sign padding).
pub(crate) fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    &bytes[first..]
}

/// Lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

/// Reads elements one after another from a buffer.
#[derive(Debug, Clone)]
pub(crate) struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    /// The next element, or an error if there is none or it overruns the buffer.
    pub fn read(&mut self, what: &str) -> Result<Tlv<'a>> {
        let bad = || Error::malformed(format!("{what}: truncated or invalid DER"));
        let start = self.pos;
        let first = *self.data.get(self.pos).ok_or_else(bad)?;
        self.pos += 1;
        let class = match first >> 6 {
            0 => Class::Universal,
            1 => Class::Application,
            2 => Class::Context,
            _ => Class::Private,
        };
        let constructed = first & 0x20 != 0;
        let mut tag = u32::from(first & 0x1f);
        if tag == 0x1f {
            // High tag number: base-128, most significant group first.
            tag = 0;
            loop {
                let b = *self.data.get(self.pos).ok_or_else(bad)?;
                self.pos += 1;
                if tag > (u32::MAX >> 7) {
                    return Err(bad());
                }
                tag = (tag << 7) | u32::from(b & 0x7f);
                if b & 0x80 == 0 {
                    break;
                }
            }
        }
        let len_byte = *self.data.get(self.pos).ok_or_else(bad)?;
        self.pos += 1;
        let len = if len_byte & 0x80 == 0 {
            usize::from(len_byte)
        } else {
            let n = usize::from(len_byte & 0x7f);
            // 0x80 is BER's indefinite length, which DER forbids.
            if n == 0 || n > 4 {
                return Err(bad());
            }
            let mut len = 0usize;
            for _ in 0..n {
                let b = *self.data.get(self.pos).ok_or_else(bad)?;
                self.pos += 1;
                len = (len << 8) | usize::from(b);
            }
            len
        };
        let end = self.pos.checked_add(len).ok_or_else(bad)?;
        if end > self.data.len() {
            return Err(bad());
        }
        let value = &self.data[self.pos..end];
        self.pos = end;
        Ok(Tlv {
            class,
            constructed,
            tag,
            value,
            raw: &self.data[start..end],
        })
    }

    /// The next element without consuming it, if there is one.
    pub fn peek(&self) -> Option<Tlv<'a>> {
        self.clone().read("").ok()
    }
}

/// Parses a single element that must fill `data` exactly.
pub(crate) fn parse_one<'a>(data: &'a [u8], what: &str) -> Result<Tlv<'a>> {
    let mut r = Reader::new(data);
    let tlv = r.read(what)?;
    if !r.is_empty() {
        return Err(Error::malformed(format!("{what}: trailing data")));
    }
    Ok(tlv)
}

/// A `UTCTime` or `GeneralizedTime` as seconds since the Unix epoch.
pub(crate) fn time(tlv: &Tlv<'_>, what: &str) -> Result<i64> {
    let bad = || Error::malformed(format!("{what}: invalid time"));
    let s = std::str::from_utf8(tlv.value).map_err(|_| bad())?;
    let (year, rest) = if tlv.is(UTC_TIME) {
        let yy = digits(s.get(0..2).ok_or_else(bad)?).ok_or_else(bad)?;
        // RFC 5280: two-digit years 50–99 are 19xx, 00–49 are 20xx.
        (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
    } else if tlv.is(GENERALIZED_TIME) {
        (
            digits(s.get(0..4).ok_or_else(bad)?).ok_or_else(bad)?,
            &s[4..],
        )
    } else {
        return Err(bad());
    };
    let field = |i: usize| -> Result<i64> { rest.get(i..i + 2).and_then(digits).ok_or_else(bad) };
    let (month, day, hour, minute, second) =
        (field(0)?, field(2)?, field(4)?, field(6)?, field(8)?);
    // What follows the seconds: optional fractional seconds, then `Z`.
    let tail = &rest[10..];
    let tail = tail
        .strip_prefix('.')
        .map_or(tail, |t| t.trim_start_matches(|c: char| c.is_ascii_digit()));
    if tail != "Z"
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(bad());
    }
    Ok(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

fn digits(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Days from 1970-01-01 to the given date in the proleptic Gregorian calendar (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, u8::try_from(value.len()).unwrap()];
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn reads_times() {
        let utc = tlv(0x17, b"700101000000Z");
        let t = parse_one(&utc, "t").unwrap();
        assert_eq!(time(&t, "t").unwrap(), 0);
        let gen_time = tlv(0x18, b"21060207062815Z");
        let t = parse_one(&gen_time, "t").unwrap();
        assert_eq!(time(&t, "t").unwrap(), 4_294_967_295);
        let frac = tlv(0x18, b"20240229120000.5Z");
        let t = parse_one(&frac, "t").unwrap();
        assert_eq!(time(&t, "t").unwrap(), 1_709_208_000);
        let bad = tlv(0x17, b"701301000000Z");
        assert!(time(&parse_one(&bad, "t").unwrap(), "t").is_err());
    }

    #[test]
    fn reads_high_tag_numbers() {
        // [709] EXPLICIT, constructed, context class: 0xBF 0x85 0x45.
        let data = [0xBF, 0x85, 0x45, 0x03, 0x02, 0x01, 0x07];
        let t = parse_one(&data, "t").unwrap();
        assert_eq!((t.class, t.constructed, t.tag), (Class::Context, true, 709));
        let inner = parse_one(t.value, "i").unwrap();
        assert_eq!(inner.uint("i").unwrap(), 7);
    }

    #[test]
    fn rejects_overruns_and_indefinite_lengths() {
        assert!(Reader::new(&[0x04, 0x05, 0x00]).read("x").is_err());
        assert!(Reader::new(&[0x30, 0x80, 0x00, 0x00]).read("x").is_err());
        assert!(
            Reader::new(&[0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x00])
                .read("x")
                .is_err()
        );
    }

    #[test]
    fn integers() {
        assert_eq!(uint(&[0x00, 0xff], "x").unwrap(), 255);
        assert!(uint(&[0xff], "x").is_err());
        assert!(uint(&[], "x").is_err());
        assert!(uint(&[1; 9], "x").is_err());
    }
}

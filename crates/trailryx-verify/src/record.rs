//! Reading a canonical record, far enough to check the index.
//!
//! Not a full decoder. The verifier needs five fields and a sequence number,
//! and every other field is walked past by its shape. A partial decoder is the
//! right size here: it keeps the trusted computing base small, and the parts it
//! skips are parts it never has to have an opinion about.
//!
//! The order below is the record's canonical order and is what makes it work.
//! A field cannot be found by name, only by counting past the ones in front of
//! it, so this file is a direct transcription of the writing order and has to
//! change with it. That is stated here so nobody discovers it by surprise.
//!
//! What is walked past is still held to be a record. One record has exactly one
//! spelling: a number is written in as few bytes as it needs, a presence byte is
//! 0 or 1, and nothing follows the last field. The journal refuses anything else,
//! and until 2026-12-22 this reader did not, so a publisher could sign a pack
//! whose records held bytes no check had read and it said VERIFIED.

use crate::pack::PackError;
use crate::sha384::Hash;

/// What the verifier extracts, and everything it needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fields {
    pub id: u128,
    pub recorded_at: u64,
    pub agent_id: String,
    pub run_id: String,
    pub event_type: u8,
    pub seq: u64,
    /// Whose the record says it is and what it says came before it. The pack says
    /// all four beside the record too, and the two have to agree.
    pub tenant: String,
    pub shard: u64,
    pub segment_id: u64,
    pub prev_hash: Hash,
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn byte(&mut self) -> Result<u8, PackError> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or(PackError::Truncated("a record"))?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], PackError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(PackError::Truncated("a record"))?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(PackError::Truncated("a record"))?;
        self.pos = end;
        Ok(slice)
    }

    /// LEB128, in the one spelling the journal writes: no padding, and no bits
    /// past the sixty-fourth, which a shift would drop without a word.
    fn varint(&mut self) -> Result<u64, PackError> {
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = self.byte()?;
            // The tenth byte holds the one bit that is left, and is the last.
            if shift == 63 && byte > 1 {
                return Err(PackError::NotCanonical("a number wider than 64 bits"));
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                if byte == 0 && shift > 0 {
                    return Err(PackError::NotCanonical("a padded number"));
                }
                return Ok(value);
            }
            shift += 7;
        }
    }

    fn zigzag(&mut self) -> Result<i64, PackError> {
        let v = self.varint()?;
        Ok(((v >> 1) as i64) ^ -((v & 1) as i64))
    }

    fn bytes(&mut self) -> Result<&'a [u8], PackError> {
        let len = usize::try_from(self.varint()?).map_err(|_| PackError::Truncated("a record"))?;
        self.take(len)
    }

    fn string(&mut self) -> Result<String, PackError> {
        let b = self.bytes()?;
        std::str::from_utf8(b)
            .map(str::to_owned)
            .map_err(|_| PackError::NotUtf8("a record field"))
    }

    fn u128(&mut self) -> Result<u128, PackError> {
        let b = self.take(16)?;
        let mut v = [0u8; 16];
        v.copy_from_slice(b);
        Ok(u128::from_be_bytes(v))
    }

    fn hash(&mut self) -> Result<Hash, PackError> {
        let mut out = [0u8; 48];
        out.copy_from_slice(self.take(48)?);
        Ok(out)
    }

    /// An optional field: a presence byte, then the value if present.
    fn opt(
        &mut self,
        mut f: impl FnMut(&mut Self) -> Result<(), PackError>,
    ) -> Result<(), PackError> {
        match self.byte()? {
            0 => Ok(()),
            1 => f(self),
            _ => Err(PackError::NotCanonical(
                "a presence byte that is neither 0 nor 1",
            )),
        }
    }

    fn seq(
        &mut self,
        mut f: impl FnMut(&mut Self) -> Result<(), PackError>,
    ) -> Result<(), PackError> {
        let n = self.varint()?;
        for _ in 0..n {
            f(self)?;
        }
        Ok(())
    }
}

/// Walk a canonical record and pull out what the index is built from.
pub fn fields(bytes: &[u8]) -> Result<Fields, PackError> {
    let mut c = Cursor { buf: bytes, pos: 0 };

    let id = c.u128()?;
    let tenant = c.string()?;
    let shard = c.varint()?;
    let agent_id = c.string()?;
    let run_id = c.string()?;
    c.opt(|c| c.bytes().map(|_| ()))?; // parent run id
    c.seq(|c| c.bytes().map(|_| ()))?; // on behalf of

    c.varint()?; // occurred at
    c.opt(|c| c.varint().map(|_| ()))?; // decided at
    let recorded_at = c.varint()?;
    c.opt(|c| c.varint().map(|_| ()))?; // knowledge as of
    c.opt(|c| c.varint().map(|_| ()))?; // clock skew

    let event_type = c.byte()?;
    c.byte()?; // severity

    // Basis.
    c.opt(|c| c.bytes().map(|_| ()))?; // policy version
    c.opt(|c| c.zigzag().map(|_| ()))?; // budget remaining
    c.opt(|c| c.hash().map(|_| ()))?; // memory ref
    c.opt(|c| c.bytes().map(|_| ()))?; // model
    c.opt(|c| c.varint().map(|_| ()))?; // temperature
    c.opt(|c| c.varint().map(|_| ()))?; // max tokens
    c.opt(|c| c.hash().map(|_| ()))?; // prompt hash
    c.seq(|c| c.bytes().map(|_| ()))?; // tool manifest
    c.seq(|c| c.bytes().map(|_| ()))?; // identity chain

    c.seq(|c| c.u128().map(|_| ()))?; // caused by

    // Outcome.
    c.opt(|c| c.byte().map(|_| ()))?; // verdict
    c.opt(|c| c.byte().map(|_| ()))?; // error
    c.opt(|c| c.varint().map(|_| ()))?; // latency
    c.opt(|c| c.varint().map(|_| ()))?; // tokens in
    c.opt(|c| c.varint().map(|_| ()))?; // tokens out
    c.opt(|c| c.zigzag().map(|_| ()))?; // cost

    c.opt(|c| {
        c.hash()?; // payload hash
        c.varint()?; // size
        c.byte()?; // class
        c.hash().map(|_| ()) // key id
    })?;

    let seq = c.varint()?;
    let prev_hash = c.hash()?;
    let segment_id = c.varint()?;
    c.take(3)?; // algorithms
    c.varint()?; // mapper

    // The second body version appends one optional field and the first ends
    // above. A pack does not say which it carries, so either end is an end, and
    // anything after it is not a record this build knows.
    if c.pos < bytes.len() {
        c.opt(|c| {
            c.bytes()?; // token id
            c.bytes()?; // key thumbprint
            c.bytes()?; // issuer
            c.varint().map(|_| ()) // expiry
        })?;
    }
    if c.pos < bytes.len() {
        return Err(PackError::Unread("a record"));
    }

    Ok(Fields {
        id,
        recorded_at,
        agent_id,
        run_id,
        event_type,
        seq,
        tenant,
        shard,
        segment_id,
        prev_hash,
    })
}

/// The index key for a dimension, byte for byte as the store computes it.
///
/// Big-endian for numbers, so byte order is value order. A key whose
/// lexicographic order disagreed with its semantic order would make every range
/// answer wrong in a way no proof could catch, because the proof would be about
/// the wrong ordering.
pub fn key_for(dimension: &str, f: &Fields) -> Option<Vec<u8>> {
    Some(match dimension {
        "id" => f.id.to_be_bytes().to_vec(),
        "recorded_at" => f.recorded_at.to_be_bytes().to_vec(),
        "agent_id" => f.agent_id.as_bytes().to_vec(),
        "run_id" => f.run_id.as_bytes().to_vec(),
        "event_type" => vec![f.event_type],
        _ => return None,
    })
}

/// What the model beside the tests samples, proved for every value.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// The journal's spelling of a number: `Writer::varint` in `trailryx-journal`.
    fn spell(mut v: u64) -> ([u8; 10], usize) {
        let mut out = [0u8; 10];
        let mut n = 0;
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out[n] = byte;
                return (out, n + 1);
            }
            out[n] = byte | 0x80;
            n += 1;
        }
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn bytes_that_read_as_a_number_are_its_one_spelling() {
        let buf: [u8; 11] = kani::any();
        let mut c = Cursor { buf: &buf, pos: 0 };
        if let Ok(v) = c.varint() {
            let (spelled, n) = spell(v);
            assert!(c.pos == n);
            let mut i = 0;
            while i < n {
                assert!(buf[i] == spelled[i]);
                i += 1;
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn every_number_the_journal_writes_is_read_back() {
        let v: u64 = kani::any();
        let (spelled, n) = spell(v);
        let mut c = Cursor {
            buf: &spelled,
            pos: 0,
        };
        assert!(matches!(c.varint(), Ok(got) if got == v));
        assert!(c.pos == n);
    }

    #[kani::proof]
    fn a_presence_byte_is_yes_or_no() {
        let buf: [u8; 1] = kani::any();
        let mut c = Cursor { buf: &buf, pos: 0 };
        let mut read = false;
        let ok = c
            .opt(|_| {
                read = true;
                Ok(())
            })
            .is_ok();
        assert!(ok == (buf[0] <= 1));
        assert!(read == (buf[0] == 1));
    }
}

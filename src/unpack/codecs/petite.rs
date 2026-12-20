use super::{DecodeError, Decoded, copy_match, output_buffer};
use crate::pe::bytes::read_u32;

const LARGE_WINDOW: usize = 0x1_0000;
const SMALL_OFFSET_BITS: u32 = 5;
const LARGE_OFFSET_BITS: u32 = 8;
const SMALL_FAR: u32 = 0x3fa0;
const SMALL_NEAR: u32 = 0x03a0;
const LARGE_FAR: u32 = 0x7d00;
const LARGE_NEAR: u32 = 0x0500;
const CALL_OPCODE: u16 = 0x00e8;
const JUMP_OPCODE: u16 = 0x00e9;
const JCC_PREFIX: u32 = 0x0000_800f;
const JCC_MASK: u32 = 0x00ff_f0ff;
const FILTER_SLACK: usize = 6;

struct BitReader<'a> {
    data: &'a [u8],
    position: usize,
    buffer: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            position: 0,
            buffer: 0,
        }
    }

    fn byte(&mut self) -> Decoded<u8> {
        let byte = *self.data.get(self.position).ok_or(DecodeError::Truncated)?;
        self.position = self.position.checked_add(1).ok_or(DecodeError::Truncated)?;
        Ok(byte)
    }

    fn bit(&mut self) -> Decoded<u32> {
        let carry = self.buffer >> 31;
        self.buffer = self.buffer.wrapping_shl(1);
        if self.buffer != 0 {
            return Ok(carry);
        }

        let word = read_u32(self.data, self.position).map_err(|_| DecodeError::Truncated)?;
        self.position = self.position.checked_add(4).ok_or(DecodeError::Truncated)?;
        let carry = word >> 31;
        self.buffer = word.wrapping_shl(1) | 1; // reload always injects the sentinel bit
        Ok(carry)
    }

    fn gamma(&mut self) -> Decoded<u32> {
        let mut value = 1u32;
        loop {
            value = value.checked_shl(1).ok_or(DecodeError::Corrupt)? | self.bit()?;
            if self.bit()? == 0 {
                return Ok(value);
            }
        }
    }
}

struct Window {
    offset_bits: u32,
    far: u32,
    near: u32,
}

impl Window {
    fn for_size(size: usize) -> Self {
        if size < LARGE_WINDOW {
            Self {
                offset_bits: SMALL_OFFSET_BITS,
                far: SMALL_FAR.wrapping_neg(),
                near: SMALL_NEAR.wrapping_neg(),
            }
        } else {
            Self {
                offset_bits: LARGE_OFFSET_BITS,
                far: LARGE_FAR.wrapping_neg(),
                near: LARGE_NEAR.wrapping_neg(),
            }
        }
    }
}

pub(crate) fn decompress(input: &[u8], expected_len: usize) -> Decoded {
    let mut output = output_buffer(expected_len)?;
    if expected_len == 0 {
        return Ok(output);
    }

    let mut bits = BitReader::new(input);
    let window = Window::for_size(expected_len);
    let mut remaining = expected_len;
    let mut last_offset = u32::MAX;

    write_literal(&mut bits, &mut output, &mut remaining)?;

    while remaining > 0 {
        if bits.bit()? == 0 {
            write_literal(&mut bits, &mut output, &mut remaining)?;
            continue;
        }

        let gamma = bits.gamma()?;
        let (offset, extra) = if gamma >= 3 {
            let offset = read_offset(&mut bits, gamma - 3, window.offset_bits)?;
            let extra = 1 + u32::from(offset < window.near) + u32::from(offset < window.far);
            last_offset = offset;
            (offset, extra)
        } else {
            (last_offset, 0)
        };

        let mut length = bits.bit()? << 1 | bits.bit()?;
        if length == 0 {
            length = bits.gamma()?.checked_add(2).ok_or(DecodeError::Corrupt)?;
        }
        length = length.checked_add(extra).ok_or(DecodeError::Corrupt)?;

        if remaining < length as usize {
            break;
        }

        let distance = offset.wrapping_neg() as usize;
        copy_match(&mut output, distance, length as usize, expected_len)?;
        remaining -= length as usize;
    }

    match output.len() == expected_len {
        true => Ok(output),
        false => Err(DecodeError::Truncated),
    }
}

fn write_literal(
    bits: &mut BitReader<'_>,
    output: &mut Vec<u8>,
    remaining: &mut usize,
) -> Decoded<()> {
    let key = u8::try_from(*remaining & 0xff).map_err(|_| DecodeError::Corrupt)?;
    output.push(bits.byte()? ^ key);
    *remaining = remaining.checked_sub(1).ok_or(DecodeError::Corrupt)?;
    Ok(())
}

fn read_offset(bits: &mut BitReader<'_>, high: u32, offset_bits: u32) -> Decoded<u32> {
    let mut offset = high;
    for _ in 0..offset_bits {
        offset = offset.checked_shl(1).ok_or(DecodeError::Corrupt)? | bits.bit()?;
    }
    Ok(!offset)
}

pub(crate) fn unfilter_calls(buf: &mut [u8], marker: u8) {
    let marked_call = u32::from(marker) << 8 | u32::from(CALL_OPCODE);
    let marked_jump = u32::from(marker) << 8 | u32::from(JUMP_OPCODE);
    let marked_jcc = u32::from(marker) << 16 | JCC_PREFIX;
    let mut at = 0usize;

    while at < buf.len().saturating_sub(FILTER_SLACK) {
        let Some(word) = read_word(buf, at) else {
            break;
        };
        at += 1;

        let call = word & 0xffff == marked_call;
        let jump = word & 0xffff == marked_jump;
        let jcc = word & JCC_MASK == marked_jcc;
        if !(call || jump || jcc) {
            continue;
        }
        if jcc && !(call || jump) {
            at += 1;
        }

        let Some(stored) = read_word(buf, at) else {
            break;
        };
        let decoded =
            ((stored >> 8) & 0xff) << 16 | ((stored >> 16) & 0xff) << 8 | ((stored >> 24) & 0xff);
        at = match at.checked_add(4) {
            Some(next) => next,
            None => break,
        };
        let relative = decoded.wrapping_sub(at as u32);
        let Some(slot) = at.checked_sub(4).and_then(|start| buf.get_mut(start..at)) else {
            break;
        };
        slot.copy_from_slice(&relative.to_le_bytes());
    }
}

fn read_word(buf: &[u8], at: usize) -> Option<u32> {
    let bytes = buf.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::{decompress, unfilter_calls};
    use crate::unpack::codecs::DecodeError;

    enum Event {
        Bit(u32),
        Literal(u8),
    }

    struct Encoder {
        events: Vec<Event>,
        output: Vec<u8>,
        remaining: usize,
    }

    impl Encoder {
        fn new(size: usize) -> Self {
            Self {
                events: Vec::new(),
                output: Vec::new(),
                remaining: size,
            }
        }

        fn literal(&mut self, byte: u8) {
            let key = (self.remaining & 0xff) as u8;
            if !self.output.is_empty() {
                self.events.push(Event::Bit(0));
            }
            self.events.push(Event::Literal(byte ^ key));
            self.output.push(byte);
            self.remaining -= 1;
        }

        fn finish(self) -> Vec<u8> {
            serialize(&self.events)
        }
    }

    fn serialize(events: &[Event]) -> Vec<u8> {
        let mut stream = Vec::new();
        let mut index = 0usize;

        while index < events.len() {
            match events[index] {
                Event::Literal(byte) => {
                    stream.push(byte);
                    index += 1;
                }
                Event::Bit(_) => {
                    let mut bits = Vec::new();
                    let mut look = index;
                    while bits.len() < 32 && look < events.len() {
                        if let Event::Bit(bit) = events[look] {
                            bits.push(bit);
                        }
                        look += 1;
                    }
                    while bits.len() < 32 {
                        bits.push(0);
                    }

                    let mut word = 0u32;
                    for (shift, bit) in bits.iter().enumerate() {
                        if *bit != 0 {
                            word |= 1 << (31 - shift);
                        }
                    }
                    stream.extend_from_slice(&word.to_le_bytes());

                    let mut consumed = 0usize;
                    while consumed < 32 && index < events.len() {
                        match events[index] {
                            Event::Literal(byte) => stream.push(byte),
                            Event::Bit(_) => consumed += 1,
                        }
                        index += 1;
                    }
                }
            }
        }

        stream
    }

    fn encode_gamma(events: &mut Vec<Event>, mut value: u32) {
        let mut bits = Vec::new();
        while value > 1 {
            bits.push(value & 1);
            value >>= 1;
        }
        bits.reverse();
        for (index, bit) in bits.iter().enumerate() {
            events.push(Event::Bit(*bit));
            events.push(Event::Bit(u32::from(index + 1 != bits.len())));
        }
    }

    #[test]
    fn decompresses_xor_literals() {
        let plain = b"Petite literals";
        let mut encoder = Encoder::new(plain.len());
        for byte in plain {
            encoder.literal(*byte);
        }
        let packed = encoder.finish();
        let decoded = decompress(&packed, plain.len());
        assert_eq!(decoded.ok().as_deref(), Some(plain.as_slice()));
    }

    #[test]
    fn decompresses_repeated_match() {
        let plain = b"abcabcabc";
        let mut encoder = Encoder::new(plain.len());
        encoder.literal(b'a');
        encoder.literal(b'b');
        encoder.literal(b'c');

        encoder.events.push(Event::Bit(1));
        encode_gamma(&mut encoder.events, 3);
        for bit in [0, 0, 0, 1, 0] {
            encoder.events.push(Event::Bit(bit));
        }
        encoder.events.push(Event::Bit(0));
        encoder.events.push(Event::Bit(0));
        encode_gamma(&mut encoder.events, 3);
        encoder.output.extend_from_slice(b"abcabc");
        encoder.remaining = 0;

        let packed = encoder.finish();
        let decoded = decompress(&packed, plain.len());
        assert_eq!(decoded.ok().as_deref(), Some(plain.as_slice()));
    }

    #[test]
    fn rejects_truncated_stream() {
        let result = decompress(&[0x00], 8);
        assert!(matches!(result, Err(DecodeError::Truncated)));
    }

    #[test]
    fn rejects_empty_match_distance() {
        let packed = [0x00, 0x80, 0x00, 0x00, 0x00];
        let result = decompress(&packed, 4);
        assert!(result.is_err());
    }

    #[test]
    fn unfilters_marked_call_jump_and_jcc() {
        let marker = 0x05;
        let mut code = vec![
            0x90, 0xe8, marker, 0x00, 0x12, 0x34, 0x90, 0xe9, marker, 0x00, 0x00, 0x20, 0x0f, 0x84,
            marker, 0x00, 0x00, 0x10, 0x90,
        ];

        unfilter_calls(&mut code, marker);

        let call_target = 0x0000_1234u32.wrapping_sub(6);
        let jump_target = 0x0000_0020u32.wrapping_sub(12);
        let jcc_target = 0x0000_0010u32.wrapping_sub(18);
        assert_eq!(&code[2..6], call_target.to_le_bytes());
        assert_eq!(&code[8..12], jump_target.to_le_bytes());
        assert_eq!(&code[14..18], jcc_target.to_le_bytes());
    }

    #[test]
    fn leaves_unmarked_branches_alone() {
        let original = [0xe8, 0x11, 0x22, 0x33, 0x44, 0x90, 0x90];
        let mut code = original;
        unfilter_calls(&mut code, 0x05);
        assert_eq!(code, original);
    }
}

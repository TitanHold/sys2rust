use std::ffi::c_void;
use std::mem::size_of;

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

/// 8-byte aligned byte buffer backed by `Vec<u64>` for Win32 FFI variable-length structures.
///
/// Prevents alignment UB (`Vec<u8>` only guarantees alignment 1) and enforces checked
/// length/overflow bounds before creating references, slices, or UTF-16 copies.
#[derive(Debug, Clone)]
pub struct AlignedBuf {
    words: Vec<u64>,
    byte_len: usize,
}

impl AlignedBuf {
    /// Allocates a zero-initialized 8-byte aligned buffer covering at least `byte_len` bytes.
    pub fn zeroed(byte_len: usize) -> Self {
        let word_count = byte_len.div_ceil(size_of::<u64>());
        Self {
            words: vec![0u64; word_count],
            byte_len,
        }
    }

    /// Resizes the buffer to `new_byte_len` bytes and zero-fills all storage.
    pub fn resize_zeroed(&mut self, new_byte_len: usize) {
        let word_count = new_byte_len.div_ceil(size_of::<u64>());
        self.words.resize(word_count, 0);
        self.words.fill(0);
        self.byte_len = new_byte_len;
    }

    /// Zeroes all backing words in place without changing `byte_len`.
    pub fn zero_fill(&mut self) {
        self.words.fill(0);
    }

    /// Logical byte length requested for this buffer.
    pub fn byte_len(&self) -> usize {
        self.byte_len
    }

    /// Total backing capacity in bytes (`words.len() * 8`).
    pub fn capacity_bytes(&self) -> usize {
        self.words.len() * size_of::<u64>()
    }

    /// Returns `true` when `byte_len() == 0`.
    pub fn is_empty(&self) -> bool {
        self.byte_len == 0
    }

    /// Returns an 8-byte aligned const byte pointer to the start of the buffer.
    pub fn as_ptr(&self) -> *const u8 {
        self.words.as_ptr().cast::<u8>()
    }

    /// Returns an 8-byte aligned mutable byte pointer to the start of the buffer.
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.words.as_mut_ptr().cast::<u8>()
    }

    /// Returns a shared byte slice of length `self.byte_len()` via `zerocopy::IntoBytes`.
    pub fn as_bytes(&self) -> &[u8] {
        if self.byte_len == 0 {
            return &[];
        }
        &self.words.as_slice().as_bytes()[..self.byte_len]
    }

    /// Returns a mutable byte slice of length `self.byte_len()` via `zerocopy::IntoBytes`.
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        if self.byte_len == 0 {
            return &mut [];
        }
        &mut self.words.as_mut_slice().as_mut_bytes()[..self.byte_len]
    }

    /// Interprets bytes starting at `byte_offset` as a checked `&T` using `zerocopy` (zero `unsafe`).
    pub fn read_pod<T: FromBytes + Immutable + KnownLayout>(&self, byte_offset: usize) -> Option<&T> {
        let tail = self.as_bytes().get(byte_offset..)?;
        T::ref_from_prefix(tail).ok().map(|(val, _)| val)
    }

    /// Interprets bytes starting at `byte_offset` as a checked `&[T]` of `count` elements using `zerocopy` (zero `unsafe`).
    pub fn read_pod_slice<T: FromBytes + Immutable>(&self, byte_offset: usize, count: usize) -> Option<&[T]> {
        let tail = self.as_bytes().get(byte_offset..)?;
        if count == 0 {
            return Some(&[]);
        }
        let byte_size = count.checked_mul(size_of::<T>())?;
        let slice_bytes = tail.get(..byte_size)?;
        <[T]>::ref_from_bytes_with_elems(slice_bytes, count).ok()
    }

    /// Interprets bytes starting at `byte_offset` as a checked `&mut T` using `zerocopy` (zero `unsafe`).
    pub fn write_pod<T: FromBytes + IntoBytes + KnownLayout>(&mut self, byte_offset: usize) -> Option<&mut T> {
        let tail = self.as_bytes_mut().get_mut(byte_offset..)?;
        T::mut_from_prefix(tail).ok().map(|(val, _)| val)
    }

    /// Validates that an internal pointer returned by a Win32 API (e.g. `UNICODE_STRING.Buffer`)
    /// lies within `[self.as_ptr(), self.as_ptr() + self.byte_len()]` for `len` bytes, returning
    /// its byte offset from the start of the buffer.
    pub fn offset_of_ptr(&self, ptr_addr: usize, len: usize) -> Option<usize> {
        self.offset_of_ptr_within(ptr_addr, len, self.byte_len)
    }

    /// Same as [`Self::offset_of_ptr`], bounded by `valid_bytes <= self.byte_len()`.
    pub fn offset_of_ptr_within(&self, ptr_addr: usize, len: usize, valid_bytes: usize) -> Option<usize> {
        let bound = valid_bytes.min(self.byte_len);
        let base = self.as_ptr() as usize;
        let off = ptr_addr.checked_sub(base)?;
        let end = off.checked_add(len)?;
        if end <= bound { Some(off) } else { None }
    }

    /// Copies a UTF-16LE string starting at `byte_offset` up to the first NUL terminator (or end of buffer)
    /// into a newly allocated, 2-byte aligned, guaranteed NUL-terminated `Vec<u16>`.
    ///
    /// Safe even when `byte_offset` is odd/unaligned. Returns `None` if `byte_offset >= self.byte_len()`.
    pub fn read_utf16_nul(&self, byte_offset: usize) -> Option<Vec<u16>> {
        self.read_utf16_nul_within(byte_offset, self.byte_len)
    }

    /// Same as [`Self::read_utf16_nul`], bounded by `valid_bytes <= self.byte_len()`.
    pub fn read_utf16_nul_within(&self, byte_offset: usize, valid_bytes: usize) -> Option<Vec<u16>> {
        let bound = valid_bytes.min(self.byte_len);
        if byte_offset >= bound {
            return None;
        }
        let bytes = &self.as_bytes()[byte_offset..bound];
        Some(copy_utf16_le_nul(bytes))
    }

    /// Safely copies `unit_count` UTF-16LE `u16` code units referenced by an interior pointer
    /// (such as `*lplpBuffer` from `VerQueryValueW`) after verifying the pointer and range lie
    /// inside this buffer. Never creates an unaligned `&[u16]`.
    pub fn read_u16_from_ptr(&self, ptr: *const c_void, unit_count: usize) -> Option<Vec<u16>> {
        if ptr.is_null() {
            return None;
        }
        let byte_size = unit_count.checked_mul(size_of::<u16>())?;
        let off = self.offset_of_ptr(ptr as usize, byte_size)?;
        let slice = &self.as_bytes()[off..off + byte_size];
        let mut out = Vec::with_capacity(unit_count);
        for &pair in slice.as_chunks::<2>().0 {
            out.push(u16::from_le_bytes(pair));
        }
        Some(out)
    }
}

/// 2-byte aligned byte buffer backed by `Vec<u16>` for UTF-16 / `WORD`-aligned Win32 FFI payloads.
#[derive(Debug, Clone)]
pub struct AlignedU16Buf {
    units: Vec<u16>,
    byte_len: usize,
}

impl AlignedU16Buf {
    /// Allocates a zero-initialized 2-byte aligned buffer covering at least `byte_len` bytes.
    pub fn zeroed(byte_len: usize) -> Self {
        let unit_count = byte_len.div_ceil(size_of::<u16>());
        Self {
            units: vec![0u16; unit_count],
            byte_len,
        }
    }

    /// Logical byte length requested for this buffer.
    pub fn byte_len(&self) -> usize {
        self.byte_len
    }

    /// Returns `true` when `byte_len() == 0`.
    pub fn is_empty(&self) -> bool {
        self.byte_len == 0
    }

    /// Returns a 2-byte aligned const byte pointer to the start of the buffer.
    pub fn as_ptr(&self) -> *const u8 {
        self.units.as_ptr().cast::<u8>()
    }

    /// Returns a 2-byte aligned mutable byte pointer to the start of the buffer.
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.units.as_mut_ptr().cast::<u8>()
    }

    /// Returns the underlying `u16` slice.
    pub fn as_u16_slice(&self) -> &[u16] {
        &self.units
    }

    /// Returns the underlying mutable `u16` slice.
    pub fn as_u16_slice_mut(&mut self) -> &mut [u16] {
        &mut self.units
    }

    /// Returns a shared byte slice of length `self.byte_len()` via `zerocopy::IntoBytes`.
    pub fn as_bytes(&self) -> &[u8] {
        if self.byte_len == 0 {
            return &[];
        }
        &self.units.as_slice().as_bytes()[..self.byte_len]
    }

    /// Copies a UTF-16LE string starting at `byte_offset` into a NUL-terminated `Vec<u16>`.
    pub fn read_utf16_nul(&self, byte_offset: usize) -> Option<Vec<u16>> {
        if byte_offset >= self.byte_len {
            return None;
        }
        Some(copy_utf16_le_nul(&self.as_bytes()[byte_offset..]))
    }

    /// Safely copies `unit_count` UTF-16LE `u16` code units referenced by an interior pointer
    /// within this buffer.
    pub fn read_u16_from_ptr(&self, ptr: *const c_void, unit_count: usize) -> Option<Vec<u16>> {
        if ptr.is_null() {
            return None;
        }
        let byte_size = unit_count.checked_mul(size_of::<u16>())?;
        let base = self.as_ptr() as usize;
        let off = (ptr as usize).checked_sub(base)?;
        let end = off.checked_add(byte_size)?;
        if end > self.byte_len {
            return None;
        }
        let slice = &self.as_bytes()[off..end];
        let mut out = Vec::with_capacity(unit_count);
        for &pair in slice.as_chunks::<2>().0 {
            out.push(u16::from_le_bytes(pair));
        }
        Some(out)
    }
}

fn copy_utf16_le_nul(bytes: &[u8]) -> Vec<u16> {
    let mut out = Vec::new();
    for &pair in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(pair);
        if u == 0 {
            break;
        }
        out.push(u);
    }
    out.push(0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::align_of;

    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable)]
    struct SamplePair {
        a: u32,
        _pad: u32,
        b: u64,
    }

    #[test]
    fn aligned_buf_zerocopy_pod_read_write_and_bounds() {
        let mut buf = AlignedBuf::zeroed(size_of::<SamplePair>() * 2 + 3);
        assert_eq!((buf.as_ptr() as usize) % align_of::<u64>(), 0);
        assert_eq!(buf.byte_len(), size_of::<SamplePair>() * 2 + 3);
        assert!(buf.capacity_bytes() >= buf.byte_len());

        {
            let first = buf.write_pod::<SamplePair>(0).expect("first fits");
            first.a = 0x1122_3344;
            first.b = 0x5566_7788_99AA_BBCC;
        }
        let read_back = buf.read_pod::<SamplePair>(0).expect("read back");
        assert_eq!(read_back.a, 0x1122_3344);
        assert_eq!(read_back.b, 0x5566_7788_99AA_BBCC);

        assert_eq!(buf.read_pod_slice::<SamplePair>(0, 2).unwrap().len(), 2);
        assert!(buf.read_pod_slice::<SamplePair>(0, 3).is_none());
        assert!(buf.read_pod_slice::<SamplePair>(0, usize::MAX).is_none());
        assert!(buf.read_pod_slice::<SamplePair>(4, 1).is_none());
        assert!(buf.read_pod_slice::<SamplePair>(usize::MAX - 2, 1).is_none());

        let empty = AlignedBuf::zeroed(0);
        assert!(empty.is_empty());
        assert_eq!(empty.read_pod_slice::<u64>(0, 0).unwrap().len(), 0);
        assert!(empty.read_pod::<u64>(0).is_none());
    }

    #[test]
    fn aligned_buf_utf16_copy_handles_odd_offset_missing_nul_and_oob() {
        let mut buf = AlignedBuf::zeroed(32);
        let bytes = buf.as_bytes_mut();
        let hi: Vec<u8> = "Hi\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes[3..3 + hi.len()].copy_from_slice(&hi);

        let copied = buf.read_utf16_nul(3).expect("odd offset utf16 copy succeeds");
        assert_eq!(copied, vec![b'H' as u16, b'i' as u16, 0]);

        let mut unterminated = AlignedBuf::zeroed(5);
        let ab: Vec<u8> = "AB".encode_utf16().flat_map(u16::to_le_bytes).collect();
        unterminated.as_bytes_mut()[1..5].copy_from_slice(&ab);
        let copied_u = unterminated.read_utf16_nul(1).unwrap();
        assert_eq!(copied_u, vec![b'A' as u16, b'B' as u16, 0]);

        assert!(buf.read_utf16_nul(32).is_none());
        assert!(buf.read_utf16_nul(999).is_none());
    }

    #[test]
    fn aligned_buf_interior_ptr_and_u16_buf_checks() {
        let mut buf = AlignedBuf::zeroed(16);
        let pair_bytes: Vec<u8> = [0x0409u16, 0x04B0u16].into_iter().flat_map(u16::to_le_bytes).collect();
        buf.as_bytes_mut()[5..9].copy_from_slice(&pair_bytes);

        let ptr = (buf.as_ptr() as usize + 5) as *const c_void;
        assert_eq!(buf.read_u16_from_ptr(ptr, 2), Some(vec![0x0409, 0x04B0]));
        assert!(buf.read_u16_from_ptr(ptr, 10).is_none());
        assert!(buf.read_u16_from_ptr(ptr, usize::MAX).is_none());
        assert!(buf.read_u16_from_ptr(std::ptr::null(), 1).is_none());
        let outside = (buf.as_ptr() as usize).wrapping_sub(4) as *const c_void;
        assert!(buf.read_u16_from_ptr(outside, 1).is_none());

        let mut u16_buf = AlignedU16Buf::zeroed(10);
        assert_eq!((u16_buf.as_ptr() as usize) % align_of::<u16>(), 0);
        u16_buf.as_u16_slice_mut()[0] = b'O' as u16;
        u16_buf.as_u16_slice_mut()[1] = b'K' as u16;
        u16_buf.as_u16_slice_mut()[2] = 0;
        assert_eq!(u16_buf.read_utf16_nul(0), Some(vec![b'O' as u16, b'K' as u16, 0]));
        assert_eq!(u16_buf.as_bytes().len(), 10);
    }
}

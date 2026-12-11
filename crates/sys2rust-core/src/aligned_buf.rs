#![deny(unsafe_op_in_unsafe_fn)]

use std::ffi::c_void;
use std::mem::{align_of, size_of};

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

    /// Returns a shared byte slice of length `self.byte_len()`.
    #[allow(unsafe_code)]
    pub fn as_bytes(&self) -> &[u8] {
        if self.byte_len == 0 {
            return &[];
        }
        // SAFETY: `words` owns at least `byte_len` initialized bytes (`words.len() * 8 >= byte_len`).
        unsafe { std::slice::from_raw_parts(self.as_ptr(), self.byte_len) }
    }

    /// Returns a mutable byte slice of length `self.byte_len()`.
    #[allow(unsafe_code)]
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        if self.byte_len == 0 {
            return &mut [];
        }
        // SAFETY: `words` uniquely owns at least `byte_len` initialized bytes.
        unsafe { std::slice::from_raw_parts_mut(self.as_mut_ptr(), self.byte_len) }
    }

    /// Interprets the start of the buffer as `&T` after checking alignment and length.
    ///
    /// # Safety
    /// Caller must ensure the bytes in `0..size_of::<T>()` represent a valid initialized `T`.
    #[allow(unsafe_code)]
    pub unsafe fn as_ref<T>(&self) -> Option<&T> {
        // SAFETY: Caller upholds validity of `T`; bounds and alignment are checked by `as_ref_with_len`.
        unsafe { self.as_ref_with_len(self.byte_len) }
    }

    /// Interprets the start of the buffer as `&T`, bounded by `valid_bytes <= self.byte_len()`.
    ///
    /// # Safety
    /// Caller must ensure the bytes in `0..size_of::<T>()` represent a valid initialized `T`.
    #[allow(unsafe_code)]
    pub unsafe fn as_ref_with_len<T>(&self, valid_bytes: usize) -> Option<&T> {
        let bound = valid_bytes.min(self.byte_len);
        if align_of::<T>() > align_of::<u64>() || size_of::<T>() > bound {
            return None;
        }
        let ptr = self.words.as_ptr().cast::<T>();
        if !(ptr as usize).is_multiple_of(align_of::<T>()) {
            return None;
        }
        // SAFETY: Pointer is non-null, aligned for `T`, and `size_of::<T>() <= bound <= capacity_bytes()`.
        Some(unsafe { &*ptr })
    }

    /// Interprets the start of the buffer as `&mut T` after checking alignment and length.
    ///
    /// # Safety
    /// Caller must ensure the bytes in `0..size_of::<T>()` are valid for mutable access as `T`.
    #[allow(unsafe_code)]
    pub unsafe fn as_mut<T>(&mut self) -> Option<&mut T> {
        if align_of::<T>() > align_of::<u64>() || size_of::<T>() > self.byte_len {
            return None;
        }
        let ptr = self.words.as_mut_ptr().cast::<T>();
        if !(ptr as usize).is_multiple_of(align_of::<T>()) {
            return None;
        }
        // SAFETY: Pointer is non-null, uniquely borrowed, aligned for `T`, and within `byte_len`.
        Some(unsafe { &mut *ptr })
    }

    /// Interprets the start of the buffer as a checked `&[T]` of `count` elements.
    ///
    /// # Safety
    /// Caller must ensure all `count` elements at offset 0 are valid initialized `T` values.
    #[allow(unsafe_code)]
    pub unsafe fn as_slice<T>(&self, count: usize) -> Option<&[T]> {
        // SAFETY: Delegated to `as_slice_at_with_len` with checked bounds.
        unsafe { self.as_slice_at_with_len(0, count, self.byte_len) }
    }

    /// Interprets bytes starting at `byte_offset` as a checked `&[T]` of `count` elements.
    ///
    /// # Safety
    /// Caller must ensure all `count` elements at `byte_offset` are valid initialized `T` values.
    #[allow(unsafe_code)]
    pub unsafe fn as_slice_at<T>(&self, byte_offset: usize, count: usize) -> Option<&[T]> {
        // SAFETY: Delegated to `as_slice_at_with_len` with checked bounds.
        unsafe { self.as_slice_at_with_len(byte_offset, count, self.byte_len) }
    }

    /// Interprets bytes starting at `byte_offset` as a checked `&[T]` of `count` elements
    /// bounded by `valid_bytes <= self.byte_len()`.
    ///
    /// # Safety
    /// Caller must ensure all `count` elements at `byte_offset` are valid initialized `T` values.
    #[allow(unsafe_code)]
    pub unsafe fn as_slice_at_with_len<T>(&self, byte_offset: usize, count: usize, valid_bytes: usize) -> Option<&[T]> {
        let bound = valid_bytes.min(self.byte_len);
        if align_of::<T>() > align_of::<u64>() || !byte_offset.is_multiple_of(align_of::<T>()) {
            return None;
        }
        let byte_size = count.checked_mul(size_of::<T>())?;
        let end = byte_offset.checked_add(byte_size)?;
        if end > bound {
            return None;
        }
        if count == 0 {
            return Some(&[]);
        }
        // SAFETY: `byte_offset <= end <= bound <= capacity_bytes()` and alignment is verified above.
        let ptr = unsafe { self.as_ptr().add(byte_offset) }.cast::<T>();
        if !(ptr as usize).is_multiple_of(align_of::<T>()) {
            return None;
        }
        // SAFETY: Aligned, non-null, and covers `count * size_of::<T>()` initialized bytes.
        Some(unsafe { std::slice::from_raw_parts(ptr, count) })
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

    /// Returns a shared byte slice of length `self.byte_len()`.
    #[allow(unsafe_code)]
    pub fn as_bytes(&self) -> &[u8] {
        if self.byte_len == 0 {
            return &[];
        }
        // SAFETY: `units` owns at least `byte_len` initialized bytes.
        unsafe { std::slice::from_raw_parts(self.as_ptr(), self.byte_len) }
    }

    /// Interprets the start of the buffer as `&T` (only for types with `align_of::<T>() <= 2`).
    ///
    /// # Safety
    /// Caller must ensure the bytes in `0..size_of::<T>()` represent a valid initialized `T`.
    #[allow(unsafe_code)]
    pub unsafe fn as_ref<T>(&self) -> Option<&T> {
        if align_of::<T>() > align_of::<u16>() || size_of::<T>() > self.byte_len {
            return None;
        }
        let ptr = self.units.as_ptr().cast::<T>();
        if !(ptr as usize).is_multiple_of(align_of::<T>()) {
            return None;
        }
        // SAFETY: Alignment <= 2 and `size_of::<T>() <= byte_len`.
        Some(unsafe { &*ptr })
    }

    /// Interprets the start of the buffer as a checked `&[T]` (only for `align_of::<T>() <= 2`).
    ///
    /// # Safety
    /// Caller must ensure all `count` elements are valid initialized `T` values.
    #[allow(unsafe_code)]
    pub unsafe fn as_slice<T>(&self, count: usize) -> Option<&[T]> {
        if align_of::<T>() > align_of::<u16>() {
            return None;
        }
        let byte_size = count.checked_mul(size_of::<T>())?;
        if byte_size > self.byte_len {
            return None;
        }
        if count == 0 {
            return Some(&[]);
        }
        let ptr = self.units.as_ptr().cast::<T>();
        if !(ptr as usize).is_multiple_of(align_of::<T>()) {
            return None;
        }
        // SAFETY: Alignment <= 2 and `count * size_of::<T>() <= byte_len`.
        Some(unsafe { std::slice::from_raw_parts(ptr, count) })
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

    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct SamplePair {
        a: u32,
        b: u64,
    }

    #[repr(C, align(16))]
    struct OverAligned([u8; 16]);

    #[test]
    #[allow(unsafe_code)]
    fn aligned_buf_enforces_alignment_bounds_and_overflow() {
        let mut buf = AlignedBuf::zeroed(size_of::<SamplePair>() * 2 + 3);
        assert_eq!((buf.as_ptr() as usize) % align_of::<u64>(), 0);
        assert_eq!(buf.byte_len(), size_of::<SamplePair>() * 2 + 3);
        assert!(buf.capacity_bytes() >= buf.byte_len());

        // Write via as_mut
        {
            // SAFETY: `SamplePair` is plain-old-data (`u32`, `u64`) valid when zero-initialized.
            let first = unsafe { buf.as_mut::<SamplePair>() }.expect("first fits");
            first.a = 0x1122_3344;
            first.b = 0x5566_7788_99AA_BBCC;
        }
        // SAFETY: `buf` starts with an initialized `SamplePair`.
        let read_back = unsafe { buf.as_ref::<SamplePair>() }.expect("read back");
        assert_eq!(read_back.a, 0x1122_3344);
        assert_eq!(read_back.b, 0x5566_7788_99AA_BBCC);

        // Slice bounds checks: 2 fits, 3 fails, overflow fails, unaligned offset fails
        // SAFETY: `buf` holds two zero-initialized `SamplePair` elements.
        assert_eq!(unsafe { buf.as_slice::<SamplePair>(2) }.unwrap().len(), 2);
        // SAFETY: Out-of-bounds count returns `None` before forming a slice.
        assert!(unsafe { buf.as_slice::<SamplePair>(3) }.is_none());
        // SAFETY: Overflowing count returns `None` before forming a slice.
        assert!(unsafe { buf.as_slice::<SamplePair>(usize::MAX) }.is_none());
        // SAFETY: Unaligned offset returns `None` before forming a slice.
        assert!(unsafe { buf.as_slice_at::<SamplePair>(4, 1) }.is_none());
        // SAFETY: Overflowing offset returns `None` before forming a slice.
        assert!(unsafe { buf.as_slice_at::<SamplePair>(usize::MAX - 2, 1) }.is_none());

        // Valid-bytes truncation rejects out-of-range reads
        // SAFETY: Truncated `valid_bytes` returns `None` before dereferencing.
        assert!(unsafe { buf.as_ref_with_len::<SamplePair>(size_of::<SamplePair>() - 1) }.is_none());
        // SAFETY: Truncated `valid_bytes` returns `None` before forming a 2-element slice.
        assert!(unsafe { buf.as_slice_at_with_len::<SamplePair>(0, 2, size_of::<SamplePair>()) }.is_none());
        // SAFETY: First `SamplePair` fits within `size_of::<SamplePair>()` initialized bytes.
        let one_slice = unsafe { buf.as_slice_at_with_len::<SamplePair>(0, 1, size_of::<SamplePair>()) };
        assert_eq!(one_slice.unwrap().len(), 1);

        // Over-aligned type (> 8) is rejected cleanly
        let big = AlignedBuf::zeroed(64);
        // SAFETY: Alignment > 8 is rejected with `None` before dereferencing.
        assert!(unsafe { big.as_ref::<OverAligned>() }.is_none());
        // SAFETY: Alignment > 8 is rejected with `None` before forming a slice.
        assert!(unsafe { big.as_slice::<OverAligned>(1) }.is_none());

        // Zero-length count returns empty slice
        let empty = AlignedBuf::zeroed(0);
        assert!(empty.is_empty());
        // SAFETY: Zero-element slice is always valid for any `T` with `align_of::<T>() <= 8`.
        assert_eq!(unsafe { empty.as_slice::<u64>(0) }.unwrap().len(), 0);
        // SAFETY: Empty buffer returns `None` before dereferencing.
        assert!(unsafe { empty.as_ref::<u64>() }.is_none());
    }

    #[test]
    fn aligned_buf_utf16_copy_handles_odd_offset_missing_nul_and_oob() {
        let mut buf = AlignedBuf::zeroed(32);
        // Place "Hi" UTF-16LE at odd byte offset 3 (no NUL at buffer end test too)
        let bytes = buf.as_bytes_mut();
        let hi: Vec<u8> = "Hi\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes[3..3 + hi.len()].copy_from_slice(&hi);

        let copied = buf.read_utf16_nul(3).expect("odd offset utf16 copy succeeds");
        assert_eq!(copied, vec![b'H' as u16, b'i' as u16, 0]);

        // Unterminated UTF-16LE at end of buffer still gets NUL-terminated safely
        let mut unterminated = AlignedBuf::zeroed(5);
        let ab: Vec<u8> = "AB".encode_utf16().flat_map(u16::to_le_bytes).collect();
        unterminated.as_bytes_mut()[1..5].copy_from_slice(&ab);
        let copied_u = unterminated.read_utf16_nul(1).unwrap();
        assert_eq!(copied_u, vec![b'A' as u16, b'B' as u16, 0]);

        // OOB returns None
        assert!(buf.read_utf16_nul(32).is_none());
        assert!(buf.read_utf16_nul(999).is_none());
    }

    #[test]
    fn aligned_buf_interior_ptr_and_u16_buf_checks() {
        let mut buf = AlignedBuf::zeroed(16);
        let pair_bytes: Vec<u8> = [0x0409u16, 0x04B0u16].into_iter().flat_map(u16::to_le_bytes).collect();
        buf.as_bytes_mut()[5..9].copy_from_slice(&pair_bytes);

        // Odd interior pointer safely copied via read_u16_from_ptr
        let ptr = (buf.as_ptr() as usize + 5) as *const c_void;
        assert_eq!(buf.read_u16_from_ptr(ptr, 2), Some(vec![0x0409, 0x04B0]));
        // Out-of-bounds unit count rejected
        assert!(buf.read_u16_from_ptr(ptr, 10).is_none());
        // Overflow rejected
        assert!(buf.read_u16_from_ptr(ptr, usize::MAX).is_none());
        // Pointer outside buffer rejected
        assert!(buf.read_u16_from_ptr(std::ptr::null(), 1).is_none());
        let outside = (buf.as_ptr() as usize).wrapping_sub(4) as *const c_void;
        assert!(buf.read_u16_from_ptr(outside, 1).is_none());

        // AlignedU16Buf alignment & bounds checks
        let mut u16_buf = AlignedU16Buf::zeroed(10);
        assert_eq!((u16_buf.as_ptr() as usize) % align_of::<u16>(), 0);
        u16_buf.as_u16_slice_mut()[0] = b'O' as u16;
        u16_buf.as_u16_slice_mut()[1] = b'K' as u16;
        u16_buf.as_u16_slice_mut()[2] = 0;
        assert_eq!(u16_buf.read_utf16_nul(0), Some(vec![b'O' as u16, b'K' as u16, 0]));
        #[allow(unsafe_code)]
        {
            // SAFETY: `align_of::<u32>() > 2` is rejected with `None` before dereferencing.
            assert!(unsafe { u16_buf.as_ref::<u32>() }.is_none());
            // SAFETY: `u16_buf` owns 5 initialized `u16` elements (10 bytes).
            assert_eq!(unsafe { u16_buf.as_slice::<u16>(5) }.unwrap().len(), 5);
            // SAFETY: Out-of-bounds count 6 returns `None` before forming a slice.
            assert!(unsafe { u16_buf.as_slice::<u16>(6) }.is_none());
        }
    }
}

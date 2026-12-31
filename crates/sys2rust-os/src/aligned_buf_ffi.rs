#![allow(unsafe_code)]

use std::mem::{align_of, size_of};

use sys2rust_core::{AlignedBuf, AlignedU16Buf};

/// FFI-leaf extension trait providing checked `unsafe` foreign-struct casts over [`AlignedBuf`].
pub trait AlignedBufFfiExt {
    /// Interprets the start of the buffer as `&T` after checking alignment and length.
    ///
    /// # Safety
    /// Caller must ensure the bytes in `0..size_of::<T>()` represent a valid initialized `T`.
    unsafe fn as_ref<T>(&self) -> Option<&T>;

    /// Interprets the start of the buffer as `&T`, bounded by `valid_bytes <= self.byte_len()`.
    ///
    /// # Safety
    /// Caller must ensure the bytes in `0..size_of::<T>()` represent a valid initialized `T`.
    unsafe fn as_ref_with_len<T>(&self, valid_bytes: usize) -> Option<&T>;

    /// Interprets the start of the buffer as `&mut T` after checking alignment and length.
    ///
    /// # Safety
    /// Caller must ensure the bytes in `0..size_of::<T>()` are valid for mutable access as `T`.
    unsafe fn as_mut<T>(&mut self) -> Option<&mut T>;

    /// Interprets the start of the buffer as a checked `&[T]` of `count` elements.
    ///
    /// # Safety
    /// Caller must ensure all `count` elements at offset 0 are valid initialized `T` values.
    unsafe fn as_slice<T>(&self, count: usize) -> Option<&[T]>;

    /// Interprets bytes starting at `byte_offset` as a checked `&[T]` of `count` elements.
    ///
    /// # Safety
    /// Caller must ensure all `count` elements at `byte_offset` are valid initialized `T` values.
    unsafe fn as_slice_at<T>(&self, byte_offset: usize, count: usize) -> Option<&[T]>;

    /// Interprets bytes starting at `byte_offset` as a checked `&[T]` of `count` elements
    /// bounded by `valid_bytes <= self.byte_len()`.
    ///
    /// # Safety
    /// Caller must ensure all `count` elements at `byte_offset` are valid initialized `T` values.
    unsafe fn as_slice_at_with_len<T>(&self, byte_offset: usize, count: usize, valid_bytes: usize) -> Option<&[T]>;
}

impl AlignedBufFfiExt for AlignedBuf {
    unsafe fn as_ref<T>(&self) -> Option<&T> {
        // SAFETY: Caller upholds validity of `T`; bounds and alignment are checked by `as_ref_with_len`.
        unsafe { self.as_ref_with_len(self.byte_len()) }
    }

    unsafe fn as_ref_with_len<T>(&self, valid_bytes: usize) -> Option<&T> {
        let bound = valid_bytes.min(self.byte_len());
        if align_of::<T>() > align_of::<u64>() || size_of::<T>() > bound {
            return None;
        }
        let ptr = self.as_ptr().cast::<T>();
        if !(ptr as usize).is_multiple_of(align_of::<T>()) {
            return None;
        }
        // SAFETY: Pointer is non-null, aligned for `T`, and `size_of::<T>() <= bound <= capacity_bytes()`.
        Some(unsafe { &*ptr })
    }

    unsafe fn as_mut<T>(&mut self) -> Option<&mut T> {
        if align_of::<T>() > align_of::<u64>() || size_of::<T>() > self.byte_len() {
            return None;
        }
        let ptr = self.as_mut_ptr().cast::<T>();
        if !(ptr as usize).is_multiple_of(align_of::<T>()) {
            return None;
        }
        // SAFETY: Pointer is non-null, uniquely borrowed, aligned for `T`, and within `byte_len`.
        Some(unsafe { &mut *ptr })
    }

    unsafe fn as_slice<T>(&self, count: usize) -> Option<&[T]> {
        // SAFETY: Delegated to `as_slice_at_with_len` with checked bounds.
        unsafe { self.as_slice_at_with_len(0, count, self.byte_len()) }
    }

    unsafe fn as_slice_at<T>(&self, byte_offset: usize, count: usize) -> Option<&[T]> {
        // SAFETY: Delegated to `as_slice_at_with_len` with checked bounds.
        unsafe { self.as_slice_at_with_len(byte_offset, count, self.byte_len()) }
    }

    unsafe fn as_slice_at_with_len<T>(&self, byte_offset: usize, count: usize, valid_bytes: usize) -> Option<&[T]> {
        let bound = valid_bytes.min(self.byte_len());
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
}

/// FFI-leaf extension trait providing checked `unsafe` foreign-struct casts over [`AlignedU16Buf`].
pub trait AlignedU16BufFfiExt {
    /// Interprets the start of the buffer as `&T` (only for types with `align_of::<T>() <= 2`).
    ///
    /// # Safety
    /// Caller must ensure the bytes in `0..size_of::<T>()` represent a valid initialized `T`.
    unsafe fn as_ref<T>(&self) -> Option<&T>;

    /// Interprets the start of the buffer as a checked `&[T]` (only for `align_of::<T>() <= 2`).
    ///
    /// # Safety
    /// Caller must ensure all `count` elements are valid initialized `T` values.
    unsafe fn as_slice<T>(&self, count: usize) -> Option<&[T]>;
}

impl AlignedU16BufFfiExt for AlignedU16Buf {
    unsafe fn as_ref<T>(&self) -> Option<&T> {
        if align_of::<T>() > align_of::<u16>() || size_of::<T>() > self.byte_len() {
            return None;
        }
        let ptr = self.as_u16_slice().as_ptr().cast::<T>();
        if !(ptr as usize).is_multiple_of(align_of::<T>()) {
            return None;
        }
        // SAFETY: Alignment <= 2 and `size_of::<T>() <= byte_len`.
        Some(unsafe { &*ptr })
    }

    unsafe fn as_slice<T>(&self, count: usize) -> Option<&[T]> {
        if align_of::<T>() > align_of::<u16>() {
            return None;
        }
        let byte_size = count.checked_mul(size_of::<T>())?;
        if byte_size > self.byte_len() {
            return None;
        }
        if count == 0 {
            return Some(&[]);
        }
        let ptr = self.as_u16_slice().as_ptr().cast::<T>();
        if !(ptr as usize).is_multiple_of(align_of::<T>()) {
            return None;
        }
        // SAFETY: Alignment <= 2 and `count * size_of::<T>() <= byte_len`.
        Some(unsafe { std::slice::from_raw_parts(ptr, count) })
    }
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
    fn aligned_buf_ffi_enforces_alignment_bounds_and_overflow() {
        let mut buf = AlignedBuf::zeroed(size_of::<SamplePair>() * 2 + 3);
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

        // SAFETY: Truncated `valid_bytes` returns `None` before dereferencing.
        assert!(unsafe { buf.as_ref_with_len::<SamplePair>(size_of::<SamplePair>() - 1) }.is_none());
        // SAFETY: Truncated `valid_bytes` returns `None` before forming a 2-element slice.
        assert!(unsafe { buf.as_slice_at_with_len::<SamplePair>(0, 2, size_of::<SamplePair>()) }.is_none());
        // SAFETY: First `SamplePair` fits within `size_of::<SamplePair>()` initialized bytes.
        let one_slice = unsafe { buf.as_slice_at_with_len::<SamplePair>(0, 1, size_of::<SamplePair>()) };
        assert_eq!(one_slice.unwrap().len(), 1);

        let big = AlignedBuf::zeroed(64);
        // SAFETY: Alignment > 8 is rejected with `None` before dereferencing.
        assert!(unsafe { big.as_ref::<OverAligned>() }.is_none());
        // SAFETY: Alignment > 8 is rejected with `None` before forming a slice.
        assert!(unsafe { big.as_slice::<OverAligned>(1) }.is_none());

        let empty = AlignedBuf::zeroed(0);
        // SAFETY: Zero-element slice is always valid for any `T` with `align_of::<T>() <= 8`.
        assert_eq!(unsafe { empty.as_slice::<u64>(0) }.unwrap().len(), 0);
        // SAFETY: Empty buffer returns `None` before dereferencing.
        assert!(unsafe { empty.as_ref::<u64>() }.is_none());

        let mut u16_buf = AlignedU16Buf::zeroed(10);
        u16_buf.as_u16_slice_mut()[0] = b'O' as u16;
        // SAFETY: `align_of::<u32>() > 2` is rejected with `None` before dereferencing.
        assert!(unsafe { u16_buf.as_ref::<u32>() }.is_none());
        // SAFETY: `u16_buf` owns 5 initialized `u16` elements (10 bytes).
        assert_eq!(unsafe { u16_buf.as_slice::<u16>(5) }.unwrap().len(), 5);
        // SAFETY: Out-of-bounds count 6 returns `None` before forming a slice.
        assert!(unsafe { u16_buf.as_slice::<u16>(6) }.is_none());
    }
}

#![forbid(unsafe_code)]

use proptest::prelude::*;
use sys2rust_pe::pe::PeFile;

proptest! {
    #[test]
    fn pe_parser_never_panics_on_arbitrary_bytes(
        bytes in proptest::collection::vec(any::<u8>(), 0..1024),
        rva in any::<u32>(),
    ) {
        if let Ok(pe) = PeFile::parse(&bytes) {
            let _ = pe.rva_to_offset(rva);
            let _ = pe.slice_rva(rva, 64);
            let _ = pe.read_cstr_rva(rva, 128);
            let _ = pe.machine_name();
            let _ = pe.subsystem_name();
            let _ = pe.data_dir(0);
        }
    }
}

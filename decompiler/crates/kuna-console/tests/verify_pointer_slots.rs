//! `pointer_slots` reads an object file's init and fini arrays as well as its
//! data sections.

use std::collections::BTreeMap;
use std::path::PathBuf;

use kuna_analysis::kuna_imageview::ObjectView;
use kuna_console::inspect::pointer_slots;

/// `assertranges_x86_64` (non-PIE): `.init_array` at 0x403e50 holds
/// `frame_dummy` and `.fini_array` at 0x403e58 holds `__do_global_dtors_aux`.
#[test]
fn init_and_fini_array_entries_are_pointer_slots() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kuna-analysis/tests/fixtures/assertranges_x86_64");
    let data = std::fs::read(path).unwrap();
    let file = object::File::parse(&*data).unwrap();
    let (frame_dummy, dtors) = (0x40_1120, 0x40_10f0);
    assert_eq!(
        pointer_slots(&ObjectView::new(&file), 8, &[frame_dummy, dtors].into()),
        BTreeMap::from([(frame_dummy, vec![0x40_3e50]), (dtors, vec![0x40_3e58])])
    );
}

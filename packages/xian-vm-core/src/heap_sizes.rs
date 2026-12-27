//! Bytes the heap accounts for each object and slot. The heap limit decides
//! which transactions fail, so these are protocol constants: the layout a
//! compiler or a 32-bit target gives the types must not change them.

/// One heap object, without its payload.
pub(crate) const OBJECT: usize = 288;
/// One value slot of a sequence.
pub(crate) const VALUE: usize = 96;
/// One dictionary entry: the pair, its insertion slot and its share of the
/// lookup index. Also a storage value that an instance keeps, without its key.
pub(crate) const DICT_ENTRY: usize = 240;
/// A dictionary view.
pub(crate) const VIEW: usize = 104;
/// An iterator, without its inputs.
pub(crate) const ITERATOR: usize = 208;
/// A bound method, without its name.
pub(crate) const BOUND_METHOD: usize = 120;
/// One interface descriptor field, without its name.
pub(crate) const DESCRIPTOR_FIELD: usize = 144;

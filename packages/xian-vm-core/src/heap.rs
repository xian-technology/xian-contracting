//! Execution-local object identity. Only detached values cross storage and public
//! host boundaries. The heap breaks container cycles when execution ends.
use crate::{heap_sizes, VmExecutionError, VmValue};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::fmt;
use std::rc::Rc;

const MAX_HEAP_BYTES: usize = 128 * 1024 * 1024;
const MAX_HEAP_OBJECTS: usize = 1024 * 1024;
const MAX_VALUE_DEPTH: usize = 128;
const MAX_VALUE_NODES: usize = 1024 * 128;

#[derive(Debug, Default)]
struct Usage {
    bytes: usize,
    objects: usize,
    /// Objects ever created: the next object's id.
    created: usize,
}

fn allocation_limit() -> VmExecutionError {
    VmExecutionError::new("VM heap allocation limit exceeded")
}

impl Usage {
    fn add(&mut self, bytes: usize) -> Result<(), VmExecutionError> {
        if self.bytes + bytes > MAX_HEAP_BYTES {
            return Err(allocation_limit());
        }
        self.bytes += bytes;
        Ok(())
    }
}

struct Object {
    id: usize,
    value: RefCell<VmValue>,
    dict_slots: RefCell<Option<crate::dict_slots::DictSlots>>,
    /// V2 lookup index of a dictionary; `None` until an indexed operation
    /// builds it, and again after the dictionary is replaced wholesale.
    dict_index: RefCell<Option<crate::dict_index::DictIndex>>,
    bytes: Cell<usize>,
    immutable_depth: usize,
    version: Cell<u64>,
    usage: Rc<RefCell<Usage>>,
}

impl Drop for Object {
    fn drop(&mut self) {
        let mut usage = self.usage.borrow_mut();
        usage.bytes -= self.bytes.get();
        usage.objects -= 1;
    }
}

#[derive(Clone)]
pub struct VmReference(Rc<Object>);

impl PartialEq for VmReference {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

impl fmt::Debug for VmReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<vm object>")
    }
}

impl VmReference {
    pub(crate) fn with_value<T>(&self, read: impl FnOnce(&VmValue) -> T) -> T {
        read(&self.0.value.borrow())
    }

    pub(crate) fn value(&self) -> VmValue {
        let value = self.0.value.borrow().clone();
        crate::work_meter::note(crate::work_meter::copied(&value));
        value
    }

    pub(crate) fn replace(&self, value: VmValue) -> Result<(), VmExecutionError> {
        let slots = self.0.dict_slots.borrow().as_ref().map(|slots| {
            self.with_value(|old| match (old, &value) {
                (VmValue::Dict(old), VmValue::Dict(new)) => slots.updated(old, new),
                _ => unreachable!("dictionary reference changed type"),
            })
        });
        let bytes = shallow_bytes(&value);
        let mut usage = self.0.usage.borrow_mut();
        let total = usage.bytes - self.0.bytes.get() + bytes;
        if total > MAX_HEAP_BYTES {
            return Err(VmExecutionError::new("VM heap byte limit exceeded"));
        }
        usage.bytes = total;
        self.0.bytes.set(bytes);
        drop(usage);
        *self.0.dict_slots.borrow_mut() = slots;
        *self.0.dict_index.borrow_mut() = None;
        *self.0.value.borrow_mut() = value;
        self.0.version.set(self.0.version.get().saturating_add(1));
        Ok(())
    }

    /// Replace one list element in place. The list keeps its length, so its
    /// accounted bytes do not change.
    pub(crate) fn set_list_item(&self, index: usize, item: VmValue) {
        self.change(|value| match value {
            VmValue::List(items) => items[index] = item,
            _ => unreachable!("list reference changed type"),
        })
    }

    /// Change the object in place and record a new version.
    fn change<T>(&self, change: impl FnOnce(&mut VmValue) -> T) -> T {
        let result = change(&mut self.0.value.borrow_mut());
        self.0.version.set(self.0.version.get().saturating_add(1));
        result
    }

    /// Advance the iterator held by this reference in place.
    pub(crate) fn change_iterator<T>(&self, change: impl FnOnce(&mut crate::VmIterator) -> T) -> T {
        self.change(|value| match value {
            VmValue::Iterator(state) => change(state),
            _ => unreachable!("iterator reference changed type"),
        })
    }

    fn change_dict<T>(&self, change: impl FnOnce(&mut Vec<(VmValue, VmValue)>) -> T) -> T {
        self.change(|value| match value {
            VmValue::Dict(entries) => change(entries),
            _ => unreachable!("dictionary reference changed type"),
        })
    }

    pub(crate) fn append_sequence(&self, item: VmValue) -> Result<(), VmExecutionError> {
        // Read before the receiver is borrowed for writing: the item can be the
        // receiver itself (`b.append(b)`).
        let is_bytes = self.with_value(|value| matches!(value, VmValue::ByteArray(_)));
        let byte = is_bytes.then(|| appended_byte(&item)).transpose()?;
        let mut value = self.0.value.borrow_mut();
        let (length, growth) = match &*value {
            VmValue::List(items) => (items.len(), heap_sizes::VALUE),
            VmValue::ByteArray(bytes) => (bytes.len(), 1),
            _ => return Err(VmExecutionError::new("expected a mutable sequence")),
        };
        let mut usage = self.0.usage.borrow_mut();
        if length >= crate::interpreter::MAX_SEQUENCE_LENGTH
            || usage.bytes + growth > MAX_HEAP_BYTES
        {
            return Err(VmExecutionError::new("sequence allocation limit exceeded"));
        }
        match &mut *value {
            VmValue::List(items) => items.push(item),
            VmValue::ByteArray(bytes) => bytes.extend(byte),
            _ => unreachable!(),
        }
        self.0.version.set(self.0.version.get().saturating_add(1));
        usage.bytes += growth;
        self.0.bytes.set(self.0.bytes.get() + growth);
        Ok(())
    }

    /// Read a dictionary's entries together with its lookup index.
    pub(crate) fn with_dict_index<T>(
        &self,
        read: impl FnOnce(&[(VmValue, VmValue)], &mut Option<crate::dict_index::DictIndex>) -> T,
    ) -> T {
        match &*self.0.value.borrow() {
            VmValue::Dict(entries) => read(entries, &mut self.0.dict_index.borrow_mut()),
            _ => unreachable!("dictionary reference changed type"),
        }
    }

    /// Replace the value of the dictionary entry at `position` in place.
    pub(crate) fn set_dict_value(&self, position: usize, item: VmValue) {
        self.change_dict(|entries| entries[position].1 = item)
    }

    /// Append a dictionary entry whose key hashes to `hash`, in place.
    pub(crate) fn push_dict_entry(
        &self,
        key: VmValue,
        item: VmValue,
        hash: u64,
    ) -> Result<(), VmExecutionError> {
        let growth = heap_sizes::DICT_ENTRY;
        let mut usage = self.0.usage.borrow_mut();
        if usage.bytes + growth > MAX_HEAP_BYTES {
            return Err(VmExecutionError::new("VM heap byte limit exceeded"));
        }
        crate::dict_index::DictIndex::pushed(&mut self.0.dict_index.borrow_mut(), hash)?;
        if let Some(slots) = self.0.dict_slots.borrow_mut().as_mut() {
            slots.append(&key);
        }
        self.change_dict(|entries| entries.push((key, item)));
        usage.bytes += growth;
        self.0.bytes.set(self.0.bytes.get() + growth);
        Ok(())
    }

    /// Remove the dictionary entry at `position`, whose key hashes to `hash`.
    pub(crate) fn remove_dict_entry(&self, position: usize, hash: u64) -> (VmValue, VmValue) {
        crate::dict_index::DictIndex::removed(&mut self.0.dict_index.borrow_mut(), position, hash);
        if let Some(slots) = self.0.dict_slots.borrow_mut().as_mut() {
            slots.positions.remove(position);
        }
        let entry = self.change_dict(|entries| entries.remove(position));
        let shrink = heap_sizes::DICT_ENTRY;
        self.0.usage.borrow_mut().bytes -= shrink;
        self.0.bytes.set(self.0.bytes.get() - shrink);
        entry
    }

    pub(crate) fn dictionary_slots<T>(
        &self,
        read: impl FnOnce(&crate::dict_slots::DictSlots) -> T,
    ) -> T {
        read(
            self.0
                .dict_slots
                .borrow()
                .as_ref()
                .expect("dictionary slots"),
        )
    }

    pub(crate) fn clear_dictionary_slots(&self) {
        if self.0.dict_slots.borrow().is_some() {
            *self.0.dict_slots.borrow_mut() = Some(crate::dict_slots::DictSlots::new(&[]));
        }
    }

    pub(crate) fn version(&self) -> u64 {
        self.0.version.get()
    }

    /// The object's number in creation order. Unlike its address, it is the
    /// same on every node and is never reused after the object is freed.
    pub(crate) fn id(&self) -> usize {
        self.0.id
    }
}

fn appended_byte(item: &VmValue) -> Result<u8, VmExecutionError> {
    if !resolves_to!(item, VmValue::Int(_) | VmValue::Bool(_)) {
        return Err(VmExecutionError::new("byte requires an integer"));
    }
    u8::try_from(item.as_i64()?).map_err(|_| VmExecutionError::new("byte must be in range(0, 256)"))
}

/// What the heaps of one transaction count together: a constructor runs on
/// its own heap while its deployer's still holds values.
#[derive(Clone, Debug, Default)]
pub(crate) struct SharedLimits {
    usage: Rc<RefCell<Usage>>,
    execution_stack: crate::execution_stack::ExecutionStack,
}

#[derive(Default)]
struct HeapStorage {
    containers: RefCell<Vec<VmReference>>,
    limits: SharedLimits,
}

impl Drop for HeapStorage {
    fn drop(&mut self) {
        // Every cycle contains a mutable container. Clearing these edges also
        // releases tuples and immutable objects reachable only through cycles.
        for object in self.containers.get_mut().iter() {
            *object.0.value.borrow_mut() = VmValue::None;
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct VmHeap(Rc<HeapStorage>);

impl VmHeap {
    #[cfg(any(feature = "engine", test))]
    pub(crate) fn sharing(limits: SharedLimits) -> Self {
        Self(Rc::new(HeapStorage {
            containers: RefCell::default(),
            limits,
        }))
    }

    pub(crate) fn enter_execution_frame(
        &self,
    ) -> Result<crate::execution_stack::ExecutionFrame, VmExecutionError> {
        self.0.limits.execution_stack.enter()
    }

    pub(crate) fn execution_stack(&self) -> crate::execution_stack::ExecutionStack {
        self.0.limits.execution_stack.clone()
    }

    pub(crate) fn capture(&self, value: VmValue) -> Result<VmValue, VmExecutionError> {
        // Reading a previously captured local preserves its identity. Avoid
        // passing it through the recursive container walker on every read.
        if matches!(
            value,
            VmValue::Reference(_) | VmValue::None | VmValue::Bool(_)
        ) {
            return Ok(value);
        }
        self.capture_at(value, 0)
    }

    fn capture_at(&self, value: VmValue, depth: usize) -> Result<VmValue, VmExecutionError> {
        if depth > MAX_VALUE_DEPTH {
            return Err(VmExecutionError::new("VM value depth limit exceeded"));
        }
        crate::interpreter::numeric_v2::validate_leaf(&value)?;
        let value = map_children(value, |item| self.capture_at(item, depth + 1))?;
        if matches!(
            value,
            VmValue::Reference(_)
                | VmValue::None
                | VmValue::Bool(_)
                | VmValue::HostCallable(_)
                | VmValue::Builtin(_)
                | VmValue::FunctionRef(_)
                | VmValue::TypeMarker(_)
                | VmValue::StorageRef(_)
                | VmValue::ForeignStorageRef(_)
                | VmValue::EventRef(_)
        ) {
            return Ok(value);
        }
        crate::work_meter::count(crate::work_meter::members(&value))?;
        let immutable_depth = immutable_depth(&value);
        if immutable_depth > MAX_VALUE_DEPTH {
            return Err(VmExecutionError::new(
                "VM immutable value depth limit exceeded",
            ));
        }
        let bytes = shallow_bytes(&value);
        let mut usage = self.0.limits.usage.borrow_mut();
        if usage.objects >= MAX_HEAP_OBJECTS {
            return Err(allocation_limit());
        }
        usage.add(bytes)?;
        usage.objects += 1;
        let id = usage.created;
        usage.created += 1;
        drop(usage);
        let mutable = matches!(
            value,
            VmValue::List(_)
                | VmValue::Dict(_)
                | VmValue::Set(_)
                | VmValue::BuiltinSet(_)
                | VmValue::ByteArray(_)
                | VmValue::Iterator(_)
                | VmValue::InterfaceSubject(_)
                | VmValue::InterfaceDescriptor(_)
        );
        let dict_slots = match &value {
            VmValue::Dict(entries) => Some(crate::dict_slots::DictSlots::new(entries)),
            _ => None,
        };
        let object = VmReference(Rc::new(Object {
            id,
            dict_slots: RefCell::new(dict_slots),
            dict_index: RefCell::default(),
            value: RefCell::new(value),
            bytes: Cell::new(bytes),
            immutable_depth,
            version: Cell::new(0),
            usage: self.0.limits.usage.clone(),
        }));
        if mutable {
            self.0.containers.borrow_mut().push(object.clone());
        }
        Ok(VmValue::Reference(object))
    }
}

/// A copy of a storage value that a contract instance keeps, counted like the
/// objects of the heap. It is no object: nothing refers to it.
pub(crate) struct Kept {
    value: VmValue,
    bytes: usize,
    usage: Rc<RefCell<Usage>>,
}

impl Kept {
    pub(crate) fn value(&self) -> &VmValue {
        &self.value
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        self.usage.borrow_mut().bytes -= self.bytes;
    }
}

impl VmHeap {
    /// Keep the detached `value` of the storage entry `key`.
    pub(crate) fn keep(&self, key: &str, value: VmValue) -> Result<Kept, VmExecutionError> {
        let bytes = heap_sizes::DICT_ENTRY + key.len() + deep_bytes(&value);
        let usage = self.0.limits.usage.clone();
        usage.borrow_mut().add(bytes)?;
        Ok(Kept {
            value,
            bytes,
            usage,
        })
    }
}

// Bound recursive Rc destruction even when nested tuples are built one at a
// time. Mutable containers are retained and cleared iteratively by the heap.
fn immutable_depth(value: &VmValue) -> usize {
    match value {
        VmValue::Reference(reference) => reference.0.immutable_depth,
        VmValue::Tuple(items) | VmValue::FrozenSet(items) => {
            1 + items.iter().map(immutable_depth).max().unwrap_or(0)
        }
        VmValue::BoundMethod(bound) => 1 + immutable_depth(&bound.receiver),
        VmValue::MappingProxy(value) => 1 + immutable_depth(value),
        VmValue::Exception(exception) => {
            1 + exception
                .args
                .iter()
                .map(immutable_depth)
                .max()
                .unwrap_or(0)
        }
        _ => 0,
    }
}

fn shallow_bytes(value: &VmValue) -> usize {
    heap_sizes::OBJECT + payload_bytes(value)
}

/// What a detached value holds, with everything in it.
fn deep_bytes(value: &VmValue) -> usize {
    let nested: usize = match value {
        VmValue::List(items)
        | VmValue::Tuple(items)
        | VmValue::Set(items)
        | VmValue::BuiltinSet(items)
        | VmValue::FrozenSet(items) => items.iter().map(deep_bytes).sum(),
        VmValue::Dict(entries) => entries
            .iter()
            .map(|(key, item)| deep_bytes(key) + deep_bytes(item))
            .sum(),
        _ => 0,
    };
    payload_bytes(value) + nested
}

fn payload_bytes(value: &VmValue) -> usize {
    match value {
        VmValue::List(v)
        | VmValue::Tuple(v)
        | VmValue::Set(v)
        | VmValue::BuiltinSet(v)
        | VmValue::FrozenSet(v) => v.len() * heap_sizes::VALUE,
        VmValue::Dict(v) => v.len() * heap_sizes::DICT_ENTRY,
        VmValue::ContractHandle(v) => v.module.len() + v.origin.len(),
        VmValue::String(v) => v.len(),
        VmValue::Bytes(v) | VmValue::ByteArray(v) => v.len(),
        VmValue::Int(v) => v.bits().div_ceil(8) as usize,
        VmValue::Decimal(v) => v.scaled.bits().div_ceil(8) as usize,
        VmValue::Iterator(v) => v.allocation_bytes(),
        VmValue::Range(v) => v.allocation_bytes(),
        VmValue::View(_) => heap_sizes::VIEW,
        VmValue::BoundMethod(bound) => heap_sizes::BOUND_METHOD + bound.method.len(),
        VmValue::MappingProxy(_) => heap_sizes::VALUE,
        VmValue::InterfaceDescriptor(descriptor) => descriptor.allocation_bytes(),
        VmValue::InterfaceSubject(subject) => subject.allocation_bytes(),
        _ => 0,
    }
}

fn map_children(
    value: VmValue,
    mut map: impl FnMut(VmValue) -> Result<VmValue, VmExecutionError>,
) -> Result<VmValue, VmExecutionError> {
    Ok(match value {
        VmValue::List(v) => VmValue::List(map_items(v, &mut map)?),
        VmValue::Tuple(v) => VmValue::Tuple(map_items(v, &mut map)?),
        VmValue::Set(v) => VmValue::Set(map_items(v, &mut map)?),
        VmValue::BuiltinSet(v) => VmValue::BuiltinSet(map_items(v, &mut map)?),
        VmValue::FrozenSet(v) => VmValue::FrozenSet(map_items(v, &mut map)?),
        VmValue::Dict(v) => VmValue::Dict(
            v.into_iter()
                .map(|(k, v)| Ok((map(k)?, map(v)?)))
                .collect::<Result<_, VmExecutionError>>()?,
        ),
        VmValue::InterfaceSubject(mut subject) => {
            subject.args = map(subject.args)?;
            VmValue::InterfaceSubject(subject)
        }
        VmValue::InterfaceDescriptor(mut descriptor) => {
            descriptor.attributes = descriptor
                .attributes
                .into_iter()
                .map(|(name, value)| Ok((name, map(value)?)))
                .collect::<Result<_, VmExecutionError>>()?;
            VmValue::InterfaceDescriptor(descriptor)
        }
        VmValue::BoundMethod(mut bound) => {
            bound.receiver = map(bound.receiver)?;
            VmValue::BoundMethod(bound)
        }
        VmValue::MappingProxy(value) => VmValue::MappingProxy(Box::new(map(*value)?)),
        VmValue::Exception(mut exception) => {
            exception.args = exception
                .args
                .into_iter()
                .map(&mut map)
                .collect::<Result<_, _>>()?;
            VmValue::Exception(exception)
        }
        other => other,
    })
}

fn map_items(
    items: Vec<VmValue>,
    map: &mut impl FnMut(VmValue) -> Result<VmValue, VmExecutionError>,
) -> Result<Vec<VmValue>, VmExecutionError> {
    items.into_iter().map(map).collect()
}

impl VmValue {
    pub(crate) fn is_mutable_sequence(&self) -> bool {
        match self {
            Self::Reference(reference) => reference.with_value(VmValue::is_mutable_sequence),
            Self::List(_) | Self::ByteArray(_) => true,
            _ => false,
        }
    }

    /// Inspect the object this value resolves to without copying it.
    pub(crate) fn with_resolved<T>(&self, read: impl FnOnce(&Self) -> T) -> T {
        match self {
            Self::Reference(reference) => reference.with_value(read),
            other => read(other),
        }
    }

    /// Resolve one object without copying the objects held in its container.
    pub(crate) fn snapshot(&self) -> Self {
        match self {
            Self::Reference(reference) => reference.value(),
            other => other.clone(),
        }
    }

    pub(crate) fn identical(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Reference(left), Self::Reference(right)) => left == right,
            (Self::HostCallable(left), Self::HostCallable(right)) => left == right,
            (Self::None, Self::None) => true,
            (Self::Bool(left), Self::Bool(right)) => left == right,
            (Self::Builtin(left), Self::Builtin(right))
            | (Self::FunctionRef(left), Self::FunctionRef(right))
            | (Self::TypeMarker(left), Self::TypeMarker(right)) => left == right,
            _ => false,
        }
    }

    pub(crate) fn detached(&self) -> Result<Self, VmExecutionError> {
        detach(self, &mut HashSet::new(), 0, &mut DetachedSize::default())
    }
}

/// What a detached copy holds so far. The heap holds a shared object once,
/// but its copy holds it once for every reference to it, so a copy is
/// bounded like the heap itself: in nodes and in the bytes the heap
/// accounts for them (`MAX_HEAP_BYTES`).
#[derive(Default)]
struct DetachedSize {
    nodes: usize,
    bytes: usize,
}

impl DetachedSize {
    /// Account for copying `value`, before the copy is made: its size, and
    /// its element work, which the transaction's budget must cover.
    fn add(&mut self, value: &VmValue, depth: usize) -> Result<(), VmExecutionError> {
        self.nodes += 1;
        self.bytes = self
            .bytes
            .saturating_add(value.with_resolved(shallow_bytes));
        if depth > MAX_VALUE_DEPTH || self.nodes > MAX_VALUE_NODES || self.bytes > MAX_HEAP_BYTES {
            return Err(VmExecutionError::new("VM value traversal limit exceeded"));
        }
        crate::work_meter::count(value.with_resolved(crate::work_meter::copied))
    }
}

fn detach(
    value: &VmValue,
    path: &mut HashSet<usize>,
    depth: usize,
    size: &mut DetachedSize,
) -> Result<VmValue, VmExecutionError> {
    size.add(value, depth)?;
    let id = match value {
        VmValue::Reference(reference) => Some(reference.id()),
        _ => None,
    };
    if let Some(id) = id {
        if !path.insert(id) {
            return Err(VmExecutionError::new(
                "cyclic value cannot cross a VM boundary",
            ));
        }
    }
    refuse_execution_local(value)?;
    let result = map_children(value.with_resolved(VmValue::clone), |item| {
        detach(&item, path, depth + 1, size)
    });
    if let Some(id) = id {
        path.remove(&id);
    }
    result
}

/// Refuse a value that only means something inside this execution.
fn refuse_execution_local(value: &VmValue) -> Result<(), VmExecutionError> {
    if resolves_to!(value, VmValue::BuiltinSet(_)) {
        return Err(VmExecutionError::new(
            "builtin sets cannot cross the VM boundary; convert with set() first",
        ));
    }
    if resolves_to!(value, VmValue::InterfaceDescriptor(_)) {
        return Err(VmExecutionError::new(
            "interface descriptors cannot cross the VM boundary",
        ));
    }
    if resolves_to!(value, VmValue::BoundMethod(_)) {
        return Err(VmExecutionError::new(
            "bound methods cannot cross the VM boundary",
        ));
    }
    if resolves_to!(value, VmValue::MappingProxy(_)) {
        return Err(VmExecutionError::new(
            "mapping proxies cannot cross the VM boundary; copy them first",
        ));
    }
    if let Some(kind) = value
        .with_resolved(execution_local_capability)
        .filter(|kind| *kind != "callables")
    {
        return Err(VmExecutionError::new(format!(
            "{kind} cannot cross the VM boundary"
        )));
    }
    if resolves_to!(
        value,
        VmValue::Iterator(_) | VmValue::Range(_) | VmValue::View(_)
    ) {
        return Err(VmExecutionError::new(
            "iterators and ranges cannot cross the VM boundary; materialize them first",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_heap_budget_covers_entry_payload_and_tree_links() {
        let heap = VmHeap::default();
        // A stored field necessarily owns its key, value slot and tree link.
        // Reserve one byte less than that independent minimum; the descriptor
        // must fail before capture even if its values allocate no child objects.
        let minimum = std::mem::size_of::<Object>()
            + 5
            + std::mem::size_of::<(String, VmValue)>()
            + std::mem::size_of::<usize>();
        heap.0.limits.usage.borrow_mut().bytes = MAX_HEAP_BYTES - minimum + 1;
        let value = VmValue::InterfaceDescriptor(Box::new(crate::VmInterfaceDescriptor {
            kind: crate::VmInterfaceKind::Func,
            attributes: std::collections::BTreeMap::from([("field".into(), VmValue::None)]),
        }));
        assert!(heap
            .capture(value)
            .unwrap_err()
            .to_string()
            .contains("heap allocation"));
    }

    #[test]
    fn a_kept_storage_value_counts_with_everything_in_it_until_it_is_replaced() {
        let heap = VmHeap::default();
        let used = || heap.0.limits.usage.borrow().bytes;
        let text = |length| VmValue::String("x".repeat(length));
        let entry = heap_sizes::DICT_ENTRY + "key".len();
        let nested = VmValue::Dict(vec![
            (text(3), VmValue::List(vec![text(5), VmValue::None])),
            (text(1), VmValue::Tuple(vec![crate::vm_int(300)])),
        ]);
        for (value, bytes) in [
            (VmValue::None, 0),
            (text(1_000), 1_000),
            (
                nested,
                2 * heap_sizes::DICT_ENTRY + 3 * heap_sizes::VALUE + 3 + 5 + 1 + 2,
            ),
        ] {
            let kept = heap.keep("key", value.clone()).unwrap();
            assert_eq!((kept.value(), used()), (&value, entry + bytes));
            drop(kept);
            assert_eq!(used(), 0);
        }
        // Another heap of the transaction sees what is left of the limit.
        let constructor = VmHeap::sharing(heap.0.limits.clone());
        let fitting = MAX_HEAP_BYTES - entry;
        assert!(constructor.keep("key", text(fitting + 1)).is_err());
        let _kept = constructor.keep("key", text(fitting)).unwrap();
        assert!(heap.keep("", VmValue::None).is_err());
        assert!(heap.capture(crate::vm_int(1)).is_err());
        assert_eq!(used(), MAX_HEAP_BYTES);
    }

    #[test]
    fn in_place_dictionary_entries_keep_heap_accounting() {
        let heap = VmHeap::default();
        let VmValue::Reference(dict) = heap.capture(VmValue::Dict(vec![])).unwrap() else {
            unreachable!()
        };
        let accounted = || (dict.0.bytes.get(), heap.0.limits.usage.borrow().bytes);
        let expected = || dict.with_value(shallow_bytes);
        let (_, before) = accounted();
        for key in 0..3 {
            dict.push_dict_entry(crate::vm_int(key), VmValue::None, key as u64)
                .unwrap();
        }
        assert_eq!(
            accounted(),
            (
                expected(),
                before - shallow_bytes(&VmValue::Dict(vec![])) + expected()
            )
        );
        assert_eq!(
            expected(),
            shallow_bytes(&VmValue::Dict(vec![])) + 3 * heap_sizes::DICT_ENTRY
        );
        let removed = dict.remove_dict_entry(1, 1);
        assert_eq!(removed, (crate::vm_int(1), VmValue::None));
        assert_eq!(accounted().0, expected());
        assert_eq!(
            dict.dictionary_slots(|slots| slots.positions.clone()),
            vec![0, 2]
        );
        // A full heap refuses the entry without changing the dictionary.
        heap.0.limits.usage.borrow_mut().bytes = MAX_HEAP_BYTES;
        assert!(dict
            .push_dict_entry(crate::vm_int(9), VmValue::None, 9)
            .is_err());
        assert_eq!(dict.with_value(crate::work_meter::members), 2);
    }

    #[test]
    fn accounted_sizes_cover_the_64_bit_layout() {
        use std::mem::size_of;
        let accounted = [
            heap_sizes::OBJECT,
            heap_sizes::VALUE,
            heap_sizes::DICT_ENTRY,
            heap_sizes::VIEW,
            heap_sizes::ITERATOR,
            heap_sizes::BOUND_METHOD,
            heap_sizes::DESCRIPTOR_FIELD,
        ];
        let index_entry = size_of::<(u64, crate::dict_index::Bucket)>() + size_of::<u64>();
        let actual = [
            size_of::<Object>(),
            size_of::<VmValue>(),
            size_of::<(VmValue, VmValue)>() + size_of::<usize>() + index_entry,
            size_of::<crate::VmDictView>(),
            size_of::<crate::VmIterator>(),
            size_of::<crate::VmBoundMethod>(),
            size_of::<(String, VmValue)>() + 3 * size_of::<usize>(),
        ];
        assert_eq!(accounted, actual);
        assert!(heap_sizes::DICT_ENTRY >= size_of::<(String, Kept)>() * 3 / 2);
    }

    #[test]
    fn a_sequence_can_be_offered_to_itself() {
        let heap = VmHeap::default();
        let bytes = heap.capture(VmValue::ByteArray(vec![1])).unwrap();
        let list = heap.capture(VmValue::List(vec![])).unwrap();
        let append = |receiver: &VmValue, item: &VmValue| {
            let VmValue::Reference(reference) = receiver else {
                unreachable!()
            };
            reference
                .append_sequence(item.clone())
                .map_err(|error| error.to_string())
        };
        assert_eq!(
            append(&bytes, &bytes),
            Err("byte requires an integer".into())
        );
        assert_eq!(append(&list, &list), Ok(()));
        assert_eq!(append(&bytes, &crate::vm_int(255)), Ok(()));
        assert_eq!(bytes.snapshot(), VmValue::ByteArray(vec![1, 255]));
        for value in [256, -1] {
            let error = append(&bytes, &crate::vm_int(value)).unwrap_err();
            assert_eq!(error, "byte must be in range(0, 256)");
        }
    }

    #[test]
    fn a_freed_object_leaves_its_id_unused() {
        let heap = VmHeap::default();
        let id = || {
            let value = heap.capture(VmValue::Tuple(vec![])).unwrap();
            let VmValue::Reference(reference) = &value else {
                unreachable!()
            };
            reference.id()
        };
        let ids = (0..64).map(|_| id()).collect::<HashSet<_>>();
        assert_eq!(ids.len(), 64);
    }

    #[test]
    fn identity_distinguishes_equal_objects_and_preserves_singletons() {
        let heap = VmHeap::default();
        let a = heap.capture(VmValue::List(vec![])).unwrap();
        let b = heap.capture(VmValue::List(vec![])).unwrap();
        assert!(a.identical(&a.clone()));
        assert!(!a.identical(&b));
        assert!(!a.identical(&VmValue::None));
        assert!(VmValue::None.identical(&VmValue::None));
        assert!(VmValue::Bool(true).identical(&VmValue::Bool(true)));
        assert!(!VmValue::Bool(true).identical(&VmValue::Bool(false)));
        assert!(VmValue::Builtin("str".into()).identical(&VmValue::Builtin("str".into())));
        assert!(!VmValue::Builtin("str".into()).identical(&VmValue::Builtin("int".into())));
    }

    #[test]
    fn execution_end_releases_cycles_through_immutable_containers() {
        let heap = VmHeap::default();
        let VmValue::Reference(list) = heap.capture(VmValue::List(vec![])).unwrap() else {
            panic!()
        };
        let tuple = heap
            .capture(VmValue::Tuple(vec![VmValue::Reference(list.clone())]))
            .unwrap();
        list.replace(VmValue::List(vec![tuple])).unwrap();
        let weak = Rc::downgrade(&list.0);
        drop(list);
        assert!(weak.upgrade().is_some());
        drop(heap);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn quota_failure_preserves_original_object_and_accounting() {
        let heap = VmHeap::default();
        let VmValue::Reference(list) = heap.capture(VmValue::List(vec![])).unwrap() else {
            panic!()
        };
        heap.0.limits.usage.borrow_mut().bytes = MAX_HEAP_BYTES;
        assert!(list.replace(VmValue::List(vec![VmValue::None])).is_err());
        assert_eq!(list.value(), VmValue::List(vec![]));
        assert_eq!(heap.0.limits.usage.borrow().bytes, MAX_HEAP_BYTES);
        assert!(heap.capture(VmValue::String("too much".into())).is_err());
        heap.0.limits.usage.borrow_mut().bytes = list.0.bytes.get();
    }

    #[test]
    fn a_detached_copy_holds_at_most_what_the_heap_may_hold() {
        // The heap holds one 1 MiB string once; every list slot referencing
        // it is a full copy once the list is detached. (Element work is
        // charged by the interpreter; this test runs without it.)
        let _unmetered = crate::work_meter::Unmetered::enter();
        let heap = VmHeap::default();
        let text = heap.capture(VmValue::String("x".repeat(1 << 20))).unwrap();
        let within = heap
            .capture(VmValue::List(vec![text.clone(); 100]))
            .unwrap();
        assert!(within.detached().is_ok());
        let beyond = heap.capture(VmValue::List(vec![text; 200])).unwrap();
        assert_eq!(
            beyond.detached().unwrap_err().to_string(),
            "VM value traversal limit exceeded"
        );
    }

    #[test]
    fn a_detached_copy_may_reach_each_bound_but_not_pass_it() {
        // The size bounds alone: the element work of a 128 MiB copy exceeds
        // one operation's work limit, which metered executions also apply.
        let _unmetered = crate::work_meter::Unmetered::enter();
        let refused = |result: Result<(), VmExecutionError>| {
            result.unwrap_err().to_string() == "VM value traversal limit exceeded"
        };
        let mut deep = DetachedSize::default();
        assert!(deep.add(&VmValue::None, MAX_VALUE_DEPTH).is_ok());
        assert!(refused(deep.add(&VmValue::None, MAX_VALUE_DEPTH + 1)));
        let mut wide = DetachedSize::default();
        for _ in 0..MAX_VALUE_NODES {
            wide.add(&VmValue::None, 0).unwrap();
        }
        assert!(refused(wide.add(&VmValue::None, 0)));
        let mut large = DetachedSize::default();
        let base = shallow_bytes(&VmValue::None);
        let text = VmValue::String("x".repeat(MAX_HEAP_BYTES - 2 * base));
        large.add(&text, 0).unwrap();
        assert!(large.add(&VmValue::None, 0).is_ok());
        assert!(refused(large.add(&VmValue::Bool(true), 0)));
    }

    #[test]
    fn execution_local_values_are_refused_at_the_boundary() {
        let refusal = |value: VmValue| value.detached().unwrap_err().to_string();
        assert_eq!(
            refusal(VmValue::BuiltinSet(vec![])),
            "builtin sets cannot cross the VM boundary; convert with set() first"
        );
        assert_eq!(
            refusal(VmValue::MappingProxy(Box::new(VmValue::Dict(vec![])))),
            "mapping proxies cannot cross the VM boundary; copy them first"
        );
        assert_eq!(
            refusal(VmValue::DeploymentHandle),
            "deployment handles cannot cross the VM boundary"
        );
        assert_eq!(
            refusal(VmValue::Range(crate::VmRange {
                start: 0.into(),
                stop: 3.into(),
                step: 1.into(),
            })),
            "iterators and ranges cannot cross the VM boundary; materialize them first"
        );
        // Callables are the one execution-local kind that may cross.
        assert!(VmValue::Builtin("len".into()).detached().is_ok());
    }

    #[test]
    fn exceptions_detach_nested_arguments() {
        let heap = VmHeap::default();
        let exception = VmValue::Exception(crate::VmException {
            name: "Exception".into(),
            args: vec![VmValue::List(vec![VmValue::Bool(true)])],
        });
        let captured = heap.capture(exception.clone()).unwrap();
        assert_eq!(captured.detached().unwrap(), exception);
    }

    #[test]
    fn bound_receiver_cycles_are_broken_and_methods_count_toward_heap_limits() {
        let heap = VmHeap::default();
        let VmValue::Reference(items) = heap.capture(VmValue::List(vec![])).unwrap() else {
            panic!()
        };
        let weak = Rc::downgrade(&items.0);
        let method = heap
            .capture(VmValue::BoundMethod(Box::new(crate::VmBoundMethod {
                receiver: VmValue::Reference(items.clone()),
                method: "append".into(),
            })))
            .unwrap();
        assert_eq!(
            method.try_python_repr().unwrap(),
            "<bound method list.append>"
        );
        items.append_sequence(method.clone()).unwrap();
        assert!(method.detached().is_err());
        drop(method);
        drop(items);
        drop(heap);
        assert!(weak.upgrade().is_none());

        let heap = VmHeap::default();
        heap.0.limits.usage.borrow_mut().bytes = MAX_HEAP_BYTES - 1;
        assert!(heap
            .capture(VmValue::BoundMethod(Box::new(crate::VmBoundMethod {
                receiver: VmValue::Builtin("str".into()),
                method: "maketrans".into(),
            })))
            .is_err());
    }
}

fn execution_local_capability(value: &VmValue) -> Option<&'static str> {
    match value {
        VmValue::DeploymentHandle => Some("deployment handles"),
        VmValue::HostCallable(_) => Some("host callables"),
        VmValue::Builtin(_) | VmValue::TypeMarker(_) => Some("callables"),
        VmValue::BoundMethod(_) => Some("bound methods"),
        VmValue::MappingProxy(_) => Some("mapping proxies"),
        VmValue::StorageRef(_) => Some("global storage references"),
        VmValue::FunctionRef(_) => Some("local functions"),
        VmValue::EventRef(_) => Some("event definitions"),
        VmValue::InterfaceSubject(_) => Some("interface subjects"),
        _ => None,
    }
}

/// Shared contract calls retain ordinary object identity, but must not transfer
/// execution-local capabilities whose meaning belongs to the originating VM.
pub(crate) fn validate_contract_values<'a>(
    values: impl Iterator<Item = &'a VmValue>,
) -> Result<(), VmExecutionError> {
    validate_boundary_values(values, CONTRACT_BOUNDARY)
}
const CONTRACT_BOUNDARY: &str = "contract boundaries";
pub(crate) fn validate_external_values<'a>(
    values: impl Iterator<Item = &'a VmValue>,
) -> Result<(), VmExecutionError> {
    validate_boundary_values(values, "the VM boundary")
}
fn validate_boundary_values<'a>(
    values: impl Iterator<Item = &'a VmValue>,
    boundary: &'static str,
) -> Result<(), VmExecutionError> {
    let mut visitor = ContractValueVisitor {
        seen: HashSet::default(),
        nodes: 0,
        boundary,
    };
    for value in values {
        visitor.visit(value, 0)?;
    }
    Ok(())
}
/// Hashes object ids with one multiplication. Object sets only answer
/// membership, so their hasher cannot change any result.
#[derive(Default)]
pub(crate) struct ObjectIdHasher(u64);

/// Set of visited heap objects, keyed by id.
pub(crate) type ObjectSet = HashSet<usize, std::hash::BuildHasherDefault<ObjectIdHasher>>;

impl std::hash::Hasher for ObjectIdHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, _bytes: &[u8]) {
        unreachable!("only object ids are hashed")
    }
    fn write_usize(&mut self, id: usize) {
        self.0 = (id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
}

struct ContractValueVisitor {
    boundary: &'static str,
    seen: ObjectSet,
    nodes: usize,
}
impl ContractValueVisitor {
    fn visit(&mut self, value: &VmValue, depth: usize) -> Result<(), VmExecutionError> {
        self.nodes += 1;
        if self.nodes > MAX_VALUE_NODES || depth > MAX_VALUE_DEPTH {
            return Err(VmExecutionError::new(
                "shared contract value traversal limit exceeded",
            ));
        }
        // Every node a shared call inspects is element work (`xvm-gas-5`).
        if self.boundary == CONTRACT_BOUNDARY {
            crate::work_meter::count(1)?;
        }
        if let VmValue::Reference(reference) = value {
            if !self.seen.insert(reference.id()) {
                return Ok(());
            }
            return reference.with_value(|value| self.contents(value, depth));
        }
        self.contents(value, depth)
    }
    fn contents(&mut self, value: &VmValue, depth: usize) -> Result<(), VmExecutionError> {
        if let Some(kind) = execution_local_capability(value) {
            return Err(VmExecutionError::new(format!(
                "{kind} cannot cross {}",
                self.boundary
            )));
        }
        match value {
            VmValue::InterfaceDescriptor(descriptor) => {
                if self.boundary != CONTRACT_BOUNDARY {
                    return Err(VmExecutionError::new(
                        "interface descriptors cannot cross the VM boundary",
                    ));
                }
                for (name, value) in &descriptor.attributes {
                    if !descriptor.safe_storage_type(name, value) {
                        self.visit(value, depth + 1)?;
                    }
                }
                Ok(())
            }
            VmValue::Dict(entries) => {
                for (key, value) in entries {
                    if self.boundary == "the VM boundary" {
                        crate::interpreter::numeric_v2::wire_dict_key(key)?;
                    }
                    self.visit(key, depth + 1)?;
                    self.visit(value, depth + 1)?;
                }
                Ok(())
            }
            VmValue::List(items)
            | VmValue::Tuple(items)
            | VmValue::Set(items)
            | VmValue::BuiltinSet(items)
            | VmValue::FrozenSet(items) => self.items(items, depth),
            VmValue::Exception(exception) => self.items(&exception.args, depth),
            VmValue::View(view) => self.visit(&view.source, depth + 1),
            VmValue::Iterator(iterator) => {
                iterator.visit_children(&mut |value| self.visit(value, depth + 1))
            }
            _ => Ok(()),
        }
    }
    fn items(&mut self, items: &[VmValue], depth: usize) -> Result<(), VmExecutionError> {
        for item in items {
            self.visit(item, depth + 1)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod contract_boundary_tests {
    use super::*;

    #[derive(Default)]
    struct Host(u64);
    impl crate::VmHost for Host {
        fn charge_execution_cost(&mut self, cost: u64) -> Result<(), VmExecutionError> {
            self.0 += cost;
            Ok(())
        }
    }

    fn boundary_cost(value: &VmValue) -> u64 {
        let _work = crate::work_meter::Isolation::enter();
        validate_contract_values(std::iter::once(value)).unwrap();
        validate_external_values(std::iter::once(value)).unwrap();
        let mut host = Host::default();
        crate::work_meter::flush(&mut host).unwrap();
        host.0
    }

    #[test]
    fn v2_charges_every_contract_boundary_node_once() {
        let heap = VmHeap::default();
        let shared = heap
            .capture(VmValue::List(vec![
                VmValue::Int(1.into()),
                VmValue::Int(2.into()),
            ]))
            .unwrap();
        let value = VmValue::List(vec![shared.clone(), shared, VmValue::None]);
        // Root, three items and the shared list's two members once; external
        // validation is not element work.
        let unit = crate::work_meter::VM_GAS_ELEMENT_WORK;
        assert_eq!(boundary_cost(&value), 6 * unit);
    }

    fn bound_storage_get() -> VmValue {
        VmValue::BoundMethod(Box::new(crate::VmBoundMethod {
            receiver: VmValue::StorageRef(crate::VmStorageRef {
                binding: "state".into(),
                storage_type: "Variable".into(),
            }),
            method: "get".into(),
        }))
    }

    #[test]
    fn methods_proxies_and_hidden_iterator_callbacks_are_rejected() {
        let values = [
            VmValue::StorageRef(crate::VmStorageRef {
                binding: "state".into(),
                storage_type: "Variable".into(),
            }),
            VmValue::FunctionRef("private_helper".into()),
            VmValue::EventRef(std::rc::Rc::new(crate::VmEventDefinition {
                binding: "event".into(),
                event_name: "Notice".into(),
                params: VmValue::Dict(vec![]),
            })),
            bound_storage_get(),
            VmValue::List(vec![bound_storage_get()]),
            VmValue::Dict(vec![(VmValue::String("f".into()), bound_storage_get())]),
            VmValue::MappingProxy(Box::new(VmValue::Dict(vec![]))),
        ];
        for value in values {
            assert!(validate_contract_values(std::iter::once(&value)).is_err());
        }
        let heap = VmHeap::default();
        let iterator = crate::iteration::lazy(
            "map",
            &[bound_storage_get(), VmValue::List(vec![])],
            &[],
            &heap,
        )
        .unwrap();
        assert!(validate_contract_values(std::iter::once(&iterator)).is_err());
    }

    #[test]
    fn repeated_references_and_cycles_remain_shareable() {
        let heap = VmHeap::default();
        let value = heap.capture(VmValue::List(vec![])).unwrap();
        let VmValue::Reference(reference) = &value else {
            panic!()
        };
        reference.append_sequence(value.clone()).unwrap();
        validate_contract_values(std::iter::once(&value)).unwrap();
        let mut dag = VmValue::None;
        for _ in 0..40 {
            dag = heap
                .capture(VmValue::Tuple(vec![dag.clone(), dag]))
                .unwrap();
        }
        validate_contract_values(std::iter::once(&dag)).unwrap();
        assert!(reference.with_value(|value| matches!(value,VmValue::List(items) if items[0].identical(&VmValue::Reference(reference.clone())))));
    }

    #[test]
    fn shared_graph_limits_apply_across_all_call_arguments() {
        let boundary = VmValue::List(vec![VmValue::None; 131_071]);
        validate_contract_values(std::iter::once(&boundary)).unwrap();
        let too_many = VmValue::List(vec![VmValue::None; 131_072]);
        assert!(validate_contract_values(std::iter::once(&too_many)).is_err());
        let first = VmValue::List(vec![VmValue::None; 70_000]);
        let second = first.clone();
        assert!(validate_contract_values([&first, &second].into_iter()).is_err());
        let mut nested = VmValue::None;
        for _ in 0..128 {
            nested = VmValue::Tuple(vec![nested]);
        }
        validate_contract_values(std::iter::once(&nested)).unwrap();
        assert!(validate_contract_values(std::iter::once(&VmValue::Tuple(vec![nested]))).is_err());
    }
}

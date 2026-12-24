//! The persistent collections (`IP`, `SESSION`, ...) as rules see them.

use super::variable::Selector;
use crate::collection::StorageError;
use crate::transaction::Transaction;
use crate::variables::VariableValue;
use modsecurity_seclang::values::Persistent;

/// Appends what `selector` selects of the transaction's record in
/// `collection` to `values`: the value of a name; or every value, or those
/// whose name matches the expression, in the order of their names. The key
/// of each is the one it has in the storage.
pub(super) fn select(
    t: &Transaction<'_>,
    collection: Persistent,
    selector: &Selector,
    values: &mut Vec<VariableValue>,
) -> Result<(), StorageError> {
    let record = &t.records[collection];
    let variable = |key: &[u8], value: &[u8]| VariableValue::with_collection(collection.name().as_bytes(), key, value);
    match selector {
        Selector::All => record.walk(&mut |key, value| values.push(variable(key, value))),
        Selector::Key(name) => {
            let name = name.as_bytes();
            values.extend(record.get(name)?.map(|value| variable(&record.key_of(name), &value)));
            Ok(())
        }
        Selector::Regex(regex) => record.walk(&mut |key, value| {
            if regex.is_match(record.name_of(key)) {
                values.push(variable(key, value));
            }
        }),
    }
}

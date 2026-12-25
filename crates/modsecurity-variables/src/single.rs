//! A variable with one value (the method of a request).

use std::cell::OnceCell;

use crate::{VariableOrigin, VariableValue};

/// A variable with one value: empty until it is set.
#[derive(Debug, Clone)]
pub struct SingleVariable {
    name: &'static str,
    /// Made when the variable is first set or read: a program may have many
    /// variables for each input and set a few.
    value: OnceCell<VariableValue>,
}

impl SingleVariable {
    /// An empty variable; it allocates nothing until it is set or read.
    pub fn new(name: &'static str) -> Self {
        SingleVariable { name, value: OnceCell::new() }
    }

    fn get_or_empty(&self) -> &VariableValue {
        self.value.get_or_init(|| VariableValue::new(self.name.as_bytes(), b""))
    }

    /// The bytes of the value.
    pub fn value(&self) -> &[u8] {
        self.value.get().map_or(b"", VariableValue::value)
    }

    /// Where the value starts in the input: the offset of its last origin,
    /// 0 without one.
    pub fn offset(&self) -> usize {
        self.value.get().and_then(|value| value.origins().last()).map_or(0, |origin| origin.offset)
    }

    /// The value with the name of the variable and its origins. It is
    /// shared, not copied.
    pub fn to_value(&self) -> VariableValue {
        self.get_or_empty().clone()
    }

    /// Sets the value, which is at `offset` of the input as it is.
    pub fn set(&mut self, value: &[u8], offset: usize) {
        self.set_at(value, VariableOrigin { offset, length: value.len() });
    }

    /// Sets the value, which is made of what the input has at `origin` (its
    /// decoded form, its length).
    pub fn set_at(&mut self, value: &[u8], origin: VariableOrigin) {
        match self.value.get_mut() {
            Some(current) => {
                current.set_value(value);
                current.clear_origins();
                current.add_origin(origin);
            }
            None => {
                // Built at once, in a buffer of its size.
                let mut first = VariableValue::new(self.name.as_bytes(), value);
                first.add_origin(origin);
                self.value = OnceCell::from(first);
            }
        }
    }

    /// Sets the value to `1` or `0`: the variable is a flag.
    pub fn set_flag(&mut self, on: bool, offset: usize) {
        self.set(if on { b"1" } else { b"0" }, offset);
    }

    /// Sets the value, which is made of one more place of the input (a sum
    /// over all of its parts): `origins` are added to the ones it has.
    pub fn set_adding_origins(&mut self, value: &[u8], origins: impl IntoIterator<Item = VariableOrigin>) {
        self.get_or_empty();
        let current = self.value.get_mut().expect("made above");
        current.set_value(value);
        for origin in origins {
            current.add_origin(origin);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A value set again replaces the one before, and its origin.
    #[test]
    fn set_replaces_value_and_origin() {
        let mut v = SingleVariable::new("LAST_LINE");
        for i in 0..1000 {
            v.set(format!("value {i}").as_bytes(), i);
        }
        let value = v.to_value();
        assert_eq!((value.key(), value.value()), (&b"LAST_LINE"[..], &b"value 999"[..]));
        assert_eq!(value.origins(), &[VariableOrigin { offset: 999, length: 9 }]);
        assert_eq!((v.value(), v.offset()), (&b"value 999"[..], 999));

        v.set_at(b"abc", VariableOrigin { offset: 5, length: 7 });
        assert_eq!(v.to_value().origins(), &[VariableOrigin { offset: 5, length: 7 }]);
    }

    /// A variable allocates nothing until it is set or read, and reads as
    /// the empty value of its name until then.
    #[test]
    fn made_when_first_set_or_read() {
        let v = SingleVariable::new("BODY");
        assert_eq!((v.value(), v.offset()), (&b""[..], 0));
        assert!(v.value.get().is_none());
        let value = v.to_value();
        assert_eq!((value.key(), value.value(), value.origins().len()), (&b"BODY"[..], &b""[..], 0));
        assert!(v.value.get().is_some());

        let mut w = SingleVariable::new("METHOD");
        w.set(b"GET", 0);
        assert_eq!(w.value(), b"GET");
    }

    /// A value computed from several places keeps all of them.
    #[test]
    fn set_adding_origins() {
        let mut v = SingleVariable::new("TOTAL_SIZE");
        v.set_adding_origins(b"2", [VariableOrigin { offset: 0, length: 1 }, VariableOrigin { offset: 2, length: 1 }]);
        v.set_adding_origins(b"4", [VariableOrigin { offset: 4, length: 1 }, VariableOrigin { offset: 6, length: 1 }]);
        let value = v.to_value();
        assert_eq!((value.value(), value.origins().len()), (&b"4"[..], 4));
        assert_eq!(v.offset(), 6);
    }
}

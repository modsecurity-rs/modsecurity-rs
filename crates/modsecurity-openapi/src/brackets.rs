//! Names in brackets, `content[0][name]`, by which form fields and
//! `deepObject` parameters write a structure.

use serde_json::{Map, Value};

use super::schema::Schema;

/// Deepest nesting of brackets accepted. Bounds the recursion of
/// [`insert`].
pub const MAX_NESTING: usize = 32;

/// `content[0][name]` → (`content`, [`0`, `name`]).
///
/// A name with brackets is a name followed by `[segment]`s and nothing
/// else. Anything after a `]` that does not open a segment (`a[b]c`), or
/// a `[` that is not closed (`a[b`), is an error: backends differ on it
/// (PHP drops the `c` and reads `a[b` as `a_b`, others keep the name as
/// written). (`c` was dropped, and `a[b` read as `a[b]`.)
pub fn split(key: &str) -> Result<(String, Vec<String>), String> {
    let Some(open) = key.find('[') else {
        return Ok((key.to_string(), Vec::new()));
    };
    let top = key[..open].to_string();
    let mut path = Vec::new();
    let mut rest = &key[open..];
    while !rest.is_empty() {
        let segment = rest.strip_prefix('[').ok_or_else(|| format!("'{rest}' follows a ']'"))?;
        let close = segment.find(']').ok_or("a '[' is not closed")?;
        path.push(segment[..close].to_string());
        rest = &segment[close + 1..];
    }
    Ok((top, path))
}

/// Whether a segment is the index of an array: a number, or nothing, which
/// appends (`a[]`). Any other is the name of a property.
fn is_index(segment: &str) -> bool {
    segment.chars().all(|c| c.is_ascii_digit())
}

/// The schema of the value at `path` in one of `schema`.
pub fn schema_at<'d>(schema: Schema<'d>, path: &[String]) -> Schema<'d> {
    path.iter()
        .fold(schema, |schema, segment| if is_index(segment) { schema.items() } else { schema.property(segment) })
}

/// Insert `leaf` at `path` inside `target` (`Null` where nothing is yet),
/// creating arrays for numeric or empty segments and objects otherwise.
///
/// Array indexes must be dense: an index may address an existing item or
/// append one, but never skip ahead. Otherwise a key like `a[99999]` could
/// make the decoder allocate arbitrarily large arrays.
///
/// A place is given one value: `a[b]=1&a[b]=2`, `a=1&a[b]=2` and
/// `a[b]=1&a[0]=2` are errors, since one backend keeps the first, another
/// the last, and a third both. (The last was kept.)
pub fn insert(target: &mut Value, path: &[String], leaf: Value) -> Result<(), String> {
    if path.len() > MAX_NESTING {
        return Err(format!("nesting deeper than {MAX_NESTING} levels"));
    }
    let Some((segment, rest)) = path.split_first() else {
        if !target.is_null() {
            return Err("a value is given twice".to_string());
        }
        *target = leaf;
        return Ok(());
    };

    if is_index(segment) {
        if target.is_null() {
            *target = Value::Array(Vec::new());
        }
        let Some(items) = target.as_array_mut() else {
            return Err(format!("'[{segment}]' is an index where a value or a name was given"));
        };
        let index = if segment.is_empty() {
            items.len()
        } else {
            segment.parse::<usize>().map_err(|_| format!("invalid array index '{segment}'"))?
        };
        if index > items.len() {
            return Err(format!("array index {index} skips ahead of the {} items received so far", items.len()));
        }
        if index == items.len() {
            items.push(Value::Null);
        }
        insert(&mut items[index], rest, leaf)
    } else {
        if target.is_null() {
            *target = Value::Object(Map::new());
        }
        let Some(object) = target.as_object_mut() else {
            return Err(format!("'[{segment}]' is a name where a value or an index was given"));
        };
        insert(object.entry(segment.clone()).or_insert(Value::Null), rest, leaf)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn names_in_brackets() {
        assert_eq!(split("a"), Ok(("a".into(), vec![])));
        assert_eq!(split("content[0][name]"), Ok(("content".into(), vec!["0".into(), "name".into()])));
        assert_eq!(split("x[]"), Ok(("x".into(), vec!["".into()])));
        assert_eq!(split("x[a[b]]"), Err("']' follows a ']'".into()));
        for malformed in ["a[b]c", "a[b", "a[b]]", "a[b][c"] {
            assert!(split(malformed).is_err(), "{malformed}");
        }
    }

    #[test]
    fn a_structure_is_built() {
        let mut v = Value::Null;
        insert(&mut v, &["0".into(), "name".into()], json!(true)).unwrap();
        insert(&mut v, &["0".into(), "age".into()], json!(4)).unwrap();
        insert(&mut v, &["1".into(), "name".into()], json!(false)).unwrap();
        insert(&mut v, &["".into()], json!("appended")).unwrap();
        assert_eq!(v, json!([{"name": true, "age": 4}, {"name": false}, "appended"]));
    }

    #[test]
    fn an_index_that_skips_ahead_and_deep_nesting_are_refused() {
        let mut v = Value::Null;
        assert!(insert(&mut v, &["99999".into()], json!(1)).is_err());
        let deep: Vec<String> = (0..=MAX_NESTING).map(|i| i.to_string()).collect();
        assert!(insert(&mut v, &deep, json!(1)).is_err());
    }
}

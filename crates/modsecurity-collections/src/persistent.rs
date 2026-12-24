//! The persistent collections, one storage each.

/// One of the persistent collections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Persistent {
    Global,
    Ip,
    Resource,
    Session,
    User,
}

impl Persistent {
    /// Every one, in the order of the enum: `ALL[c as usize]` is `c`.
    pub const ALL: [Persistent; 5] =
        [Persistent::Global, Persistent::Ip, Persistent::Resource, Persistent::Session, Persistent::User];

    /// The collection name (`IP`, ...).
    pub fn name(self) -> &'static str {
        match self {
            Persistent::Global => "GLOBAL",
            Persistent::Ip => "IP",
            Persistent::Resource => "RESOURCE",
            Persistent::Session => "SESSION",
            Persistent::User => "USER",
        }
    }

    /// The collection named `name`, ignoring case (`ip`, `IP`, `Ip`, ...).
    pub fn parse(name: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|c| name.eq_ignore_ascii_case(c.name().as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::Persistent;

    #[test]
    fn all_is_in_the_order_of_the_enum() {
        assert!(Persistent::ALL.iter().enumerate().all(|(i, &c)| c as usize == i));
    }

    #[test]
    fn names_are_read_ignoring_case() {
        for name in ["ip", "IP", "Ip", "iP"] {
            assert_eq!(Persistent::parse(name.as_bytes()), Some(Persistent::Ip), "{name}");
        }
        assert_eq!(Persistent::parse(b"resource"), Some(Persistent::Resource));
        assert_eq!(Persistent::parse(b"Session"), Some(Persistent::Session));
        for name in ["tx", "ips", "", "i"] {
            assert_eq!(Persistent::parse(name.as_bytes()), None, "{name}");
        }
    }
}

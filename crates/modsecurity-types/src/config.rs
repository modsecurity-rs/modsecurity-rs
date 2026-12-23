//! Values of the configuration that more than one crate reads: the
//! persistent collections, and what `SecParseXmlIntoArgs` says.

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

/// `SecParseXmlIntoArgs` and `ctl:parseXmlIntoArgs`: whether the text and
/// the attributes of an XML body become arguments, and whether the
/// document is still built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmlIntoArgs {
    On,
    Off,
    /// The arguments without the document.
    OnlyArgs,
}

impl XmlIntoArgs {
    /// The setting written `name` (`On`, `Off`, `OnlyArgs`, in any case).
    pub fn from_name(name: &str) -> Option<Self> {
        [("On", Self::On), ("Off", Self::Off), ("OnlyArgs", Self::OnlyArgs)]
            .into_iter()
            .find(|(word, _)| word.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }

    /// The setting as the debug log shows it.
    pub fn name(self) -> &'static str {
        match self {
            XmlIntoArgs::On => "True",
            XmlIntoArgs::Off => "False",
            XmlIntoArgs::OnlyArgs => "OnlyArgs",
        }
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

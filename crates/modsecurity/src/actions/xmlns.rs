//! `xmlns:prefix=uri` — declares an XML namespace for the `XML`
//! variable's XPath expressions (read by that variable).

use crate::actions::action::Action;

#[derive(Debug)]
pub struct XmlNs {
    pub prefix: String,
    pub uri: String,
}

impl Action for XmlNs {
    fn name(&self) -> &'static str {
        "xmlns"
    }
}

//! The route of a request path among the document's path templates.

use super::template::{Captures, Template};

/// The names of the path parameters (from the template) and their values
/// (from the request path), in template order.
pub type PathParams<'s, 'p> = Vec<(&'s str, &'p str)>;

/// Finds the index of a route by path. Paths have no trailing slash.
#[derive(Default)]
pub struct Router {
    /// The templates with at most one parameter in a segment.
    tree: matchit::Router<usize>,
    /// The others, which the tree cannot hold.
    templates: Vec<(Template, usize)>,
}

/// Two templates match the path, or one more than one way.
#[derive(Debug, PartialEq)]
pub struct Ambiguous;

impl Router {
    pub fn insert(&mut self, template: &str, route: usize) -> Result<(), String> {
        match Template::several_in_a_segment(template) {
            Some(template) => self.templates.push((template?, route)),
            None => self.tree.insert(template, route).map_err(|e| e.to_string())?,
        }
        Ok(())
    }

    /// The route of `path`. A concrete path (no parameter) wins over
    /// templates.
    pub fn find<'s, 'p>(&'s self, path: &'p str) -> Result<Option<(usize, PathParams<'s, 'p>)>, Ambiguous> {
        let mut found = None;
        if let Ok(m) = self.tree.at(path) {
            if m.params.is_empty() {
                return Ok(Some((*m.value, Vec::new())));
            }
            found = Some((*m.value, m.params.iter().collect()));
        }
        for (template, route) in &self.templates {
            match template.captures(path) {
                Captures::None => {}
                Captures::One(params) if found.is_none() => found = Some((*route, params)),
                Captures::One(_) | Captures::Ambiguous => return Err(Ambiguous),
            }
        }
        Ok(found)
    }
}

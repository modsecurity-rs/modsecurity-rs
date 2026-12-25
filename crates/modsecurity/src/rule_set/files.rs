//! The files a configuration names, from memory or from the disk.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;

use crate::utils::system::{expand_env, find_resource, parent_dir};
use modsecurity_operators::{ResourceLookup, Resources};

/// The files given in memory ([`crate::RulesBuilder::add_file`]); any other
/// file is on the disk. Everything that loads a configuration looks for
/// its files, and reads them, here.
#[derive(Debug, Clone, Default)]
pub(crate) struct Files {
    in_memory: BTreeMap<String, Cow<'static, [u8]>>,
}

impl Files {
    pub(crate) fn add(&mut self, name: String, contents: Cow<'static, [u8]>) {
        self.in_memory.insert(name, contents);
    }

    /// The files the path of an `Include` names, sorted by name.
    pub(crate) fn expand(&self, path: &str) -> Vec<String> {
        let in_memory: Vec<String> = self.matching(path).cloned().collect();
        if !in_memory.is_empty() {
            return in_memory;
        }
        // A name that is a file as it is written is that file, whatever a
        // shell would make of it (a space splits it, a parenthesis is an
        // error); any other is expanded (`*.conf`, `$DIR/rules.conf`).
        if Path::new(path).is_file() { vec![path.to_string()] } else { expand_env(path) }
    }

    /// The names in memory that `path` matches. One `*` in it stands for
    /// any text without a `/`.
    fn matching<'a>(&'a self, path: &'a str) -> impl Iterator<Item = &'a String> {
        self.in_memory.keys().filter(move |name| match path.split_once('*') {
            None => *name == path,
            Some((before, after)) => name
                .strip_prefix(before)
                .and_then(|rest| rest.strip_suffix(after))
                .is_some_and(|between| !between.contains('/')),
        })
    }
}

impl Resources for Files {
    /// A file in memory comes before one on the disk: the files next to a
    /// configuration in memory are the ones it was given with.
    fn find(&self, resource: &str, config: &str) -> ResourceLookup {
        let relative = format!("{}/{resource}", parent_dir(config));
        for name in [resource, &relative] {
            if self.matching(name).next().is_some() {
                return ResourceLookup { path: Some(name.to_string()), looked_at: String::new() };
            }
        }
        find_resource(resource, config)
    }

    fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        match path.to_str().and_then(|name| self.in_memory.get(name)) {
            Some(contents) => Ok(contents.to_vec()),
            None => std::fs::read(path),
        }
    }

    fn download(&self, url: &str) -> Result<Vec<u8>, String> {
        crate::utils::https_client::fetch(url, Default::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(names: &[&'static str]) -> Files {
        let mut files = Files::default();
        for name in names {
            files.add(name.to_string(), name.as_bytes().into());
        }
        files
    }

    #[test]
    fn a_star_matches_within_one_directory() {
        let files = files(&["@crs/b.conf", "@crs/a.conf", "@crs/words.data", "@crs/old/c.conf", "main.conf"]);
        assert_eq!(files.expand("@crs/*.conf"), ["@crs/a.conf", "@crs/b.conf"]);
        assert_eq!(files.expand("@crs/a.conf"), ["@crs/a.conf"]);
        assert_eq!(files.expand("*.conf"), ["main.conf"]);
        // What is before the `*` and what is after it do not overlap.
        assert!(files.expand("@crs/a.conf*.conf").is_empty());
        assert!(files.expand("@crs/none.conf").is_empty());
    }

    #[test]
    fn a_file_is_found_as_named_then_next_to_the_configuration() {
        let files = files(&["words.data", "@crs/words.data", "@crs/more.data"]);
        let find = |name: &str| files.find(name, "@crs/a.conf").path;
        assert_eq!(find("words.data").as_deref(), Some("words.data"));
        assert_eq!(find("more.data").as_deref(), Some("@crs/more.data"));
        assert_eq!(find("none.data"), None);
    }

    /// The files in memory are added to those of the disk, and come first.
    #[test]
    fn a_file_in_memory_comes_before_one_on_the_disk() {
        let file = std::env::temp_dir().join(format!("msrs-files-{}", std::process::id()));
        std::fs::write(&file, "on the disk").unwrap();
        let path = file.to_str().unwrap();
        let mut files = files(&["other"]);
        assert_eq!(files.find(path, "").path.as_deref(), Some(path));
        assert_eq!(files.expand(path), [path]);
        assert_eq!(files.read(&file).unwrap(), b"on the disk");
        files.add(path.to_string(), b"in memory".into());
        assert_eq!(files.read(&file).unwrap(), b"in memory");
        std::fs::remove_file(&file).unwrap();
    }
}

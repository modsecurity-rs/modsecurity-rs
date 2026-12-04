//! `modsec-rules-check`, after `tools/rules-check/rules-check.cc` of the original ModSecurity.
//!
//! Loads every argument (a file name, or SecLang directives given on the
//! command line) into one rules set and reports how many rules each one
//! added, or the parser error.
//!
//! With `--analyze`, it then prints what the rule set does for every
//! transaction (`rules_set::analysis`): how many rules of each phase
//! always match, never match or are never evaluated, and what a rule
//! author may want to look at (rules that never run, `TX` variables read
//! and never written, markers that do not exist).

use std::ffi::OsStr;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

use modsecurity::RulesSet;
use modsecurity::internal::{analyze, take_parser_error};

fn print_help(name: &str) {
    println!("Use: {} [--analyze] [<filename>|SecLangCommand]", name);
    println!();
}

fn main() {
    // The arguments as bytes: a file name or a rule need not be UTF-8.
    let mut args: Vec<Vec<u8>> = std::env::args_os().map(|a| a.into_vec()).collect();
    let analysis = args.iter().skip(1).any(|a| a == b"--analyze");
    args.retain(|a| a != b"--analyze");
    let mut rules = RulesSet::new();
    let mut ret = 0;

    if args.len() < 2 {
        let name = args.first().map(|a| String::from_utf8_lossy(a).into_owned());
        print_help(name.as_deref().unwrap_or("modsec-rules-check"));
        return;
    }

    for arg in &args[1..] {
        // strip arg from leading and trailing '"' chars
        let start = arg.iter().position(|&c| c != b'"').unwrap_or(arg.len());
        let end = arg.iter().rposition(|&c| c != b'"').map_or(start, |last| last + 1);
        let arg = &arg[start..end];

        if arg.is_empty() {
            continue;
        }

        print!(" : {}  --  ", String::from_utf8_lossy(arg));
        let path = Path::new(OsStr::from_bytes(arg));
        let r = if std::fs::metadata(path).is_ok() { rules.load_file(path) } else { rules.load_bytes(arg, "") };

        let mut err = String::new();
        let loaded = match r {
            Ok(n) => n as i64,
            Err(_) => {
                // The errors are reported (and forgotten) per argument.
                err = take_parser_error(&mut rules);
                ret = -1;
                -1
            }
        };
        println!("Loaded {} rules.", loaded);
        if !err.is_empty() {
            eprintln!("    {}", err);
        }
    }

    if analysis && ret == 0 {
        println!();
        print!("{}", analyze(&rules));
        println!();
    }

    if ret < 0 {
        println!("Test failed.");
    } else {
        println!("Test ok.");
    }

    std::process::exit(ret);
}

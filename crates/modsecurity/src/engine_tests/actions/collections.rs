//! `initcol`, `setsid`, `setuid`, `setrsc`, `expirevar` and `setenv`.

use crate::collection::Persistent;
use crate::engine_tests::get;
use crate::test_support::has_log;

#[test]
fn collection_keys() {
    let conf = "SecAction \"id:1,phase:1,pass,nolog,setsid:s1,setuid:u1,setrsc:r1\"";
    get(conf, "/", |t| {
        assert_eq!(t.collections.persistent(Persistent::Session).key(), b"s1");
        assert_eq!(t.collections.persistent(Persistent::User).key(), b"u1");
        assert_eq!(t.collections.persistent(Persistent::Resource).key(), b"r1");
        assert!(has_log(t, "Session ID initiated with value: 's1'."));
        assert!(has_log(t, "User collection initiated with value: 'u1'."));
        assert!(has_log(t, "RESOURCE initiated with value: 'r1'."));
    });

    let conf = "SecAction \"id:1,phase:1,pass,nolog,initcol:ip=k1,initcol:global=k2,initcol:resource=k3\"";
    get(conf, "/", |t| {
        assert_eq!(t.collections.persistent(Persistent::Ip).key(), b"k1");
        assert_eq!(t.collections.persistent(Persistent::Global).key(), b"k2");
        assert_eq!(t.collections.persistent(Persistent::Resource).key(), b"k3");
        assert!(has_log(t, "Collection `ip' initialized with value: k1"));
        assert!(has_log(t, "Collection `global' initialized with value: k2"));
        assert!(has_log(t, "Collection `resource' initialized with value: k3"));
    });
}

/// A variable that expires in 0 seconds is gone at once. The collection is
/// named in any case, as everywhere else. (`expirevar` used to know only
/// lowercase names: `expirevar:IP.foo=0` did nothing.)
#[test]
fn expirevar() {
    // The persistent storage may be shared by tests running at once: the
    // key is one only this test uses.
    let conf = |expire: &str| {
        format!(
            "SecAction \"id:1,phase:1,pass,nolog,initcol:ip=engine-expirevar,setvar:tx.name=foo,setvar:ip.foo=v\"\n\
             SecAction \"id:2,phase:1,pass,nolog{expire}\""
        )
    };
    let is_set = |expire: &str| {
        get(&conf(expire), "/", |t| t.collections.persistent(Persistent::Ip).get(b"foo").unwrap().is_some())
    };
    assert!(is_set(""));
    for name in ["ip.foo", "IP.foo", "Ip.foo", "IP.%{tx.name}"] {
        assert!(!is_set(&format!(",expirevar:{name}=0")), "{name}");
    }
    get(&conf(",expirevar:ip.foo=0"), "/", |t| {
        assert!(has_log(t, "Setting variable `foo' to expire in 0 seconds."));
    });
}

/// An `expirevar` that names no variable of a persistent collection says so
/// in the debug log.
#[test]
fn expirevar_of_something_else() {
    for (expire, message) in [
        ("ip.foo=1x", "Non-numeric expiry seconds found in expirevar expression."),
        ("foo=10", "No collection found in expirevar expression."),
        (
            "tx.bar=10",
            "Invalid collection found in expirevar expression: collection must be `ip', `global', `resource', \
             `user' or `session'",
        ),
        ("tx.bar=10", "Setting variable `bar' to expire in 10 seconds."),
    ] {
        let conf = format!("SecAction \"id:1,phase:1,pass,nolog,expirevar:{expire}\"");
        assert!(get(&conf, "/", |t| has_log(t, message)), "{expire}");
    }
}

/// `setenv` sets a variable of the transaction: the process does not see it.
#[test]
fn setenv() {
    let conf = "SecAction \"id:1,phase:1,pass,nolog,setenv:MSRS_ACTIONS_TEST=a=b\"";
    get(conf, "/", |t| {
        assert_eq!(t.variable_envs.get(b"MSRS_ACTIONS_TEST".as_slice()), Some(&b"a=b".to_vec()));
        assert!(has_log(t, "Setting environment variable: MSRS_ACTIONS_TEST to a=b"));
    });
    assert!(std::env::var_os("MSRS_ACTIONS_TEST").is_none());
}

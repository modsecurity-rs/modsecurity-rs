//! Requests and responses of the `http` crate.

use crate::instance::ModSecurity;
use crate::rules_set::{Rules, RulesBuilder};
use crate::transaction::Transaction;
use http::{Request, Response, Version};

fn rules(conf: &str) -> Rules {
    let mut rules = RulesBuilder::new();
    rules.load(&format!("SecRuleEngine On\n{conf}")).unwrap();
    rules.build()
}

#[test]
fn request_head() {
    let ms = ModSecurity::new();
    let rules = rules(
        "SecRule REQUEST_LINE \"@streq POST /a?b=c HTTP/1.0\" \"id:1,phase:1,deny,status:401\"\n\
         SecRule REQUEST_HEADERS:X-Test \"@streq yes\" \"id:2,phase:1,deny,status:402\"\n",
    );
    let request = |version, header| {
        let mut b = Request::post("/a?b=c").version(version);
        if header {
            b = b.header("X-Test", "yes");
        }
        b.body(()).unwrap()
    };

    let mut t = Transaction::new(&ms, &rules, None);
    t.process_request_head(&request(Version::HTTP_10, false));
    assert_eq!(t.intervention().map(|it| it.status), Some(401));

    let mut t = Transaction::new(&ms, &rules, None);
    t.process_request_head(&request(Version::HTTP_11, true));
    assert_eq!(t.intervention().map(|it| it.status), Some(402));

    let mut t = Transaction::new(&ms, &rules, None);
    t.process_request_head(&request(Version::HTTP_11, false));
    assert_eq!(t.intervention(), None);
}

#[test]
fn http2_target_and_host() {
    let ms = ModSecurity::new();
    let rules = rules(
        "SecRule REQUEST_URI \"@streq /p?q=1\" \"id:1,phase:1,pass,setvar:tx.uri=1\"\n\
         SecRule REQUEST_HEADERS:Host \"@streq example.com\" \"id:2,phase:1,pass,setvar:tx.host=1\"\n\
         SecRule TX:URI \"@eq 1\" \"id:3,phase:1,chain,deny,status:418\"\n\
         SecRule TX:HOST \"@eq 1\" \"\"\n",
    );
    let request = Request::get("https://example.com/p?q=1").version(Version::HTTP_2).body(()).unwrap();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_request_head(&request);
    assert_eq!(t.intervention().map(|it| it.status), Some(418));
}

#[test]
fn response_head() {
    let ms = ModSecurity::new();
    let rules = rules(
        "SecRule RESPONSE_STATUS \"@streq 404\" \"id:1,phase:3,chain,deny,status:403\"\n\
         SecRule RESPONSE_PROTOCOL \"@streq HTTP 2.0\" \"chain\"\n\
         SecRule RESPONSE_HEADERS:Content-Type \"@streq text/plain\" \"\"\n",
    );
    let mut t = Transaction::new(&ms, &rules, None);
    let response =
        Response::builder().status(404).version(Version::HTTP_2).header("Content-Type", "text/plain").body(()).unwrap();
    t.process_response_head(&response);
    assert_eq!(t.intervention().map(|it| it.status), Some(403));
}

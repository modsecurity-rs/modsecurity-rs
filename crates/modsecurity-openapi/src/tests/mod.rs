//! Tests of the crate as a whole. All but `documents` and `requests` are
//! adapted from libopenapi-validator (MIT; see
//! `LICENSE-libopenapi-validator.md` at the root of the crate).

mod common;
mod directional_schema;
mod documents;
mod request_body;
mod request_parameters;
mod requests;
mod schema_validation;
mod schema_validation_openapi;
mod schema_validation_urlencoded;
mod schema_validation_xml;

//! Kytheos Lookalike Domain Finder.
//!
//! Generates the names criminals register to impersonate a brand (other
//! endings, typos, look-alike characters, brand plus a word) and checks which
//! are registered and set up for email or a website. Public DNS only; nothing
//! is contacted on the lookalike domains themselves.

pub mod generate;
pub mod scan;

pub use generate::{candidates, Candidate, Technique};
pub use scan::{
    scan, scan_page, Finding, LookalikePage, LookalikeReport, Risk, ENGINE_VERSION, MAX_COST,
};

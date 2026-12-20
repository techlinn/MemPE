use std::collections::HashMap;
use std::ops::RangeInclusive;

pub(crate) type NameHints = HashMap<u32, NameHint>;

#[derive(Clone)]
pub(crate) enum NameHint {
    Length(RangeInclusive<usize>),
    Ordinal(u32),
    Among(&'static [&'static str]),
}

#[derive(Clone)]
pub(crate) struct ModuleImports {
    pub(crate) module: Option<String>,
    pub(crate) first_thunk: u32,
    pub(crate) functions: Vec<ImportedFunction>,
}

#[derive(Clone)]
pub(crate) enum ImportedFunction {
    Name(String),
    Ordinal(u16),
    OrdinalFromAddress,
    NameFromAddress,
}

use std::cell::Cell;

const STEPS_PER_UNPACK: u64 = 2_000_000_000;

#[derive(Clone, Copy)]
struct Meter {
    refused: bool,
    system_calls: usize,
    api_calls: usize,
}

const UNMETERED: Meter = Meter {
    refused: false,
    system_calls: 0,
    api_calls: 0,
};

thread_local! {
    static METER: Cell<Meter> = const { Cell::new(UNMETERED) };
    static LEFT: Cell<u64> = const { Cell::new(u64::MAX) }; // burnt every step
}

pub(crate) struct Metered<T> {
    pub(crate) result: T,
    pub(crate) ran_dry: bool,
    pub(crate) skipped_system_calls: usize,
    pub(crate) skipped_api_calls: usize,
}

// one budget per unpack, emulation outside it runs unmetered
pub(crate) fn metered<T>(run: impl FnOnce() -> T) -> Metered<T> {
    let outer_meter = METER.replace(UNMETERED);
    let outer_left = LEFT.replace(STEPS_PER_UNPACK);

    let result = run();

    let inner = METER.replace(outer_meter);
    LEFT.set(outer_left);
    Metered {
        result,
        ran_dry: inner.refused,
        skipped_system_calls: inner.system_calls,
        skipped_api_calls: inner.api_calls,
    }
}

pub(super) fn burn() -> Option<()> {
    let Some(rest) = LEFT.get().checked_sub(1) else {
        let mut meter = METER.get();
        meter.refused = true;
        METER.set(meter);
        return None;
    };

    LEFT.set(rest);
    Some(())
}

pub(super) fn ran_dry() -> bool {
    METER.get().refused
}

pub(super) fn note_system_call() {
    let mut meter = METER.get();
    meter.system_calls += 1;
    METER.set(meter);
}

pub(super) fn note_api_call() {
    let mut meter = METER.get();
    meter.api_calls += 1;
    METER.set(meter);
}

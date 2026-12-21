//! Cleanup that runs whatever happens: each step registered here is undone
//! in reverse order by [`Teardown::run`], or by drop if startup fails half-way
//! (or a panic unwinds).

type Step = Box<dyn FnOnce() + Send>;

#[derive(Default)]
pub struct Teardown {
    steps: Vec<(String, Step)>,
}

impl Teardown {
    pub fn new() -> Teardown {
        Teardown::default()
    }

    pub fn push(&mut self, what: &str, undo: impl FnOnce() + Send + 'static) {
        self.steps.push((what.to_owned(), Box::new(undo)));
    }

    /// Run every registered step, last first. Each runs at most once.
    pub fn run(&mut self) {
        while let Some((what, undo)) = self.steps.pop() {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(undo));
            if r.is_err() {
                crate::errln!("meshd: cleanup step `{what}` panicked; continuing");
            }
        }
    }
}

impl Drop for Teardown {
    fn drop(&mut self) {
        self.run();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn steps_run_in_reverse_once() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut t = Teardown::new();
        for i in 0..3 {
            let l = log.clone();
            t.push("s", move || l.lock().unwrap().push(i));
        }
        t.run();
        t.run();
        drop(t);
        assert_eq!(*log.lock().unwrap(), vec![2, 1, 0]);
    }

    #[test]
    fn drop_runs_the_steps_and_a_panic_does_not_stop_the_rest() {
        let log = Arc::new(Mutex::new(Vec::new()));
        {
            let mut t = Teardown::new();
            let l = log.clone();
            t.push("first", move || l.lock().unwrap().push("first"));
            t.push("bad", || panic!("boom"));
            let l = log.clone();
            t.push("last", move || l.lock().unwrap().push("last"));
        }
        assert_eq!(*log.lock().unwrap(), vec!["last", "first"]);
    }
}

use std::{sync::Mutex, time::SystemTime};

use crate::time::WallClock;

#[derive(Debug)]
pub(crate) struct ManualClock {
  value: Mutex<SystemTime>,
}

impl ManualClock {
  pub(crate) fn new(value: SystemTime) -> Self {
    Self {
      value: Mutex::new(value),
    }
  }

  pub(crate) fn set(&self, value: SystemTime) {
    *self.value.lock().unwrap() = value;
  }
}

impl WallClock for ManualClock {
  fn now(&self) -> SystemTime {
    *self.value.lock().unwrap()
  }
}

//! Shared value-construction helpers for storage test lanes.
//!
//! The backend-neutral contract suite (`contract_suite.rs`) and the
//! crash matrices share these constructors; a single definition prevents
//! them from drifting.

use std::sync::Arc;

use crate::{QualifiedTag, StoreKey, StoreNamespace, StoreValue, TransactionId};

pub(crate) fn namespace(name: &str) -> StoreNamespace {
  StoreNamespace::new(QualifiedTag::parse(&format!("radiata.woooo.tech/metadata/{name}")).unwrap())
}

pub(crate) fn key(bytes: &[u8]) -> StoreKey {
  StoreKey::new(Arc::from(bytes))
}

pub(crate) fn value(bytes: &[u8]) -> StoreValue {
  StoreValue::new(Arc::from(bytes))
}

pub(crate) fn transaction_id(index: u64) -> TransactionId {
  TransactionId::parse(&format!("txn-{index:021}")).unwrap()
}

#[cfg(all(test, feature = "redb"))]
use std::{
  env, fs, io,
  path::{Path, PathBuf},
  process,
  time::Duration,
};

/// The crash-matrix child wait bound shared by every subprocess lane.
/// The crash-matrix child timeout; crash-matrix lanes are test-only and
/// never compile into fuzz builds.
#[cfg(all(test, feature = "redb"))]
pub(crate) const CRASH_CHILD_TIMEOUT: Duration = Duration::from_secs(30);

/// The environment variable through which a crash-matrix parent hands its
/// child the path of the crash-point record. The path is the parent's
/// choice alone: children never derive it, so no lane carries its own
/// filename convention.
#[cfg(all(test, feature = "redb"))]
pub(crate) const CRASH_RECORD_ENV: &str = "RADIATA_CRASH_POINT_RECORD";

/// How much of each captured child stream a missing-record failure
/// reports: enough for the child's own panic and the head of its
/// backtrace.
#[cfg(all(test, feature = "redb"))]
const CHILD_OUTPUT_TAIL_CHARS: usize = 2_000;

/// Records that the scripted crash point was reached, then aborts the
/// process: the single abort site behind every `crash_hook`.
///
/// A crash matrix is only evidence when the child is proven to have died
/// AT its scripted boundary: a child that panics earlier also exits
/// abnormally, and the parent's exact-old-state assertions still pass on
/// the untouched seed, so an unproven abort rots the matrix into a false
/// green. [`run_crash_child`] therefore requires this record and asserts
/// that it names the requested point.
///
/// The record is one unbuffered `std::fs::write` of the decimal point, so
/// the kernel owns the bytes before `abort()` runs and the parent reads
/// them back through the same page cache. No `sync_all`: the reader is a
/// sibling process on this machine, not a post-power-loss reader. A point
/// that cannot be recorded panics, so the parent reports that cause from
/// the captured stderr tail.
#[cfg(all(test, feature = "redb"))]
pub(crate) fn abort_at_crash_point(point: u8) -> ! {
  let path = match env::var_os(CRASH_RECORD_ENV) {
    Some(path) => PathBuf::from(path),
    None => panic!(
      "crash point {point} reached but {CRASH_RECORD_ENV} is unset: only a crash-matrix parent \
       hands out a crash-point record path"
    ),
  };
  if let Err(error) = fs::write(&path, point.to_string()) {
    panic!(
      "crash point {point} reached but its record {} cannot be written: {error}",
      path.display()
    );
  }
  process::abort()
}

/// Spawns the current test binary as one crash-matrix child (single
/// source for the JSON adapter and resource register lanes): exact test
/// filter, environment-selected crash directory and point, and the
/// crash-point record path.
///
/// Panics unless the child terminates abnormally within the timeout AND
/// its record proves the scripted crash point was reached. Only the pair
/// is evidence: an abnormal exit alone cannot distinguish a scripted
/// abort from a child that panicked before its boundary, and the parent's
/// old-state assertions would still pass on the untouched seed.
///
/// Child stdout and stderr go to files, never pipes: the parent reads
/// them only after the child is reaped, so no read can deadlock against a
/// still-writing child, and their tails explain a missing record without
/// a re-run.
#[cfg(all(test, feature = "redb"))]
pub(crate) fn run_crash_child(
  test_name: &str, dir_env: &str, point_env: &str, dir: &Path, point: u8, label: &str,
  extra_env: &[(&'static str, String)],
) {
  use std::{
    fs,
    process::{Command, Stdio},
  };

  use wait_timeout::ChildExt as _;

  let capture = tempfile::tempdir().expect("crash child capture directory");
  let record_path = capture.path().join("crash-point");
  let stdout_path = capture.path().join("child-stdout");
  let stderr_path = capture.path().join("child-stderr");
  // The proof below is "THIS child wrote the record", so a record left at
  // the path by an earlier spawn must never stand in for it.
  match fs::remove_file(&record_path) {
    Ok(()) => {}
    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
    Err(error) => panic!(
      "{label} crash child at point {point}: stale crash-point record {} cannot be removed: \
       {error}",
      record_path.display()
    ),
  }
  let stdout_file = fs::File::create(&stdout_path).expect("crash child stdout capture");
  let stderr_file = fs::File::create(&stderr_path).expect("crash child stderr capture");

  let executable = env::current_exe().unwrap();
  let mut command = Command::new(executable);
  command
    .args(["--exact", test_name, "--ignored", "--nocapture"])
    .env(dir_env, dir)
    .env(point_env, point.to_string())
    .env(CRASH_RECORD_ENV, &record_path);
  for (name, value) in extra_env {
    command.env(name, value);
  }
  let mut child = command
    .stdin(Stdio::null())
    .stdout(Stdio::from(stdout_file))
    .stderr(Stdio::from(stderr_file))
    .spawn()
    .unwrap();
  let status = match child.wait_timeout(CRASH_CHILD_TIMEOUT).unwrap() {
    Some(status) => status,
    None => {
      child.kill().unwrap();
      panic!("{label} crash child at point {point} did not exit within {CRASH_CHILD_TIMEOUT:?}");
    }
  };
  assert!(
    !status.success(),
    "{label} crash child at point {point} must terminate abnormally"
  );

  let expected = point.to_string();
  let recorded = fs::read_to_string(&record_path)
    .ok()
    .map(|text| text.trim().to_owned());
  if recorded.as_deref() != Some(expected.as_str()) {
    let observed = match recorded {
      Some(text) => format!("the crash-point record names {text:?}"),
      None => format!(
        "no crash-point record was written to {}",
        record_path.display()
      ),
    };
    panic!(
      "{label} crash child at point {point} aborted without reaching its scripted crash point: \
       {observed}, expected {expected:?}.\n--- child stdout (tail) ---\n{}\n--- child stderr (tail) \
       ---\n{}",
      captured_tail(&stdout_path),
      captured_tail(&stderr_path),
    );
  }
}

/// The last [`CHILD_OUTPUT_TAIL_CHARS`] characters of one captured child
/// stream: the child's own panic is the real cause of a missing
/// crash-point record, and reporting it here saves a re-run.
#[cfg(all(test, feature = "redb"))]
fn captured_tail(path: &Path) -> String {
  let bytes = fs::read(path).unwrap_or_default();
  let text = String::from_utf8_lossy(&bytes);
  let total = text.chars().count();
  if total <= CHILD_OUTPUT_TAIL_CHARS {
    return text.into_owned();
  }
  let tail: String = text.chars().skip(total - CHILD_OUTPUT_TAIL_CHARS).collect();
  format!("…{tail}")
}

/// Provider-level reopen for redb crash tests.
#[cfg(all(test, feature = "redb"))]
pub(crate) mod crash_reopen {
  use std::{
    sync::Arc,
    time::{Duration, Instant},
  };

  use crate::{
    ErrorKind, StoreRequirements,
    provider::{Storage, StorageFactory},
  };

  /// Retry the cross-process lock window: a loaded runner may schedule
  /// the reopen before the crashed child's lock release lands.
  pub(crate) async fn open_provider_with_lock_retry(
    factory: &Arc<dyn StorageFactory>, requirements: StoreRequirements,
  ) -> Box<dyn Storage> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
      match factory.open(requirements).await {
        Ok(provider) => return provider,
        Err(error) if error.kind() == ErrorKind::StorageLocked => {
          assert!(
            Instant::now() < deadline,
            "provider lock never released: {error:?}"
          );
          tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Err(error) => panic!("crash provider reopen failed: {error:?}"),
      }
    }
  }
}

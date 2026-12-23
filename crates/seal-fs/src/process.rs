//! Protection of this process's memory.

use std::io;
use std::path::Path;

use rustix::process::{Resource, Rlimit, setrlimit};

use crate::error::{Error, Result};

/// Keep secrets in memory out of core dumps and away from other processes of
/// the same user. Call it first in `main`.
///
/// Memory is deliberately not locked against swapping. `mlockall` is only useful
/// for secrets when it covers future allocations, and those then count against
/// `RLIMIT_MEMLOCK` (8 MiB by default, also for root without `CAP_IPC_LOCK`): a
/// later allocation would fail and abort the program. So the memory of this
/// process can reach the swap, except where the caller forbids it, as the NixOS
/// units do with `MemorySwapMax=0`. Activation scripts, Home Manager, macOS and
/// the admin CLI have no such limit: encrypt the swap.
///
/// # Errors
/// Reports a refusal of the operating system.
pub fn harden_process() -> Result<()> {
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none).map_err(failed("disable core dumps of"))?;
    // Also stops debuggers and access through /proc/PID/mem.
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(failed("protect the memory of"))?;
    Ok(())
}

fn failed<E: Into<io::Error>>(operation: &'static str) -> impl FnOnce(E) -> Error {
    Error::io(operation, Path::new("this process"))
}

#[cfg(test)]
mod tests {
    use rustix::process::{Resource, getrlimit};

    use super::harden_process;

    #[test]
    fn disables_core_dumps() {
        harden_process().unwrap();
        let limit = getrlimit(Resource::Core);
        assert_eq!((limit.current, limit.maximum), (Some(0), Some(0)));
        #[cfg(target_os = "linux")]
        assert_eq!(
            rustix::process::dumpable_behavior().unwrap(),
            rustix::process::DumpableBehavior::NotDumpable
        );
        harden_process().unwrap(); // the lowered limit is no obstacle
    }
}

//! Running AI processes of the scanning account, matched by executable or process name. Command
//! lines, arguments, environment and process IDs are never read or reported.
use std::{collections::BTreeSet, ffi::OsStr};

use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use tally_core::{
    LocalHostCollector, LocalHostCollectorKind, LocalHostProcessSignature, LocalHostRecord,
    SnapshotCollectionStatus,
};

pub(crate) fn collect(
    signatures: &[LocalHostProcessSignature],
) -> (Vec<LocalHostRecord>, LocalHostCollector) {
    let Ok(mut system) = System::new() else {
        return (Vec::new(), not_collected());
    };
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_user(UpdateKind::OnlyIfNotSet),
    );
    let me = sysinfo::get_current_pid()
        .ok()
        .and_then(|pid| system.process(pid))
        .and_then(|process| process.user_id().cloned());
    let mut examined = 0_u32;
    let mut found = BTreeSet::new();
    for process in system.processes().values() {
        if me.is_none() || process.user_id() != me.as_ref() {
            continue;
        }
        examined += 1;
        // Some agents run from versioned files (`versions/2.1.308`), so the process name counts too.
        let executable = process.exe().and_then(|path| path.file_name());
        if let Some(signature) = executable
            .and_then(|name| identify(name, signatures))
            .or_else(|| identify(process.name(), signatures))
        {
            found.insert((signature.kind.clone(), signature.name.clone()));
        }
    }
    let records = found
        .into_iter()
        .map(|(kind, name)| LocalHostRecord::RunningProcess { kind, name })
        .collect();
    let collector = LocalHostCollector {
        kind: LocalHostCollectorKind::Processes,
        scope: None,
        status: if me.is_some() {
            SnapshotCollectionStatus::Complete
        } else {
            SnapshotCollectionStatus::NotCollected
        },
        examined,
    };
    (records, collector)
}

fn not_collected() -> LocalHostCollector {
    LocalHostCollector {
        kind: LocalHostCollectorKind::Processes,
        scope: None,
        status: SnapshotCollectionStatus::NotCollected,
        examined: 0,
    }
}

fn identify<'a>(
    executable: &OsStr,
    signatures: &'a [LocalHostProcessSignature],
) -> Option<&'a LocalHostProcessSignature> {
    let executable = executable.to_str()?;
    signatures
        .iter()
        .find(|signature| signature.executable == executable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executables_match_exactly_and_this_process_is_examined() {
        let signatures = vec![LocalHostProcessSignature {
            executable: "claude".into(),
            kind: "agent".into(),
            name: "Claude Code".into(),
        }];
        assert!(identify(OsStr::new("claude"), &signatures).is_some());
        assert!(identify(OsStr::new("Claude"), &signatures).is_none());
        assert!(identify(OsStr::new("claude-helper"), &signatures).is_none());
        let (records, collector) = collect(&signatures);
        assert_eq!(collector.status, SnapshotCollectionStatus::Complete);
        assert!(collector.examined >= 1);
        assert!(
            records
                .iter()
                .all(|r| matches!(r, LocalHostRecord::RunningProcess { .. }))
        );
    }
}
